//! Where the bytes are: a local directory, or a bucket of an S3 compatible service.
//!
//! Keys are made of IDs only. Nothing a person typed ever becomes part of a path.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Method, Response, StatusCode};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustwa_core::{Error, SecretString};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use url::Url;
use uuid::Uuid;

const PARTIAL: &str = "partial";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// For a whole request with its file.
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub tenant_id: Uuid,
    pub media_id: Uuid,
}

impl Key {
    fn path(&self) -> String {
        format!(
            "tenants/{}/media/{}",
            self.tenant_id.simple(),
            self.media_id.simple()
        )
    }
}

pub enum Store {
    Local(PathBuf),
    S3(S3),
}

impl Store {
    pub async fn put(&self, key: Key, data: Arc<[u8]>) -> Result<(), Error> {
        match self {
            Self::Local(root) => put_file(root.join(key.path()), &data)
                .await
                .map_err(Error::internal),
            Self::S3(s3) => {
                let answer = s3.request(Method::PUT, &key.path(), data).await?;
                if answer.status().is_success() {
                    Ok(())
                } else {
                    Err(unexpected(&answer))
                }
            }
        }
    }

    /// `None` when there is no such object. Fails when it is larger than `limit`.
    pub async fn get(&self, key: Key, limit: usize) -> Result<Option<Vec<u8>>, Error> {
        match self {
            Self::Local(root) => {
                let path = root.join(key.path());
                let size = match tokio::fs::metadata(&path).await {
                    Ok(meta) => meta.len(),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return is_mounted(root).await.map(|()| None);
                    }
                    Err(e) => return Err(Error::internal(e)),
                };
                if size > limit as u64 {
                    return Err(too_large());
                }
                match tokio::fs::read(path).await {
                    Ok(data) => Ok(Some(data)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(Error::internal(e)),
                }
            }
            Self::S3(s3) => {
                let mut answer = s3.request(Method::GET, &key.path(), Arc::from([])).await?;
                if answer.status() == StatusCode::NOT_FOUND {
                    return no_such_key(answer).await.map(|()| None);
                }
                if answer.status() != StatusCode::OK {
                    return Err(unexpected(&answer));
                }
                let mut data = Vec::new();
                while let Some(chunk) = answer.chunk().await.map_err(network)? {
                    if data.len() + chunk.len() > limit {
                        return Err(too_large());
                    }
                    data.extend_from_slice(&chunk);
                }
                Ok(Some(data))
            }
        }
    }

    /// Deleting what is not there works.
    pub async fn delete(&self, key: Key) -> Result<(), Error> {
        match self {
            Self::Local(root) => {
                let path = root.join(key.path());
                // The first is left behind when writing was interrupted.
                for path in [path.with_extension(PARTIAL), path] {
                    match tokio::fs::remove_file(path).await {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => is_mounted(root).await?,
                        Err(e) => return Err(Error::internal(e)),
                    }
                }
                Ok(())
            }
            Self::S3(s3) => {
                let answer = s3
                    .request(Method::DELETE, &key.path(), Arc::from([]))
                    .await?;
                if answer.status().is_success() {
                    Ok(())
                } else if answer.status() == StatusCode::NOT_FOUND {
                    no_such_key(answer).await
                } else {
                    Err(unexpected(&answer))
                }
            }
        }
    }
}

/// A missing file means something only in the right directory. The first file creates it, so when
/// it is missing, a volume is not mounted or this process looks in another place than the writer.
async fn is_mounted(root: &Path) -> Result<(), Error> {
    match tokio::fs::metadata(root.join("tenants")).await {
        Ok(_) => Ok(()),
        Err(_) => Err(Error::internal("media directory is missing")),
    }
}

/// 404 also stands for a missing bucket, and then nothing is known about the object.
async fn no_such_key(mut answer: Response) -> Result<(), Error> {
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(network)? {
        body.extend_from_slice(&chunk);
        if body.len() > 64 * 1024 {
            break;
        }
    }
    if String::from_utf8_lossy(&body).contains("<Code>NoSuchKey</Code>") {
        Ok(())
    } else {
        Err(unexpected(&answer))
    }
}

fn too_large() -> Error {
    Error::internal("stored object is larger than it may be")
}

/// The body can name keys and buckets, so only the status is kept.
fn unexpected(answer: &Response) -> Error {
    Error::internal(format!("object storage answered {}", answer.status()))
}

fn network(err: reqwest::Error) -> Error {
    Error::internal(err.without_url())
}

/// Write next to the target and rename, so that a file is there completely or not at all.
async fn put_file(path: PathBuf, data: &[u8]) -> io::Result<()> {
    let directory = path.parent().map(PathBuf::from).unwrap_or_default();
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(directory).await?;
    let partial = path.with_extension(PARTIAL);
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let written = async {
        let mut file = options.open(&partial).await?;
        file.write_all(data).await?;
        file.sync_all().await?;
        tokio::fs::rename(&partial, &path).await
    }
    .await;
    if written.is_err() {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    written
}

/// Bucket of an S3 compatible service, addressed as `endpoint/bucket/key`.
pub struct S3 {
    client: reqwest::Client,
    endpoint: Url,
    bucket: String,
    region: String,
    access_key_id: String,
    secret: SecretString,
}

impl S3 {
    pub fn new(
        endpoint: Url,
        bucket: String,
        region: String,
        access_key_id: String,
        secret: SecretString,
    ) -> Result<Self, Error> {
        // The roots are compiled in: a minimal container image may not have any.
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // See the webhook sender about this provider.
        #[allow(deprecated)]
        let provider = ring::default_provider();
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(Error::internal)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(Error::internal)?;
        Ok(Self {
            client,
            endpoint,
            bucket,
            region,
            access_key_id,
            secret,
        })
    }

    async fn request(&self, method: Method, key: &str, body: Arc<[u8]>) -> Result<Response, Error> {
        let mut url = self.endpoint.clone();
        url.set_path(&format!("/{}/{key}", self.bucket));
        let host = match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => return Err(Error::internal("object storage endpoint has no host")),
        };
        let now = OffsetDateTime::now_utc();
        let body_hash = hex::encode(Sha256::digest(&body));
        let stamp = stamp(now);
        let headers = [
            ("host", host.as_str()),
            ("x-amz-content-sha256", &body_hash),
            ("x-amz-date", &stamp),
        ];
        let authorization = authorization(
            &self.access_key_id,
            &self.secret,
            &self.region,
            method.as_str(),
            url.path(),
            &headers,
            &body_hash,
            &stamp,
        );
        self.client
            .request(method, url)
            .header("x-amz-content-sha256", &body_hash)
            .header("x-amz-date", &stamp)
            .header("authorization", authorization)
            .body(Bytes::from_owner(body))
            .send()
            .await
            .map_err(network)
    }
}

/// `20130524T000000Z`
fn stamp(at: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

fn hmac(key: &[u8], message: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(message.as_bytes());
    mac.finalize().into_bytes().into()
}

/// AWS Signature Version 4 for a request without a query. `path` has nothing to escape, and
/// `headers` are sorted by name.
#[allow(clippy::too_many_arguments)]
fn authorization(
    access_key_id: &str,
    secret: &SecretString,
    region: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body_hash: &str,
    stamp: &str,
) -> String {
    let day = &stamp[..8];
    let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let names = names.join(";");
    let lines: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let canonical = format!("{method}\n{path}\n\n{lines}\n{names}\n{body_hash}");
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical))
    );
    let mut key = hmac(format!("AWS4{}", secret.expose()).as_bytes(), day);
    for part in [region, "s3", "aws4_request"] {
        key = hmac(&key, part);
    }
    let signature = hex::encode(hmac(&key, &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={names}, Signature={signature}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwa_core::new_uuid;

    fn key() -> Key {
        Key {
            tenant_id: new_uuid(),
            media_id: new_uuid(),
        }
    }

    async fn round_trip(store: &Store) {
        let (key, other) = (key(), key());
        assert_eq!(store.get(key, 100).await.unwrap(), None);
        store.put(key, Arc::from(&b"hello"[..])).await.unwrap();
        assert_eq!(store.get(key, 100).await.unwrap().unwrap(), b"hello");
        assert!(store.get(key, 4).await.is_err());
        assert_eq!(store.get(other, 100).await.unwrap(), None);
        store.delete(key).await.unwrap();
        store.delete(key).await.unwrap();
        assert_eq!(store.get(key, 100).await.unwrap(), None);
    }

    #[tokio::test]
    async fn files_are_private_and_complete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("media/tenants")).unwrap();
        let store = Store::Local(dir.path().join("media"));
        round_trip(&store).await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key = key();
            store.put(key, Arc::from(&b"x"[..])).await.unwrap();
            let path = dir.path().join("media").join(key.path());
            let mode = |p: &std::path::Path| p.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
            assert_eq!(path.parent().unwrap().read_dir().unwrap().count(), 1);
        }
    }

    #[tokio::test]
    async fn an_interrupted_write_leaves_nothing_after_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let (store, key) = (Store::Local(dir.path().to_owned()), key());
        store.put(key, Arc::from(&b"x"[..])).await.unwrap();
        let path = dir.path().join(key.path());
        std::fs::rename(&path, path.with_extension(PARTIAL)).unwrap();
        assert_eq!(store.get(key, 1).await.unwrap(), None);
        store.delete(key).await.unwrap();
        let left = std::fs::read_dir(path.parent().unwrap()).unwrap();
        assert_eq!(left.count(), 0);
    }

    #[tokio::test]
    async fn a_missing_volume_is_not_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::Local(dir.path().to_owned());
        assert!(store.get(key(), 1).await.is_err());
        assert!(store.delete(key()).await.is_err());
    }

    /// Runs against a real service when `RUSTWA_TEST_S3_ENDPOINT` names one, with the bucket
    /// `rustwa-test` and the credentials `rustwa-test` / `rustwa-test-secret`.
    #[tokio::test]
    async fn a_bucket_works_like_a_directory() {
        let Ok(endpoint) = std::env::var("RUSTWA_TEST_S3_ENDPOINT") else {
            eprintln!("RUSTWA_TEST_S3_ENDPOINT is not set; nothing checked");
            return;
        };
        let s3 = |secret: &str| {
            let bucket = "rustwa-test".to_owned();
            Store::S3(
                S3::new(
                    endpoint.parse().unwrap(),
                    bucket.clone(),
                    "us-east-1".into(),
                    bucket,
                    secret.into(),
                )
                .unwrap(),
            )
        };
        round_trip(&s3("rustwa-test-secret")).await;
        let wrong = s3("wrong").put(key(), Arc::from(&b"x"[..])).await;
        assert!(wrong.is_err());
    }

    /// Example "GET Object" of the AWS documentation of Signature Version 4.
    #[test]
    fn signatures_match_the_published_example() {
        let empty = hex::encode(Sha256::digest(b""));
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", empty.as_str()),
            ("x-amz-date", "20130524T000000Z"),
        ];
        let line = authorization(
            "AKIAIOSFODNN7EXAMPLE",                             // gitleaks:allow
            &"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(), // gitleaks:allow
            "us-east-1",
            "GET",
            "/test.txt",
            &headers,
            &empty,
            "20130524T000000Z",
        );
        assert!(
            line.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{line}"
        );
        let at = OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap();
        assert_eq!(stamp(at), "20130524T000000Z");
    }
}
