//! Media storage from the configuration.

use std::sync::Arc;

use anyhow::{Context, Result};
use rustwa_config::{Config, StorageBackend};
use rustwa_crypto::MacKey;
use rustwa_media::{MediaService, S3, Scanner, Store};
use rustwa_storage::PgPool;
use tracing::warn;

pub fn service(
    config: &Config,
    pool: PgPool,
    link_key: Option<MacKey>,
) -> Result<Arc<MediaService>> {
    let store = match config.storage_backend {
        StorageBackend::Local => Store::Local(config.data_dir.clone()),
        StorageBackend::S3 => {
            let s3 = config.s3_settings()?;
            Store::S3(
                S3::new(
                    s3.endpoint,
                    s3.bucket,
                    s3.region,
                    s3.access_key_id,
                    s3.secret_access_key,
                )
                .context("cannot set up the media storage")?,
            )
        }
    };
    let scanner = config.malware_scan_address().map(Scanner::new);
    if scanner.is_none() && config.is_production() {
        warn!("RUSTWA_MALWARE_SCAN_URL is not set; media files are not checked for malware");
    }
    let mut service = MediaService::new(pool, store, scanner, config.media_max_bytes);
    if let Some(key) = link_key {
        service = service.with_link_key(key);
    }
    Ok(Arc::new(service))
}
