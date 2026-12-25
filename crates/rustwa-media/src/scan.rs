//! Malware check by a ClamAV daemon.

use std::time::Duration;

use rustwa_core::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CHUNK: usize = 64 * 1024;
const MAX_ANSWER: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(20);

/// Client of `clamd` over TCP. Every file is a new connection.
#[derive(Debug, Clone)]
pub struct Scanner {
    /// Host and port.
    address: String,
    timeout: Duration,
}

impl Scanner {
    pub fn new(address: String) -> Self {
        Self {
            address,
            timeout: TIMEOUT,
        }
    }

    /// `false` when malware was found. An error means that nobody knows, which must not be taken
    /// for harmless.
    pub async fn is_clean(&self, data: &[u8]) -> Result<bool, Error> {
        let answer = timeout(self.timeout, self.ask(data))
            .await
            .map_err(|_| Error::internal("malware scanner did not answer in time"))?
            .map_err(Error::internal)?;
        let answer = answer.trim_end_matches(['\0', '\n']);
        if answer == "stream: OK" {
            Ok(true)
        } else if answer.ends_with(" FOUND") {
            Ok(false)
        } else {
            // For example a file above the limit of the scanner.
            Err(Error::internal(format!(
                "malware scanner refused: {answer}"
            )))
        }
    }

    async fn ask(&self, data: &[u8]) -> std::io::Result<String> {
        let mut stream = TcpStream::connect(&self.address).await?;
        stream.write_all(b"zINSTREAM\0").await?;
        for chunk in data.chunks(CHUNK) {
            // At most CHUNK, so it fits.
            let length = u32::try_from(chunk.len()).unwrap_or(0);
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(chunk).await?;
        }
        stream.write_all(&[0; 4]).await?;
        stream.flush().await?;
        let mut answer = Vec::new();
        stream.take(MAX_ANSWER).read_to_end(&mut answer).await?;
        Ok(String::from_utf8_lossy(&answer).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A daemon that finds everything that contains "EICAR", and refuses "HUGE".
    async fn daemon() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"zINSTREAM\0");
                let mut data = Vec::new();
                loop {
                    let length = stream.read_u32().await.unwrap() as usize;
                    if length == 0 {
                        break;
                    }
                    let start = data.len();
                    data.resize(start + length, 0);
                    stream.read_exact(&mut data[start..]).await.unwrap();
                }
                let text = String::from_utf8_lossy(&data);
                let answer: &[u8] = if text.contains("EICAR") {
                    b"stream: Eicar-Test-Signature FOUND\0"
                } else if text.contains("HUGE") {
                    b"INSTREAM size limit exceeded. ERROR\0"
                } else {
                    b"stream: OK\0"
                };
                stream.write_all(answer).await.unwrap();
            }
        });
        address
    }

    #[tokio::test]
    async fn answers_are_understood() {
        let scanner = Scanner::new(daemon().await);
        assert!(scanner.is_clean(b"hello").await.unwrap());
        assert!(scanner.is_clean(&vec![b'a'; CHUNK * 2 + 1]).await.unwrap());
        assert!(!scanner.is_clean(b"x EICAR x").await.unwrap());
        assert!(scanner.is_clean(b"HUGE").await.is_err());
    }

    #[tokio::test]
    async fn an_unreachable_or_silent_scanner_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mut scanner = Scanner::new(address);
        scanner.timeout = Duration::from_millis(100);
        assert!(scanner.is_clean(b"x").await.is_err());
        drop(listener);
        assert!(scanner.is_clean(b"x").await.is_err());
    }
}
