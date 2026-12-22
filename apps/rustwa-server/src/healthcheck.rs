//! `rustwa-server healthcheck`: GET /v1/health ke server lokal tanpa dependensi eksternal
//! (image distroless tidak punya curl/shell).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use rustwa_config::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Alamat yang dihubungi: bind address, kecuali unspecified (0.0.0.0/::) → loopback.
pub fn target_addr(config: &Config) -> SocketAddr {
    let addr = config.bind_addr();
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

pub async fn check(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let req = format!(
            "GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: rustwa-healthcheck\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut buf = Vec::with_capacity(1024);
        stream
            .take(64 * 1024)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let text = String::from_utf8_lossy(&buf);
        let status_line = text.lines().next().unwrap_or_default();
        let ok_status = status_line.split_whitespace().nth(1) == Some("200");
        if ok_status && text.contains("\"status\":\"ok\"") {
            Ok(())
        } else {
            Err(format!("unhealthy response: {status_line}"))
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("timed out after {timeout:?}"))?
}

pub async fn run(config: &Config, timeout_secs: u64) -> ExitCode {
    let addr = target_addr(config);
    match check(addr, Duration::from_secs(timeout_secs.max(1))).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("healthcheck failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_host_maps_to_loopback() {
        let c = Config {
            host: "0.0.0.0".into(),
            port: 9999,
            ..Config::default()
        };
        assert_eq!(target_addr(&c).to_string(), "127.0.0.1:9999");
        let c = Config {
            host: "::".into(),
            ..Config::default()
        };
        assert_eq!(target_addr(&c).to_string(), "[::1]:8080");
    }

    #[tokio::test]
    async fn fails_when_nothing_listens() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(check(addr, Duration::from_secs(2)).await.is_err());
    }

    #[tokio::test]
    async fn succeeds_against_healthy_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"success":true,"data":{"status":"ok"},"meta":{}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        check(addr, Duration::from_secs(2)).await.unwrap();
    }
}
