//! HTTP/1.1 server.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use http::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::time::{Instant, Sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

/// Request extension: cancelled when the server begins to shut down. Responses without an end have
/// to stop then, otherwise they hold up the shutdown.
#[derive(Clone)]
pub(crate) struct ServerShutdown(pub CancellationToken);

/// Time a client has to send complete request headers, counted from the connection or the end of
/// the previous response. It is therefore also the idle time of a kept-alive connection, and has
/// to exceed the 60 seconds for which common reverse proxies reuse one.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(75);

/// Time a client may take none of a response before the connection is dropped.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(75);

/// Fails writes that make no progress, so a client that stops reading cannot hold on to a socket
/// and its response.
struct StallTimeout<S> {
    inner: S,
    limit: Duration,
    /// Runs while a write is waiting.
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S> StallTimeout<S> {
    fn guard<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.timer = None;
            return poll;
        }
        let limit = self.limit;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(sleep_until(Instant::now() + limit)));
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for StallTimeout<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StallTimeout<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.guard(cx, poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.guard(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.guard(cx, poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.guard(cx, poll)
    }
}

/// Serve `app` until `shutdown` completes, then finish the requests in progress.
pub async fn serve(listener: TcpListener, app: Router, shutdown: impl Future<Output = ()> + Send) {
    serve_with(
        listener,
        app,
        shutdown,
        HEADER_READ_TIMEOUT,
        WRITE_STALL_TIMEOUT,
    )
    .await;
}

/// Same as `axum::serve`, which has no way to set these timeouts.
async fn serve_with(
    mut listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
    header_read_timeout: Duration,
    write_stall_timeout: Duration,
) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let connections = GracefulShutdown::new();
    let stopping = CancellationToken::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer): (_, SocketAddr) = tokio::select! {
            accepted = Listener::accept(&mut listener) => accepted,
            () = &mut shutdown => break,
        };
        let app = app.clone();
        let stopping = ServerShutdown(stopping.clone());
        let service = service_fn(move |mut req: Request<Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(stopping.clone());
            let response = app.clone().oneshot(req.map(Body::new));
            async move { response.await.map_err(|e: Infallible| e) }
        });
        let stream = StallTimeout {
            inner: stream,
            limit: write_stall_timeout,
            timer: None,
        };
        let connection = http.serve_connection(TokioIo::new(stream), service);
        let connection = connections.watch(connection);
        tokio::spawn(async move {
            // Timeouts and clients that go away are normal.
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, "connection closed early");
            }
        });
    }
    drop(listener);
    stopping.cancel();
    connections.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::peer_ip;
    use axum::extract::Request;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    async fn start(
        timeout: Duration,
    ) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let app = axum::Router::default().fallback(|req: Request| async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            peer_ip(req.extensions()).unwrap().to_string()
        });
        let server = tokio::spawn(serve_with(
            listener,
            app,
            async move { drop(stopped.await) },
            timeout,
            timeout,
        ));
        (addr, stop, server)
    }

    async fn read_all(stream: &mut TcpStream) -> String {
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut out))
            .await
            .expect("the server closes the connection")
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn slow_headers_and_idle_connections_are_dropped() {
        let (addr, _stop, _server) = start(Duration::from_millis(200)).await;
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        assert!(!read_all(&mut slow).await.contains("200 OK"));

        // The handler takes longer than the timeout, which covers only the headers.
        let mut idle = TcpStream::connect(addr).await.unwrap();
        idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let reply = read_all(&mut idle).await;
        assert!(
            reply.contains("200 OK") && reply.ends_with("127.0.0.1"),
            "{reply}"
        );
    }

    #[tokio::test]
    async fn clients_that_stop_reading_are_dropped() {
        const SIZE: usize = 20_000_000;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::default().fallback(async || vec![b'x'; SIZE]);
        tokio::spawn(serve_with(
            listener,
            app,
            std::future::pending(),
            Duration::from_secs(30),
            Duration::from_millis(200),
        ));
        let request = async |pause| {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(pause).await;
            let mut out = Vec::new();
            // A dropped connection may end in a reset.
            let _ = client.read_to_end(&mut out).await;
            out.len()
        };
        assert!(request(Duration::ZERO).await > SIZE);
        assert!(request(Duration::from_secs(1)).await < SIZE);
    }

    #[tokio::test]
    async fn shutdown_finishes_requests_in_progress() {
        let (addr, stop, server) = start(Duration::from_secs(30)).await;
        let _idle = TcpStream::connect(addr).await.unwrap();
        let mut busy = TcpStream::connect(addr).await.unwrap();
        busy.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        assert!(read_all(&mut busy).await.contains("200 OK"));
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server stops")
            .unwrap();
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
