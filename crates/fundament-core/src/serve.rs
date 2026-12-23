//! Serving with draining.
//!
//! On SIGTERM (or Ctrl-C, or [`Shutdown::trigger`]) the service:
//!
//! 1. reports itself as draining at once, so the health check answers 503 ([`Shutdown::health_status`]);
//! 2. keeps serving for [`Drain::delay`], long enough for a proxy that checks health every second to move traffic;
//! 3. stops accepting, finishes requests in flight and closes idle keep-alive connections without waiting for them;
//! 4. returns after at most [`Drain::grace`] more, even if a request still runs.
//!
//! With the defaults (5 s + 15 s) the process is gone well before a 30 s kill.
//!
//! It speaks HTTP/1.1 (with upgrades, e.g. to WebSockets) and is meant to stand behind a reverse proxy. A connection
//! that doesn't deliver a complete request head within 130 seconds is closed, whether the client is slow or the
//! connection idle. That is a little longer than common proxies keep idle connections, so that the proxy closes
//! them first and never sends a request into a closing one. Bodies and answers have no limit here.
//!
//! Handlers can read the peer address with `axum::extract::ConnectInfo<std::net::SocketAddr>`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower_service::Service;

/// See the module docs for why it isn't shorter.
const HEAD_TIMEOUT: Duration = Duration::from_secs(130);

/// Timing of the drain.
#[derive(Debug, Clone, Copy)]
pub struct Drain {
    /// How long to keep serving after the signal, with health already at 503.
    pub delay: Duration,
    /// How long to wait for requests in flight after that.
    pub grace: Duration,
}

impl Default for Drain {
    fn default() -> Self {
        Self { delay: Duration::from_secs(5), grace: Duration::from_secs(15) }
    }
}

/// Shared shutdown state: whether the service is draining, and a way to start it.
#[derive(Debug, Clone, Default)]
pub struct Shutdown {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    draining: AtomicBool,
    notify: Notify,
}

impl Shutdown {
    /// A fresh state, not draining.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a shutdown has begun.
    pub fn is_draining(&self) -> bool {
        self.inner.draining.load(Ordering::SeqCst)
    }

    /// Start draining (as SIGTERM does). Used by tests and by services that stop themselves.
    pub fn trigger(&self) {
        self.inner.draining.store(true, Ordering::SeqCst);
        self.inner.notify.notify_waiters();
    }

    /// The status a health handler should answer: 503 while draining or when not `ok`, else 200.
    pub fn health_status(&self, ok: bool) -> StatusCode {
        if ok && !self.is_draining() { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE }
    }

    async fn wait(&self) {
        loop {
            let notified = self.inner.notify.notified();
            if self.is_draining() {
                return;
            }
            notified.await;
        }
    }
}

async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Serve `app` on `listener` until a shutdown signal, then drain as described in the module docs.
pub async fn serve(listener: TcpListener, app: Router, shutdown: Shutdown, drain: Drain) -> std::io::Result<()> {
    serve_with(listener, app, shutdown, drain, HEAD_TIMEOUT).await
}

async fn serve_with(listener: TcpListener, app: Router, shutdown: Shutdown, drain: Drain, head_timeout: Duration) -> std::io::Result<()> {
    let watcher = shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = signal() => watcher.trigger(),
            _ = watcher.wait() => {}
        }
    });

    // Fires once the delay after the signal is over: from then on nothing is accepted.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let timer = shutdown.clone();
    tokio::spawn(async move {
        timer.wait().await;
        tracing::info!(delay_ms = drain.delay.as_millis() as u64, "draining");
        tokio::time::sleep(drain.delay).await;
        let _ = stop_tx.send(());
    });

    tokio::select! {
        () = accept(listener, app, stop_rx, head_timeout) => Ok(()),
        _ = async { shutdown.wait().await; tokio::time::sleep(drain.delay + drain.grace).await } => {
            tracing::warn!("requests still running after the grace period; exiting anyway");
            Ok(())
        }
    }
}

/// Takes connections until `stop`, then waits for those that still have something to do.
async fn accept(listener: TcpListener, app: Router, mut stop: tokio::sync::oneshot::Receiver<()>, head_timeout: Duration) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(head_timeout);
    // Tells the connections to end, and by its receivers how many are left
    let (closing, watch_closing) = tokio::sync::watch::channel(());
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
                    // Not this one client's fault: usually too many open files, which passes
                    if !matches!(e.kind(), ConnectionAborted | ConnectionRefused | ConnectionReset) {
                        tracing::error!(error = %e, "accepting connections");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            },
        };
        let app = app.clone();
        let service = service_fn(move |mut request: hyper::Request<Incoming>| {
            request.extensions_mut().insert(ConnectInfo(peer));
            app.clone().call(request)
        });
        let connection = http.serve_connection(TokioIo::new(stream), service).with_upgrades();
        let mut closing = watch_closing.clone();
        tokio::spawn(async move {
            tokio::pin!(connection);
            let result = tokio::select! {
                result = &mut connection => result,
                _ = closing.changed() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(e) = result {
                tracing::trace!(error = %e, "connection ended");
            }
        });
    }
    drop(listener);
    drop(watch_closing);
    let _ = closing.send(());
    closing.closed().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn app(shutdown: Shutdown) -> Router {
        Router::new()
            .route("/health", get(move || async move { shutdown.health_status(true) }))
            .route(
                "/peer",
                get(|axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>| async move {
                    if peer.ip().is_loopback() { StatusCode::OK } else { StatusCode::FORBIDDEN }
                }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    "done"
                }),
            )
    }

    async fn get_status(addr: std::net::SocketAddr, path: &str) -> Option<u16> {
        let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").as_bytes()).await.ok()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.ok()?;
        String::from_utf8_lossy(&buf).split(' ').nth(1)?.parse().ok()
    }

    #[tokio::test]
    async fn drains_health_first_then_exits_without_waiting_for_idle_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Shutdown::new();
        let drain = Drain { delay: Duration::from_millis(400), grace: Duration::from_secs(5) };
        let task = tokio::spawn(serve(listener, app(shutdown.clone()), shutdown.clone(), drain));

        assert_eq!(get_status(addr, "/health").await, Some(200));
        assert_eq!(get_status(addr, "/peer").await, Some(200), "connect info available");
        // An idle keep-alive connection that never sends a request
        let _idle = tokio::net::TcpStream::connect(addr).await.unwrap();

        let started = Instant::now();
        shutdown.trigger();
        // During the delay: still serving, health already 503
        assert_eq!(get_status(addr, "/health").await, Some(503));
        let slow = tokio::spawn(get_status(addr, "/slow"));
        assert_eq!(slow.await.unwrap(), Some(200), "requests in flight finish");

        task.await.unwrap().unwrap();
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(400), "kept serving for the delay ({took:?})");
        assert!(took < Duration::from_secs(3), "did not wait for the idle connection ({took:?})");
        assert!(get_status(addr, "/health").await.is_none(), "no longer accepting");
    }

    #[tokio::test]
    async fn slow_heads_and_idle_connections_end_slow_answers_do_not() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Shutdown::new();
        let drain = Drain { delay: Duration::ZERO, grace: Duration::from_secs(5) };
        let task = tokio::spawn(serve_with(listener, app(shutdown.clone()), shutdown.clone(), drain, Duration::from_millis(150)));

        // Longer than the limit in all, one byte at a time; the other one says nothing at all
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        for byte in b"GET /health" {
            if slow.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        for s in [&mut slow, &mut silent] {
            let mut rest = Vec::new();
            let ended = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await;
            assert!(ended.is_ok(), "the connection was closed");
            assert!(!String::from_utf8_lossy(&rest).contains(" 200 "));
        }

        // An answer may take twice the limit, and the connection serves the next request
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        for _ in 0..2 {
            s.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
            let mut answer = Vec::new();
            while !answer.ends_with(b"done") {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed early");
                answer.extend_from_slice(&buf[..n]);
            }
        }
        shutdown.trigger();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn upgrades_work() {
        let app = Router::new().route(
            "/up",
            get(|mut request: axum::extract::Request| async move {
                let upgrade = hyper::upgrade::on(&mut request);
                tokio::spawn(async move {
                    let mut io = TokioIo::new(upgrade.await.unwrap());
                    let mut buf = [0u8; 4];
                    io.read_exact(&mut buf).await.unwrap();
                    io.write_all(&buf).await.unwrap();
                });
                (StatusCode::SWITCHING_PROTOCOLS, [("connection", "upgrade"), ("upgrade", "echo")])
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, app, Shutdown::new(), Drain::default()));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /up HTTP/1.1\r\nhost: x\r\nconnection: upgrade\r\nupgrade: echo\r\n\r\n").await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        s.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
    }

    #[tokio::test]
    async fn gives_up_after_the_grace_period() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Shutdown::new();
        let app = Router::new().route(
            "/hang",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                "never"
            }),
        );
        let drain = Drain { delay: Duration::from_millis(50), grace: Duration::from_millis(200) };
        let task = tokio::spawn(serve(listener, app, shutdown.clone(), drain));
        let _hang = tokio::spawn(get_status(addr, "/hang"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        shutdown.trigger();
        task.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
