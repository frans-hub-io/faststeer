//! The DevTools forwarder of session pods (`faststeer devtools-forward`, S2-02). Chrome binds its
//! DevTools listener to loopback; this listens on the pod's addresses and relays a connection to
//! Chrome only after it read exactly `FSDT1 <key>\n` within the timeout. Anything else (a wrong,
//! short or long key, a slow or missing preamble, other bytes) is closed without a byte written
//! back and without a connection to Chrome. The key never appears in an error or a log line.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use faststeer_core::model::DEVTOOLS_PREAMBLE_TIMEOUT_SECONDS;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::devtools::{DevtoolsKey, PREAMBLE_LEN};

/// Default limit of connections relayed at the same time.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Default limit of connections waiting for their preamble at the same time.
pub const DEFAULT_MAX_PENDING: usize = 32;

/// Settings of [`serve`].
#[derive(Clone, Debug)]
pub struct ForwardConfig {
    /// Chrome's loopback DevTools address.
    pub to: SocketAddr,
    /// The key the preamble must carry.
    pub key: DevtoolsKey,
    /// How long a connection may take to send its preamble.
    pub preamble_timeout: Duration,
    /// How long the connect to Chrome may take.
    pub connect_timeout: Duration,
    /// Connections relayed at the same time; more are closed at once.
    pub max_connections: usize,
    /// Connections waiting for their preamble at the same time; more are closed at once.
    pub max_pending: usize,
}

impl ForwardConfig {
    /// Defaults for `to` and `key`.
    pub fn new(to: SocketAddr, key: DevtoolsKey) -> Self {
        Self {
            to,
            key,
            preamble_timeout: Duration::from_secs(DEVTOOLS_PREAMBLE_TIMEOUT_SECONDS),
            connect_timeout: Duration::from_secs(5),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_pending: DEFAULT_MAX_PENDING,
        }
    }
}

/// Counters of a forwarder.
#[derive(Debug, Default)]
pub struct ForwardStats {
    /// Connections relayed to Chrome.
    pub relayed: AtomicU64,
    /// Connections closed for a missing, late or wrong preamble.
    pub refused: AtomicU64,
    /// Connections closed because a limit was reached.
    pub busy: AtomicU64,
    /// Authenticated connections whose connect to Chrome failed.
    pub upstream_failed: AtomicU64,
}

/// Accepts connections on `listener` until `shutdown` and relays the authenticated ones to
/// `cfg.to`. Returns when `shutdown` fires; relays in flight are dropped with the runtime.
pub async fn serve(
    listener: TcpListener,
    cfg: ForwardConfig,
    stats: Arc<ForwardStats>,
    shutdown: CancellationToken,
) {
    let cfg = Arc::new(cfg);
    let active = Arc::new(Semaphore::new(cfg.max_connections));
    let pending = Arc::new(Semaphore::new(cfg.max_pending));
    loop {
        let (client, _) = tokio::select! {
            _ = shutdown.cancelled() => return,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let (Ok(slot), Ok(waiting)) = (
            active.clone().try_acquire_owned(),
            pending.clone().try_acquire_owned(),
        ) else {
            stats.busy.fetch_add(1, Ordering::Relaxed);
            drop(client);
            continue;
        };
        let cfg = cfg.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let mut client = client;
            let ok = matches!(
                tokio::time::timeout(cfg.preamble_timeout, read_preamble(&mut client, &cfg.key))
                    .await,
                Ok(true)
            );
            drop(waiting);
            if !ok {
                stats.refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let upstream =
                match tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(cfg.to)).await {
                    Ok(Ok(u)) => u,
                    _ => {
                        stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
            let _ = upstream.set_nodelay(true);
            let _ = client.set_nodelay(true);
            stats.relayed.fetch_add(1, Ordering::Relaxed);
            let mut upstream = upstream;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
    }
}

/// Reads exactly [`PREAMBLE_LEN`] bytes (nothing past them) and compares them with the expected
/// preamble in constant time. A connection that ends early is refused.
async fn read_preamble(s: &mut TcpStream, key: &DevtoolsKey) -> bool {
    let mut buf = [0u8; PREAMBLE_LEN];
    if s.read_exact(&mut buf).await.is_err() {
        return false;
    }
    constant_time_eq(&buf, &key.preamble())
}

/// Equality of two byte strings of the same length without an early exit.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::io::AsyncWriteExt;

    const KEY: &str = "4f1c2e9a0b7d36588e21a9c4d0f3b6e7a5c8d1e2f3a4b5c6d7e8f90123456789";
    const OTHER: &str = "4f1c2e9a0b7d36588e21a9c4d0f3b6e7a5c8d1e2f3a4b5c6d7e8f90123456788";

    /// A Chrome stand-in that records whether anyone connected and echoes what it reads.
    async fn upstream() -> (SocketAddr, Arc<AtomicBool>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let contacted = Arc::new(AtomicBool::new(false));
        let c = contacted.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                c.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, contacted)
    }

    async fn forwarder(
        to: SocketAddr,
        tweak: impl FnOnce(&mut ForwardConfig),
    ) -> (SocketAddr, Arc<ForwardStats>, CancellationToken) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut cfg = ForwardConfig::new(to, DevtoolsKey::parse(KEY).unwrap());
        cfg.preamble_timeout = Duration::from_millis(300);
        tweak(&mut cfg);
        let stats = Arc::new(ForwardStats::default());
        let stop = CancellationToken::new();
        tokio::spawn(serve(l, cfg, stats.clone(), stop.clone()));
        (addr, stats, stop)
    }

    /// What the client reads after sending `bytes` (and keeping the connection open): the bytes
    /// until the forwarder closes, or `None` when it is still open after `wait`.
    async fn exchange(addr: SocketAddr, bytes: &[u8], wait: Duration) -> Option<Vec<u8>> {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let _ = c.write_all(bytes).await;
        let mut got = Vec::new();
        let read = tokio::time::timeout(wait, async {
            let mut buf = [0u8; 1024];
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await;
        read.is_ok().then_some(got)
    }

    fn preamble(key: &str) -> Vec<u8> {
        format!("FSDT1 {key}\n").into_bytes()
    }

    #[tokio::test]
    async fn the_right_key_relays_both_ways() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut msg = preamble(KEY);
        msg.extend_from_slice(b"GET /json/version HTTP/1.1\r\n\r\n");
        c.write_all(&msg).await.unwrap();
        let mut buf = [0u8; 30];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET /json/version HTTP/1.1\r\n\r\n");
        assert!(contacted.load(Ordering::SeqCst));
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 1);
        // The preamble itself is not relayed: the echo starts with the request.
        c.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        c.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"x");
    }

    #[tokio::test]
    async fn the_key_check_closes_everything_else_without_a_byte() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let wait = Duration::from_secs(2);
        let long = format!("{KEY}0");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("wrong key", preamble(OTHER)),
            ("short key then a request", {
                let mut v = preamble(&KEY[..63]);
                v.extend_from_slice(b"GET /json/version HTTP/1.1\r\n\r\n");
                v
            }),
            (
                "extra bytes before the newline",
                format!("FSDT1 {KEY}x\n").into_bytes(),
            ),
            ("oversized line", preamble(&long)),
            ("uppercase key", preamble(&KEY.to_uppercase())),
            (
                "no prefix",
                format!("{KEY}\nGET / HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            ("other prefix", format!("FSDT2 {KEY}\n").into_bytes()),
            ("CRLF", format!("FSDT1 {KEY}\r\n").into_bytes()),
            (
                "plain HTTP",
                b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            ),
            (
                "no newline, then silence",
                format!("FSDT1 {KEY}").into_bytes(),
            ),
            ("nothing", Vec::new()),
        ];
        let n = cases.len() as u64;
        for (name, bytes) in cases {
            let got = exchange(addr, &bytes, wait).await;
            assert_eq!(got, Some(Vec::new()), "{name}: closed with zero bytes");
        }
        assert!(
            !contacted.load(Ordering::SeqCst),
            "Chrome was never contacted"
        );
        assert_eq!(stats.refused.load(Ordering::SeqCst), n);
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_slow_preamble_runs_into_the_timeout() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let p = preamble(KEY);
        c.write_all(&p[..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = c.write_all(&p[10..]).await;
        let _ = c.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert!(!contacted.load(Ordering::SeqCst));
        assert_eq!(stats.refused.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn connections_over_the_limit_are_closed() {
        let (to, _) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |c| {
            c.max_pending = 2;
            c.preamble_timeout = Duration::from_secs(5);
        })
        .await;
        let _a = TcpStream::connect(addr).await.unwrap();
        let _b = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = exchange(addr, &preamble(KEY), Duration::from_secs(2)).await;
        assert_eq!(got, Some(Vec::new()));
        assert_eq!(stats.busy.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_dead_chrome_closes_the_authenticated_connection() {
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let (addr, stats, _stop) = forwarder(dead, |_| {}).await;
        let got = exchange(addr, &preamble(KEY), Duration::from_secs(2)).await;
        assert_eq!(got, Some(Vec::new()));
        assert_eq!(stats.upstream_failed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn constant_time_eq_is_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
