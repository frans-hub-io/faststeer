//! The DevTools forwarder of session pods (`faststeer devtools-forward`; S2-02, S2-11, S2-13).
//! Chrome binds its DevTools listener to loopback; this listens on the pod's addresses and relays
//! a connection to Chrome only after the peer passed the FSDT2 handshake
//! ([`faststeer_core::devtools`]):
//!
//! - on accept the forwarder writes `FSDT2 <64 hex nonce>\n`, a fresh nonce per connection;
//! - the peer must answer, within [`DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS`] of the accept, with
//!   exactly `<128 hex signature>\n`: the broker's Ed25519 signature of the nonce and this pod's
//!   UID, which verifies with the installation's public key.
//!
//! Anything else (a wrong signature, one for another pod or an earlier nonce, a malformed or
//! late answer, extra bytes before the newline) is closed without relaying and without writing
//! anything after the challenge. Nonces and signatures never appear in an error or a log line.
//!
//! S2-13: at most [`ForwardConfig::max_pending`] connections wait in the handshake. When a new
//! connection arrives at the limit, the *oldest* waiting one is closed, so unauthenticated
//! connections cannot keep the broker out: they last at most the handshake timeout, and the
//! broker's connection, which answers at once, is the newest. An evicted connection never relays,
//! even when its answer was valid.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faststeer_core::devtools::{DevtoolsPublicKey, Nonce, RESPONSE_LEN};
use faststeer_core::model::DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Default limit of connections relayed at the same time.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Default limit of connections in the handshake at the same time.
pub const DEFAULT_MAX_PENDING: usize = 32;

/// Settings of [`serve`].
#[derive(Clone, Debug)]
pub struct ForwardConfig {
    /// Chrome's loopback DevTools address.
    pub to: SocketAddr,
    /// The installation's public key the answers must verify with.
    pub public_key: DevtoolsPublicKey,
    /// This pod's UID, part of every signed message.
    pub pod_uid: String,
    /// How long a connection may take, from its accept, to answer the challenge.
    pub handshake_timeout: Duration,
    /// How long the connect to Chrome may take.
    pub connect_timeout: Duration,
    /// Connections relayed at the same time; an authenticated connection over it is closed.
    pub max_connections: usize,
    /// Connections in the handshake at the same time; at the limit a new one closes the oldest.
    pub max_pending: usize,
}

impl ForwardConfig {
    /// Defaults for `to`, `public_key` and `pod_uid`.
    pub fn new(to: SocketAddr, public_key: DevtoolsPublicKey, pod_uid: String) -> Self {
        Self {
            to,
            public_key,
            pod_uid,
            handshake_timeout: Duration::from_secs(DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS),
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
    /// Connections closed for a missing, late, malformed or wrong answer.
    pub refused: AtomicU64,
    /// Connections in the handshake closed because a newer one arrived at the pending limit.
    pub evicted: AtomicU64,
    /// Authenticated connections closed because [`ForwardConfig::max_connections`] were relayed.
    pub busy: AtomicU64,
    /// Authenticated connections whose connect to Chrome failed.
    pub upstream_failed: AtomicU64,
}

/// The connections in the handshake, oldest first.
struct Pending {
    max: usize,
    inner: Mutex<PendingInner>,
}

#[derive(Default)]
struct PendingInner {
    next: u64,
    queue: VecDeque<(u64, CancellationToken)>,
}

impl Pending {
    fn lock(&self) -> std::sync::MutexGuard<'_, PendingInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registers a new connection; at the limit the oldest one is removed and cancelled first.
    /// Returns its ticket and whether a connection was evicted.
    fn admit(self: &Arc<Self>) -> (Ticket, bool) {
        let token = CancellationToken::new();
        let mut p = self.lock();
        let mut evicted = false;
        while p.queue.len() >= self.max {
            if let Some((_, old)) = p.queue.pop_front() {
                old.cancel();
                evicted = true;
            }
        }
        let id = p.next;
        p.next = p.next.wrapping_add(1);
        p.queue.push_back((id, token.clone()));
        (
            Ticket {
                id,
                token,
                pending: self.clone(),
                open: true,
            },
            evicted,
        )
    }

    /// Removes `id`; whether it was still there (not evicted).
    fn remove(&self, id: u64) -> bool {
        let mut p = self.lock();
        match p.queue.iter().position(|(i, _)| *i == id) {
            Some(at) => {
                p.queue.remove(at);
                true
            }
            None => false,
        }
    }
}

/// A connection's place among the pending ones. Its slot is released by [`Ticket::finish`], by
/// an eviction, or when the ticket is dropped (a task that ends any other way).
struct Ticket {
    id: u64,
    token: CancellationToken,
    pending: Arc<Pending>,
    open: bool,
}

impl Ticket {
    /// Leaves the pending set. `false` when the connection was evicted meanwhile: it must not
    /// relay. The pending set's lock decides between this and an eviction.
    fn finish(&mut self) -> bool {
        self.open = false;
        self.pending.remove(self.id)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.open {
            self.pending.remove(self.id);
        }
    }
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
    let active = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let pending = Arc::new(Pending {
        max: cfg.max_pending.max(1),
        inner: Mutex::default(),
    });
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
        let (mut ticket, evicted) = pending.admit();
        if evicted {
            stats.evicted.fetch_add(1, Ordering::Relaxed);
        }
        let cfg = cfg.clone();
        let stats = stats.clone();
        let active = active.clone();
        tokio::spawn(async move {
            let mut client = client;
            let cancelled = ticket.token.clone();
            let ok = tokio::select! {
                _ = cancelled.cancelled() => false,
                r = tokio::time::timeout(cfg.handshake_timeout, handshake(&mut client, &cfg)) => {
                    matches!(r, Ok(true))
                }
            };
            if !ticket.finish() {
                // Evicted (the counter was taken at the eviction): never relays.
                return;
            }
            if !ok {
                stats.refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let Ok(_slot) = active.try_acquire_owned() else {
                stats.busy.fetch_add(1, Ordering::Relaxed);
                return;
            };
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

/// Writes a fresh challenge, reads exactly [`RESPONSE_LEN`] bytes (nothing past them) and
/// verifies them. A connection that ends early, or an RNG failure, is refused.
async fn handshake(s: &mut TcpStream, cfg: &ForwardConfig) -> bool {
    let Ok(nonce) = Nonce::generate() else {
        return false;
    };
    if s.write_all(&nonce.challenge()).await.is_err() {
        return false;
    }
    let mut answer = [0u8; RESPONSE_LEN];
    if s.read_exact(&mut answer).await.is_err() {
        return false;
    }
    cfg.public_key.verify(&cfg.pod_uid, &nonce, &answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use faststeer_core::devtools::{CHALLENGE_LEN, DevtoolsSigner};
    use std::sync::atomic::AtomicBool;

    const UID: &str = "c3a9f1d2-0b7e-4c55-8f21-9a4d0e3b6c71";
    const OTHER_UID: &str = "c3a9f1d2-0b7e-4c55-8f21-9a4d0e3b6c72";

    fn signer() -> DevtoolsSigner {
        DevtoolsSigner::from_seed(&[0x11; 32])
    }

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
        let mut cfg = ForwardConfig::new(to, signer().public_key().clone(), UID.into());
        cfg.handshake_timeout = Duration::from_millis(300);
        tweak(&mut cfg);
        let stats = Arc::new(ForwardStats::default());
        let stop = CancellationToken::new();
        tokio::spawn(serve(l, cfg, stats.clone(), stop.clone()));
        (addr, stats, stop)
    }

    /// Connects and reads the challenge.
    async fn open(addr: SocketAddr) -> (TcpStream, [u8; CHALLENGE_LEN]) {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut challenge = [0u8; CHALLENGE_LEN];
        c.read_exact(&mut challenge).await.unwrap();
        assert!(Nonce::parse_challenge(&challenge).is_some());
        (c, challenge)
    }

    /// What the client reads after the challenge when it sends `answer(challenge)` and keeps
    /// the connection open: the bytes until the forwarder closes, or `None` when it is still
    /// open after `wait`.
    async fn exchange(
        addr: SocketAddr,
        answer: impl FnOnce(&[u8; CHALLENGE_LEN]) -> Vec<u8>,
        wait: Duration,
    ) -> Option<Vec<u8>> {
        let (mut c, challenge) = open(addr).await;
        let _ = c.write_all(&answer(&challenge)).await;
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

    fn right(challenge: &[u8; CHALLENGE_LEN]) -> Vec<u8> {
        signer().answer(UID, challenge).unwrap().to_vec()
    }

    #[tokio::test]
    async fn the_right_handshake_relays_both_ways() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let (mut c, challenge) = open(addr).await;
        let mut msg = right(&challenge);
        msg.extend_from_slice(b"GET /json/version HTTP/1.1\r\n\r\n");
        c.write_all(&msg).await.unwrap();
        let mut buf = [0u8; 30];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET /json/version HTTP/1.1\r\n\r\n");
        assert!(contacted.load(Ordering::SeqCst));
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 1);
        // The answer itself is not relayed: the echo starts with the request.
        c.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        c.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"x");
    }

    /// S2-11: a recorded broker answer replayed on a new connection (a fresh nonce), an answer
    /// for another pod's UID, one from another key, malformed and late answers: all closed
    /// with nothing after the challenge, and Chrome is never contacted.
    #[tokio::test]
    async fn every_other_answer_is_closed_without_a_byte() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let wait = Duration::from_secs(2);

        // A capture of a good exchange.
        let (c, first) = open(addr).await;
        let recorded = right(&first);
        drop(c);
        let recorded2 = recorded.clone();

        let other_key = DevtoolsSigner::from_seed(&[0x22; 32]);
        type Answer = Box<dyn FnOnce(&[u8; CHALLENGE_LEN]) -> Vec<u8>>;
        let cases: Vec<(&str, Answer)> = vec![
            ("replayed answer", Box::new(move |_| recorded)),
            (
                "replayed answer and a request",
                Box::new(move |_| {
                    let mut v = recorded2;
                    v.extend_from_slice(b"GET /json/version HTTP/1.1\r\n\r\n");
                    v
                }),
            ),
            (
                "another pod's UID",
                Box::new(|c| signer().answer(OTHER_UID, c).unwrap().to_vec()),
            ),
            (
                "another key",
                Box::new(move |c| other_key.answer(UID, c).unwrap().to_vec()),
            ),
            (
                "extra bytes before the newline",
                Box::new(|c| {
                    let mut v = right(c);
                    v.insert(128, b'x');
                    v
                }),
            ),
            ("uppercase hex", Box::new(|c| right(c).to_ascii_uppercase())),
            (
                "CRLF",
                Box::new(|c| {
                    let mut v = right(c);
                    v.insert(128, b'\r');
                    v
                }),
            ),
            (
                "the challenge echoed",
                Box::new(|c| {
                    let mut v = c.to_vec();
                    v.extend_from_slice(&[b'0'; 58]);
                    v
                }),
            ),
            (
                "plain HTTP",
                Box::new(|_| b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
            ),
            (
                "no newline, then silence",
                Box::new(|c| right(c)[..128].to_vec()),
            ),
            ("nothing", Box::new(|_| Vec::new())),
        ];
        let n = cases.len() as u64;
        for (name, answer) in cases {
            let got = exchange(addr, answer, wait).await;
            assert_eq!(got, Some(Vec::new()), "{name}: closed with zero bytes");
        }
        assert!(
            !contacted.load(Ordering::SeqCst),
            "Chrome was never contacted"
        );
        // The capture's own connection closed without an answer.
        assert_eq!(stats.refused.load(Ordering::SeqCst), n + 1);
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_slow_answer_runs_into_the_timeout() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |_| {}).await;
        let (mut c, challenge) = open(addr).await;
        let a = right(&challenge);
        c.write_all(&a[..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = c.write_all(&a[10..]).await;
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

    /// S2-13 (the review's regression test): 64 idle connections to the forwarder with the
    /// default limits and timeout, then a correctly authenticating connection: relayed within
    /// 1 s. The idle ones were evicted oldest first.
    #[tokio::test]
    async fn s2_13_idle_connections_do_not_block_the_broker() {
        let (to, _) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |c| {
            c.handshake_timeout = Duration::from_secs(DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS);
        })
        .await;
        let mut idle = Vec::new();
        for _ in 0..64 {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        // Let the forwarder accept them all.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let relayed = tokio::time::timeout(Duration::from_secs(1), async {
            let (mut c, challenge) = open(addr).await;
            let mut msg = right(&challenge);
            msg.extend_from_slice(b"ping");
            c.write_all(&msg).await.unwrap();
            let mut buf = [0u8; 4];
            c.read_exact(&mut buf).await.unwrap();
            buf
        })
        .await;
        assert_eq!(relayed.ok().as_ref(), Some(b"ping"), "relayed within 1 s");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 1);
        assert_eq!(
            stats.evicted.load(Ordering::SeqCst),
            64 + 1 - DEFAULT_MAX_PENDING as u64
        );
        // The evicted connections got at most the challenge and then the close.
        let mut first = idle.remove(0);
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), first.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(
            got.is_empty() || got.len() == CHALLENGE_LEN,
            "{}",
            got.len()
        );
    }

    /// An evicted connection never relays, even with a valid answer, and the pending slots are
    /// released on every path: after evictions, refusals and timeouts the forwarder still has
    /// all of them.
    #[tokio::test]
    async fn evicted_connections_never_relay_and_slots_are_released() {
        let (to, contacted) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |c| {
            c.max_pending = 2;
            c.handshake_timeout = Duration::from_secs(5);
        })
        .await;
        let (mut a, challenge) = open(addr).await;
        let b = open(addr).await;
        let c = open(addr).await; // evicts a
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = a.write_all(&right(&challenge)).await;
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), a.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert!(!contacted.load(Ordering::SeqCst));
        assert_eq!(stats.evicted.load(Ordering::SeqCst), 1);

        // Wrong answers on the two pending ones free their slots without evictions.
        for (mut c, _) in [b, c] {
            c.write_all(&[b'0'; RESPONSE_LEN]).await.unwrap();
            let mut rest = Vec::new();
            let _ = c.read_to_end(&mut rest).await;
            assert!(rest.is_empty());
        }
        let got = exchange(
            addr,
            |c| {
                let mut v = right(c);
                v.extend_from_slice(b"ok");
                v
            },
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(got, None, "relayed and kept open");
        let (_d, _) = open(addr).await;
        assert_eq!(stats.evicted.load(Ordering::SeqCst), 1, "no slot leaked");
        assert_eq!(stats.refused.load(Ordering::SeqCst), 2);
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn authenticated_connections_over_the_relay_limit_are_closed() {
        let (to, _) = upstream().await;
        let (addr, stats, _stop) = forwarder(to, |c| c.max_connections = 1).await;
        let (mut c, challenge) = open(addr).await;
        c.write_all(&right(&challenge)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = exchange(addr, right, Duration::from_secs(2)).await;
        assert_eq!(got, Some(Vec::new()));
        assert_eq!(stats.busy.load(Ordering::SeqCst), 1);
        assert_eq!(stats.relayed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_dead_chrome_closes_the_authenticated_connection() {
        let dead = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let (addr, stats, _stop) = forwarder(dead, |_| {}).await;
        let got = exchange(addr, right, Duration::from_secs(2)).await;
        assert_eq!(got, Some(Vec::new()));
        assert_eq!(stats.upstream_failed.load(Ordering::SeqCst), 1);
    }
}
