//! Byte-level pass-through between two upgraded connections, with counters and close causes.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::{CloseCause, ConnInfo, ConnStats, ProxyHooks, Stop};

/// Read buffer per direction; with `write_all` awaited before the next read, this bounds what the
/// proxy holds for a slow reader (backpressure reaches the fast writer through TCP).
const BUF: usize = 32 * 1024;

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) to_browser: AtomicU64,
    pub(crate) to_client: AtomicU64,
    /// Who sent the first WebSocket close frame: [`NOBODY`], [`CLIENT`] or [`BROWSER`].
    pub(crate) first_close: AtomicU8,
}

pub(crate) const NOBODY: u8 = 0;
pub(crate) const CLIENT: u8 = 1;
pub(crate) const BROWSER: u8 = 2;

/// Follows WebSocket frame headers in one direction without touching the bytes, to tell who
/// started the close handshake: the server closes TCP first whoever started it (RFC 6455
/// §7.1.1), so the TCP order alone would blame the browser.
#[derive(Debug, Default)]
pub(crate) struct CloseWatch {
    hdr: [u8; 14],
    hdr_len: usize,
    skip: u64,
}

impl CloseWatch {
    /// Feeds the next bytes of the stream; true once a close frame header was seen.
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            if self.skip > 0 {
                let k = self.skip.min(data.len() as u64);
                self.skip -= k;
                data = &data[k as usize..];
                continue;
            }
            self.hdr[self.hdr_len] = data[0];
            self.hdr_len += 1;
            data = &data[1..];
            if self.hdr_len < 2 {
                continue;
            }
            let len7 = self.hdr[1] & 0x7f;
            let ext = match len7 {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            let mask = if self.hdr[1] & 0x80 != 0 { 4 } else { 0 };
            if self.hdr_len < 2 + ext + mask {
                continue;
            }
            if self.hdr[0] & 0x0f == 0x8 {
                return true;
            }
            self.skip = match len7 {
                126 => u64::from(u16::from_be_bytes([self.hdr[2], self.hdr[3]])),
                127 => u64::from_be_bytes(self.hdr[2..10].try_into().unwrap_or([0; 8])),
                n => u64::from(n),
            };
            self.hdr_len = 0;
        }
        false
    }
}

/// Calls `on_close` exactly once: with the recorded cause, or [`CloseCause::Shutdown`] when the
/// task is dropped before it finished (runtime shutdown).
pub(crate) struct CloseGuard {
    hooks: Arc<dyn ProxyHooks>,
    conn: ConnInfo,
    opened: Instant,
    pub(crate) counters: Counters,
    cause: Option<CloseCause>,
}

impl CloseGuard {
    /// Calls `on_open` and starts the clock.
    pub(crate) fn open(hooks: Arc<dyn ProxyHooks>, conn: ConnInfo) -> Self {
        hooks.on_open(&conn);
        Self {
            hooks,
            conn,
            opened: Instant::now(),
            counters: Counters::default(),
            cause: None,
        }
    }

    pub(crate) fn finish(mut self, cause: CloseCause) {
        self.cause = Some(cause);
    }
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        let cause = self.cause.unwrap_or(CloseCause::Shutdown);
        let stats = ConnStats {
            bytes_to_browser: self.counters.to_browser.load(Ordering::Relaxed),
            bytes_to_client: self.counters.to_client.load(Ordering::Relaxed),
            duration: self.opened.elapsed(),
        };
        tracing::debug!(
            session = %self.conn.session,
            cause = cause.as_str(),
            to_browser = stats.bytes_to_browser,
            to_client = stats.bytes_to_client,
            "proxied connection closed"
        );
        self.hooks.on_close(&self.conn, stats, cause);
    }
}

enum End {
    Eof,
    ReadErr(io::Error),
    WriteErr(io::Error),
}

async fn pump<R, W>(r: &mut R, w: &mut W, n: &AtomicU64, side: u8, first_close: &AtomicU8) -> End
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; BUF];
    let mut watch = Some(CloseWatch::default());
    loop {
        let k = match r.read(&mut buf).await {
            Ok(0) => {
                let _ = w.shutdown().await;
                return End::Eof;
            }
            Ok(k) => k,
            Err(e) => return End::ReadErr(e),
        };
        if let Some(w) = watch.as_mut()
            && w.feed(&buf[..k])
        {
            let _ =
                first_close.compare_exchange(NOBODY, side, Ordering::Relaxed, Ordering::Relaxed);
            watch = None;
        }
        if let Err(e) = w.write_all(&buf[..k]).await {
            return End::WriteErr(e);
        }
        if let Err(e) = w.flush().await {
            return End::WriteErr(e);
        }
        n.fetch_add(k as u64, Ordering::Relaxed);
    }
}

/// Copies bytes both ways until one side ends or `stop` fires and returns the cause.
///
/// A clean end (EOF) of one direction is forwarded as a TCP half-close and the other direction
/// gets `grace` to drain (the peer's WebSocket close frame); an I/O error or a stop signal drops
/// both connections at once (the caller drops the streams on return).
pub(crate) async fn run<C, U>(
    client: C,
    upstream: U,
    stop: &Stop,
    grace: Duration,
    counters: &Counters,
) -> CloseCause
where
    C: AsyncRead + AsyncWrite,
    U: AsyncRead + AsyncWrite,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let up = pump(
        &mut cr,
        &mut uw,
        &counters.to_browser,
        CLIENT,
        &counters.first_close,
    );
    let down = pump(
        &mut ur,
        &mut cw,
        &counters.to_client,
        BROWSER,
        &counters.first_close,
    );
    let client_closing = || counters.first_close.load(Ordering::Relaxed) == CLIENT;
    let stopped = stop.fired();
    tokio::pin!(up, down, stopped);

    let client_first = tokio::select! {
        biased;
        c = &mut stopped => return c,
        e = &mut up => {
            let cause = match &e {
                End::Eof | End::ReadErr(_) => CloseCause::ClientClosed,
                End::WriteErr(_) => CloseCause::UpstreamError,
            };
            if let End::ReadErr(err) | End::WriteErr(err) = e {
                tracing::debug!(error = %err, "client-to-browser copy failed");
                return cause;
            }
            true
        }
        e = &mut down => {
            let cause = match &e {
                _ if client_closing() => CloseCause::ClientClosed,
                End::Eof => CloseCause::UpstreamClosed,
                End::ReadErr(_) => CloseCause::UpstreamError,
                End::WriteErr(_) => CloseCause::ClientClosed,
            };
            if let End::ReadErr(err) | End::WriteErr(err) = e {
                tracing::debug!(error = %err, "browser-to-client copy failed");
                return cause;
            }
            false
        }
    };
    let drain = async {
        if client_first {
            (&mut down).await;
        } else {
            (&mut up).await;
        }
    };
    tokio::select! {
        biased;
        c = &mut stopped => return c,
        _ = drain => {}
        _ = tokio::time::sleep(grace) => {}
    }
    if client_first || client_closing() {
        CloseCause::ClientClosed
    } else {
        CloseCause::UpstreamClosed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio_util::sync::CancellationToken;

    fn frame(opcode: u8, masked: bool, len: usize) -> Vec<u8> {
        let mut f = vec![0x80 | opcode];
        let m = if masked { 0x80 } else { 0 };
        match len {
            0..=125 => f.push(m | len as u8),
            126..=65535 => {
                f.push(m | 126);
                f.extend_from_slice(&(len as u16).to_be_bytes());
            }
            _ => {
                f.push(m | 127);
                f.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        if masked {
            f.extend_from_slice(&[1, 2, 3, 4]);
        }
        f.extend(std::iter::repeat_n(0x88, len));
        f
    }

    #[test]
    fn close_watch_follows_frames() {
        let mut stream = Vec::new();
        for (op, len) in [(1, 5), (2, 300), (2, 70_000), (9, 0), (1, 125), (1, 126)] {
            stream.extend(frame(op, true, len));
        }
        let mut w = CloseWatch::default();
        assert!(!w.feed(&stream));
        let close = frame(8, true, 2);
        for chunk in [1, 2, 3, 7] {
            let mut w = CloseWatch::default();
            let mut all = stream.clone();
            all.extend(&close);
            let seen = all.chunks(chunk).any(|c| w.feed(c));
            assert!(seen, "chunk {chunk}");
            let mut w = CloseWatch::default();
            assert!(!stream.chunks(chunk).any(|c| w.feed(c)), "chunk {chunk}");
        }
        assert!(CloseWatch::default().feed(&frame(8, false, 0)));
    }

    #[tokio::test]
    async fn counts_and_client_close() {
        let (client_far, client_near) = duplex(1024);
        let (up_near, up_far) = duplex(1024);
        let counters = Counters::default();
        let stop = Stop::default();
        let (mut cf, mut uf) = (client_far, up_far);
        let tunnel = run(
            client_near,
            up_near,
            &stop,
            Duration::from_secs(5),
            &counters,
        );
        let peers = async {
            cf.write_all(b"hello").await.unwrap();
            let mut b = [0u8; 5];
            uf.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"hello");
            uf.write_all(b"pong!!").await.unwrap();
            let mut b = [0u8; 6];
            cf.read_exact(&mut b).await.unwrap();
            cf.shutdown().await.unwrap();
            let mut rest = Vec::new();
            uf.read_to_end(&mut rest).await.unwrap();
            uf.shutdown().await.unwrap();
        };
        let (cause, ()) = tokio::join!(tunnel, peers);
        assert_eq!(cause, CloseCause::ClientClosed);
        assert_eq!(counters.to_browser.load(Ordering::Relaxed), 5);
        assert_eq!(counters.to_client.load(Ordering::Relaxed), 6);
    }

    #[tokio::test]
    async fn upstream_close_then_grace() {
        let (client_far, client_near) = duplex(1024);
        let (up_near, up_far) = duplex(1024);
        let counters = Counters::default();
        let stop = Stop::default();
        let mut uf = up_far;
        uf.shutdown().await.unwrap();
        let start = Instant::now();
        let cause = run(
            client_near,
            up_near,
            &stop,
            Duration::from_millis(50),
            &counters,
        )
        .await;
        assert_eq!(cause, CloseCause::UpstreamClosed);
        assert!(start.elapsed() >= Duration::from_millis(50));
        drop(client_far);
    }

    #[tokio::test]
    async fn stop_signals_map_to_causes() {
        for (which, want) in [
            (0, CloseCause::Shutdown),
            (1, CloseCause::SessionEnded),
            (2, CloseCause::MaxTtl),
        ] {
            let (_cf, cn) = duplex(64);
            let (un, _uf) = duplex(64);
            let stop = Stop {
                shutdown: CancellationToken::new(),
                session_ended: CancellationToken::new(),
                deadline: (which == 2).then(|| Instant::now() + Duration::from_millis(10)),
            };
            match which {
                0 => stop.shutdown.cancel(),
                1 => stop.session_ended.cancel(),
                _ => {}
            }
            let c = Counters::default();
            assert_eq!(run(cn, un, &stop, Duration::from_secs(5), &c).await, want);
        }
    }
}
