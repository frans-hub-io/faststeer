//! The CDP browser and page WebSockets: both sides terminated, every client message parsed and
//! filtered, browser messages relayed as they are.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Body;
use http::header::{
    CONNECTION, HOST, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{Request, Response, StatusCode};
use http_body_util::Empty;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Utf8Bytes;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{CloseCode, Control, Data, OpCode};

use super::inspect::{ClientMessage, NOT_A_COMMAND, POLICY_PREFIX, check_client_message};
use super::{CdpTarget, WsPath, browser_ws_path};
use crate::budget::BudgetKey;
use crate::frames::{
    CopyError, Event, FrameError, FrameReader, FrameWriter, MessageLimits, MessageReader, Peer,
    close_message, frame, text_frame, transfer_time,
};
use crate::playwright::{Handshake, upstream_handshake};
use crate::tunnel::{CloseGuard, Counters};
use crate::upgrade::{UpgradeOutcome, accept_key, check_client_request, text};
use crate::{CloseCause, ConnInfo, ProxyError, ProxyHooks, ProxyLimits, Stop};

const CDP_HINT: &str =
    "connect with a CDP client such as Puppeteer or Playwright's chromium.connectOverCDP().";

/// Close reason for binary client messages.
pub const BINARY_REASON: &str =
    "binary WebSocket messages are not accepted; send CDP commands as text";

pub(crate) enum UpstreamFailure {
    Rejected(u16),
    Failed(String),
}

/// Opens a WebSocket to the pod: the browser's own socket, or the one of a page.
pub(crate) async fn connect_upstream(
    addr: SocketAddr,
    p: &WsPath,
    limits: ProxyLimits,
) -> Result<TokioIo<Upgraded>, UpstreamFailure> {
    let path = match p {
        WsPath::Browser => browser_ws_path(addr, limits.handshake_timeout)
            .await
            .map_err(|e| match e {
                ProxyError::Status(s) => UpstreamFailure::Rejected(s),
                e => UpstreamFailure::Failed(e.to_string()),
            })?,
        WsPath::Page(id) => format!("/devtools/page/{id}"),
    };
    let bad = || UpstreamFailure::Failed("the WebSocket handshake failed".into());
    let key = generate_key();
    let req = Request::get(path)
        .header(HOST, addr.to_string())
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_VERSION, "13")
        .header(SEC_WEBSOCKET_KEY, &key)
        .body(Empty::new())
        .map_err(|_| bad())?;
    match upstream_handshake(addr, req, limits).await {
        Ok(Handshake::Accepted { io, headers })
            if headers.get(SEC_WEBSOCKET_ACCEPT) == Some(&accept_key(key.as_bytes()))
                && !headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
                && !headers.contains_key(SEC_WEBSOCKET_PROTOCOL) =>
        {
            Ok(TokioIo::new(io))
        }
        Ok(Handshake::Accepted { .. }) => Err(bad()),
        Ok(Handshake::Rejected { status, .. }) => Err(UpstreamFailure::Rejected(status.as_u16())),
        Err(e) => Err(UpstreamFailure::Failed(e.to_string())),
    }
}

/// Proxies a CDP WebSocket (browser or page socket) to the session pod.
///
/// Call it from the route handler with the whole request (the hyper upgrade handle lives in its
/// extensions; do not use axum's `WebSocketUpgrade` extractor). The pod handshake runs first:
/// for [`WsPath::Browser`] the real path comes from the pod's `/json/version`; the client gets
/// `101` only after the pod accepted. Then, in a spawned task:
///
/// - every client text message goes through [`check_client_message`]: forwarded, forwarded
///   rewritten, or answered with a CDP error (`on_blocked`; the browser never sees it); a
///   message that is not a CDP command, or a binary message, closes the client with `1008`;
/// - client messages above `max_messages_per_second` are delayed, never dropped;
/// - a client message is read whole, within `t.budget`; without room for it in time the client
///   is closed with `1013`;
/// - browser messages are passed on frame by frame through a fixed buffer, whatever their size,
///   and a slow reader slows the writer (TCP backpressure);
/// - a message over the size limit closes the client with `1009`; `stop` closes it with `1001`;
///   a failed browser connection with `1011`; a close from either side is passed to the other.
///
/// The response carries an [`UpgradeOutcome`] extension; pod failures are `502`/`504`, an
/// unknown page target `404`. A bare `CancellationToken` can be passed as `stop`.
pub async fn proxy_ws<B>(
    mut req: Request<B>,
    t: CdpTarget,
    p: WsPath,
    c: ConnInfo,
    hooks: Arc<dyn ProxyHooks>,
    limits: ProxyLimits,
    stop: impl Into<Stop>,
) -> Response<Body> {
    let stop = stop.into();
    let accept = match check_client_request(&req, CDP_HINT) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(client_upgrade) = req.extensions_mut().remove::<OnUpgrade>() else {
        tracing::error!("proxy_ws called without a hyper upgrade handle");
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FastSteer: this connection cannot be upgraded to a WebSocket.",
            UpgradeOutcome::Internal,
        );
    };
    drop(req);
    let result = tokio::select! {
        biased;
        cause = stop.fired() => {
            let msg = match cause {
                CloseCause::Shutdown => "FastSteer: the broker is shutting down; connect again.",
                _ => "FastSteer: the session ended before the browser accepted the connection.",
            };
            return text(StatusCode::SERVICE_UNAVAILABLE, msg, UpgradeOutcome::Stopped(cause));
        }
        r = tokio::time::timeout(limits.handshake_timeout, connect_upstream(t.addr, &p, limits)) => r,
    };
    let upstream = match result {
        Err(_) => {
            tracing::warn!(session = %c.session, "browser WebSocket handshake timed out");
            return text(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "FastSteer: the browser of session {} did not answer the WebSocket handshake within {} seconds.",
                    c.session,
                    limits.handshake_timeout.as_secs()
                ),
                UpgradeOutcome::UpstreamFailed,
            );
        }
        Ok(Err(UpstreamFailure::Rejected(status))) => {
            tracing::info!(session = %c.session, status, "browser refused the WebSocket");
            let (code, msg) = match (&p, status) {
                (WsPath::Page(_), 400..=499) => (
                    StatusCode::NOT_FOUND,
                    format!(
                        "FastSteer: the browser of session {} has no page target with this id.",
                        c.session
                    ),
                ),
                _ => (
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "FastSteer: the browser of session {} refused the WebSocket (HTTP {status}).",
                        c.session
                    ),
                ),
            };
            return text(code, &msg, UpgradeOutcome::UpstreamRejected(status));
        }
        Ok(Err(UpstreamFailure::Failed(reason))) => {
            tracing::warn!(session = %c.session, reason = %reason, "browser WebSocket failed");
            return text(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "FastSteer: could not connect to the browser of session {}: {reason}.",
                    c.session
                ),
                UpgradeOutcome::UpstreamFailed,
            );
        }
        Ok(Ok(ws)) => ws,
    };
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = r.headers_mut();
    h.insert(UPGRADE, HeaderValue::from_static("websocket"));
    h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(SEC_WEBSOCKET_ACCEPT, accept);
    r.extensions_mut().insert(UpgradeOutcome::Upgraded);

    let guard = CloseGuard::open(hooks.clone(), c.clone());
    tokio::spawn(async move {
        let (ur, uw) = tokio::io::split(upstream);
        let ur = FrameReader::new(ur, Peer::Server);
        let mut uw = FrameWriter::new(uw);
        let client = tokio::select! {
            biased;
            cause = stop.fired() => {
                let close = close_message(None, Peer::Server);
                let _ = tokio::time::timeout(limits.close_grace, uw.send(close)).await;
                return guard.finish(cause);
            }
            u = client_upgrade => match u {
                Ok(u) => TokioIo::new(u),
                Err(_) => return guard.finish(CloseCause::ClientClosed),
            },
        };
        let (cr, cw) = tokio::io::split(client);
        let cr = MessageReader::new(
            cr,
            Peer::Client,
            t.budget.clone(),
            BudgetKey {
                session: c.session.clone(),
                team: c.team.clone(),
            },
            MessageLimits {
                max: t.policy.max_client_message,
                charge: |n| n,
                skip_large: false,
            },
        );
        let cause = relay(
            (cr, FrameWriter::new(cw)),
            (ur, uw),
            Relay {
                target: &t,
                stop: &stop,
                grace: limits.close_grace,
                counters: &guard.counters,
                hooks: &*hooks,
                conn: &c,
            },
        )
        .await;
        tracing::debug!(session = %c.session, cause = cause.as_str(), "CDP connection closed");
        guard.finish(cause);
    });
    r
}

struct Relay<'a> {
    target: &'a CdpTarget,
    stop: &'a Stop,
    grace: Duration,
    counters: &'a Counters,
    hooks: &'a dyn ProxyHooks,
    conn: &'a ConnInfo,
}

enum Ended {
    Stopped(CloseCause),
    ClientClose(Option<CloseFrame>),
    ClientGone,
    ClientTooLarge,
    ClientSlow,
    Busy,
    Policy(&'static str),
    UpstreamClose(Option<CloseFrame>),
    UpstreamEof,
    UpstreamTooLarge,
    UpstreamFailed,
}

fn close_frame(code: CloseCode, reason: String) -> Option<CloseFrame> {
    let mut reason = reason;
    if reason.len() > 123 {
        let mut cut = 123;
        while !reason.is_char_boundary(cut) {
            cut -= 1;
        }
        reason.truncate(cut);
    }
    Some(CloseFrame {
        code,
        reason: Utf8Bytes::from(reason),
    })
}

/// Paces a connection to at most `rate` messages per one-second window.
struct Pacer {
    rate: u32,
    window: Instant,
    count: u32,
}

impl Pacer {
    fn new(rate: u32) -> Self {
        Self {
            rate: rate.max(1),
            window: Instant::now(),
            count: 0,
        }
    }

    async fn admit(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.count = 0;
        }
        if self.count >= self.rate {
            tokio::time::sleep_until(self.window + Duration::from_secs(1)).await;
            self.window = Instant::now();
            self.count = 0;
        }
        self.count += 1;
    }
}

impl From<FrameError> for Ended {
    /// A failed read from the client.
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Gone | FrameError::Protocol => Ended::ClientGone,
            FrameError::TooLarge => Ended::ClientTooLarge,
            FrameError::Slow => Ended::ClientSlow,
            FrameError::Busy => Ended::Busy,
        }
    }
}

/// Client to browser: every command checked, then sent in one frame.
async fn commands<C, U>(
    cr: &mut MessageReader<C>,
    cw: &Mutex<FrameWriter<impl AsyncWrite + Unpin>>,
    uw: &Mutex<FrameWriter<U>>,
    r: &Relay<'_>,
) -> Ended
where
    C: AsyncRead + Unpin,
    U: AsyncWrite + Unpin,
{
    let policy = &*r.target.policy;
    let mut pacer = Pacer::new(policy.max_messages_per_second);
    loop {
        pacer.admit().await;
        let msg = match cr.next().await {
            Ok(Event::Text(t)) => t,
            Ok(Event::Ping(p)) => {
                let pong = frame(OpCode::Control(Control::Pong), &p, Peer::Client);
                if cw.lock().await.send(pong).await.is_err() {
                    return Ended::ClientGone;
                }
                continue;
            }
            Ok(Event::Close(f)) => return Ended::ClientClose(f),
            Ok(Event::Binary) => return Ended::Policy(BINARY_REASON),
            Ok(Event::Skipped) => return Ended::ClientTooLarge,
            Err(e) => return e.into(),
        };
        let n = msg.len() as u64;
        let checked = {
            let _turn = r.target.budget.check_turn(msg.len()).await;
            match msg.text() {
                Some(t) => check_client_message(t, policy),
                None => ClientMessage::Invalid(NOT_A_COMMAND),
            }
        };
        let (out, _reserved) = match checked {
            ClientMessage::Forward { navigation } => {
                if let Some((url, via)) = navigation {
                    r.hooks.on_navigation(r.conn, &url, via);
                }
                let (f, reserved) = msg.into_frame(Peer::Server);
                (f, Some(reserved))
            }
            ClientMessage::Rewritten { text } => (text_frame(&text, Peer::Server), None),
            ClientMessage::Blocked {
                method,
                reason,
                reply,
            } => {
                tracing::info!(session = %r.conn.session, method, "CDP command blocked");
                r.hooks.on_blocked(r.conn, method, &reason);
                drop(msg);
                let reply = text_frame(&reply, Peer::Client);
                if cw.lock().await.send(reply).await.is_err() {
                    return Ended::ClientGone;
                }
                continue;
            }
            ClientMessage::Invalid(why) => return Ended::Policy(why),
        };
        let mut uw = uw.lock().await;
        match tokio::time::timeout(transfer_time(n), uw.send(out)).await {
            Ok(Ok(())) => {}
            _ => return Ended::UpstreamFailed,
        }
        r.counters.to_browser.fetch_add(n, Ordering::Relaxed);
    }
}

/// Browser to client: frames passed on as they arrive. The client's writer stays locked for a
/// whole message, so an answer of the broker never lands inside one.
async fn answers<U, C>(
    ur: &mut FrameReader<U>,
    cw: &Mutex<FrameWriter<C>>,
    uw: &Mutex<FrameWriter<impl AsyncWrite + Unpin>>,
    r: &Relay<'_>,
) -> Ended
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let failed = |e| match e {
        FrameError::Gone => Ended::UpstreamEof,
        _ => Ended::UpstreamFailed,
    };
    let max = r.target.policy.max_browser_message as u64;
    let mut writer = None;
    let mut size = 0u64;
    loop {
        let h = match ur.head().await {
            Ok(h) => h,
            Err(e) => return failed(e),
        };
        match h.op {
            OpCode::Data(d) => {
                if (d == Data::Continue) != writer.is_some() {
                    return Ended::UpstreamFailed;
                }
                size = size.saturating_add(h.len);
                if size > max {
                    return Ended::UpstreamTooLarge;
                }
                let w = match &mut writer {
                    Some(w) => w,
                    None => writer.insert(cw.lock().await),
                };
                match ur.copy_to(w).await {
                    Ok(()) => {}
                    Err(CopyError::Write) => return Ended::ClientGone,
                    Err(CopyError::Read(e)) => return failed(e),
                }
                r.counters.to_client.fetch_add(h.len, Ordering::Relaxed);
                if h.fin {
                    writer = None;
                    size = 0;
                }
            }
            OpCode::Control(Control::Close) => {
                return match ur.close(&h).await {
                    Ok(f) => Ended::UpstreamClose(f),
                    Err(e) => failed(e),
                };
            }
            OpCode::Control(Control::Ping) => match ur.control(&h).await {
                Ok(p) => {
                    // A command on its way keeps the connection alive as well as a pong.
                    if let Ok(mut w) = uw.try_lock() {
                        let pong = frame(OpCode::Control(Control::Pong), &p, Peer::Server);
                        if w.send(pong).await.is_err() {
                            return Ended::UpstreamFailed;
                        }
                    }
                }
                Err(e) => return failed(e),
            },
            OpCode::Control(_) => {
                if let Err(e) = ur.skip().await {
                    return failed(e);
                }
            }
        }
    }
}

async fn relay<C, U>(
    client: (
        MessageReader<tokio::io::ReadHalf<C>>,
        FrameWriter<tokio::io::WriteHalf<C>>,
    ),
    upstream: (
        FrameReader<tokio::io::ReadHalf<U>>,
        FrameWriter<tokio::io::WriteHalf<U>>,
    ),
    r: Relay<'_>,
) -> CloseCause
where
    C: AsyncRead + AsyncWrite,
    U: AsyncRead + AsyncWrite,
{
    let (mut cr, cw) = client;
    let (mut ur, uw) = upstream;
    let (cw, uw) = (Mutex::new(cw), Mutex::new(uw));
    let ended = tokio::select! {
        biased;
        c = r.stop.fired() => Ended::Stopped(c),
        e = commands(&mut cr, &cw, &uw, &r) => e,
        e = answers(&mut ur, &cw, &uw, &r) => e,
    };
    let (mut cw, mut uw) = (cw.into_inner(), uw.into_inner());
    let reason_stop = |c: CloseCause| match c {
        CloseCause::Shutdown => "FastSteer: the broker is shutting down",
        CloseCause::MaxTtl => "FastSteer: the session reached its max TTL",
        _ => "FastSteer: the session ended",
    };
    // Whether the side that closed first waits for an answer to its close frame.
    let client_closed = matches!(ended, Ended::ClientClose(_));
    let upstream_closed = matches!(ended, Ended::UpstreamClose(_));
    let upstream_gone = matches!(ended, Ended::UpstreamEof | Ended::UpstreamFailed);
    // What the client gets (None: nothing more to send), whether to wait for its close echo, and
    // the cause.
    let (to_client, cause): (Option<Option<CloseFrame>>, CloseCause) = match ended {
        Ended::Stopped(c) => (Some(close_frame(CloseCode::Away, reason_stop(c).into())), c),
        Ended::ClientClose(f) => (
            Some(f.filter(|f| f.code.is_allowed())),
            CloseCause::ClientClosed,
        ),
        Ended::ClientGone => (None, CloseCause::ClientClosed),
        Ended::ClientTooLarge => (
            Some(close_frame(
                CloseCode::Size,
                format!(
                    "FastSteer: a CDP message is larger than {} bytes",
                    r.target.policy.max_client_message
                ),
            )),
            CloseCause::MessageTooLarge,
        ),
        Ended::ClientSlow => (
            Some(close_frame(
                CloseCode::Policy,
                "FastSteer: a CDP message took too long to arrive".into(),
            )),
            CloseCause::PolicyViolation,
        ),
        Ended::Busy => {
            tracing::warn!(session = %r.conn.session, "no room for a CDP message in the message memory");
            (
                Some(close_frame(
                    CloseCode::Again,
                    "FastSteer: too many large messages at once; connect again".into(),
                )),
                CloseCause::Busy,
            )
        }
        Ended::Policy(why) => (
            Some(close_frame(
                CloseCode::Policy,
                format!("{POLICY_PREFIX}{why}"),
            )),
            CloseCause::PolicyViolation,
        ),
        Ended::UpstreamClose(f) => (
            Some(f.filter(|f| f.code.is_allowed())),
            CloseCause::UpstreamClosed,
        ),
        Ended::UpstreamEof => (
            Some(close_frame(
                CloseCode::Away,
                "FastSteer: the browser closed the connection".into(),
            )),
            CloseCause::UpstreamClosed,
        ),
        Ended::UpstreamTooLarge => (
            Some(close_frame(
                CloseCode::Size,
                format!(
                    "FastSteer: a browser message is larger than {} bytes",
                    r.target.policy.max_browser_message
                ),
            )),
            CloseCause::MessageTooLarge,
        ),
        Ended::UpstreamFailed => (
            Some(close_frame(
                CloseCode::Error,
                "FastSteer: the connection to the browser failed".into(),
            )),
            CloseCause::UpstreamError,
        ),
    };
    let deadline = Instant::now() + r.grace;
    // A frame the client got only in part must be finished before anything else can follow.
    let whole = !ur.mid_frame()
        || (!upstream_gone
            && matches!(
                tokio::time::timeout_at(deadline, ur.copy_to(&mut cw)).await,
                Ok(Ok(()))
            ));
    let client_side = async {
        if let Some(f) = to_client.filter(|_| whole)
            && cw
                .send(close_message(f.as_ref(), Peer::Client))
                .await
                .is_ok()
            && !client_closed
        {
            cr.frames.until_close().await;
        }
        cw.shutdown().await;
    };
    let upstream_side = async {
        if uw.send(close_message(None, Peer::Server)).await.is_ok() && !upstream_closed {
            ur.until_close().await;
        }
        uw.shutdown().await;
    };
    let _ =
        tokio::time::timeout_at(deadline, async { tokio::join!(client_side, upstream_side) }).await;
    cause
}
