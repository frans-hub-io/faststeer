//! The CDP browser and page WebSockets: both sides terminated, every client message parsed and
//! filtered, browser messages relayed as they are.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Body;
use futures::{SinkExt, StreamExt};
use http::header::{CONNECTION, HeaderValue, SEC_WEBSOCKET_ACCEPT, UPGRADE};
use http::{Request, Response, StatusCode};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::{CapacityError, Error as WsError, ProtocolError};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};

use super::inspect::{ClientMessage, POLICY_PREFIX, check_client_message};
use super::{CdpPolicy, CdpTarget, WsPath, browser_ws_path};
use crate::tunnel::{CloseGuard, Counters};
use crate::upgrade::{UpgradeOutcome, check_client_request, io_reason, text};
use crate::{CloseCause, ConnInfo, ProxyError, ProxyHooks, ProxyLimits, Stop};

const CDP_HINT: &str =
    "connect with a CDP client such as Puppeteer or Playwright's chromium.connectOverCDP().";

/// Close reason for binary client messages.
pub const BINARY_REASON: &str =
    "binary WebSocket messages are not accepted; send CDP commands as text";

enum UpstreamFailure {
    Rejected(u16),
    Failed(String),
}

fn ws_config(max: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max))
        .max_frame_size(Some(max))
}

async fn connect_upstream(
    addr: SocketAddr,
    p: &WsPath,
    policy: &CdpPolicy,
    limits: ProxyLimits,
) -> Result<WebSocketStream<TcpStream>, UpstreamFailure> {
    let path = match p {
        WsPath::Browser => browser_ws_path(addr, limits.handshake_timeout)
            .await
            .map_err(|e| match e {
                ProxyError::Status(s) => UpstreamFailure::Rejected(s),
                e => UpstreamFailure::Failed(e.to_string()),
            })?,
        WsPath::Page(id) => format!("/devtools/page/{id}"),
    };
    let tcp = tokio::time::timeout(limits.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| UpstreamFailure::Failed("connect timed out".into()))?
        .map_err(|e| UpstreamFailure::Failed(io_reason(&e)))?;
    let _ = tcp.set_nodelay(true);
    let uri = format!("ws://{addr}{path}");
    match tokio_tungstenite::client_async_with_config(
        uri,
        tcp,
        Some(ws_config(policy.max_browser_message)),
    )
    .await
    {
        Ok((ws, _)) => Ok(ws),
        Err(WsError::Http(r)) => Err(UpstreamFailure::Rejected(r.status().as_u16())),
        Err(_) => Err(UpstreamFailure::Failed(
            "the WebSocket handshake failed".into(),
        )),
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
/// - browser messages are relayed as they are; each direction awaits the write before reading
///   the next message, so a slow reader slows the writer (TCP backpressure), and no direction
///   buffers more than one message;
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
        r = tokio::time::timeout(limits.handshake_timeout, connect_upstream(t.addr, &p, &t.policy, limits)) => r,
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
        let mut upstream = upstream;
        let client = tokio::select! {
            biased;
            cause = stop.fired() => {
                let _ = tokio::time::timeout(limits.close_grace, upstream.close(None)).await;
                return guard.finish(cause);
            }
            u = client_upgrade => match u {
                Ok(u) => u,
                Err(_) => return guard.finish(CloseCause::ClientClosed),
            },
        };
        let client = WebSocketStream::from_raw_socket(
            TokioIo::new(client),
            Role::Server,
            Some(ws_config(t.policy.max_client_message)),
        )
        .await;
        let cause = relay(
            client,
            upstream,
            Relay {
                policy: &t.policy,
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
    policy: &'a CdpPolicy,
    stop: &'a Stop,
    grace: Duration,
    counters: &'a Counters,
    hooks: &'a dyn ProxyHooks,
    conn: &'a ConnInfo,
}

enum Ended {
    Stopped(CloseCause),
    ClientClose,
    ClientGone,
    ClientTooLarge,
    Policy(&'static str),
    UpstreamClose(Option<CloseFrame>),
    UpstreamEof,
    UpstreamTooLarge,
    UpstreamFailed,
}

fn is_capacity(e: &WsError) -> bool {
    matches!(e, WsError::Capacity(CapacityError::MessageTooLong { .. }))
}

/// The peer closed TCP without a close frame (Chrome exiting after `Browser.close`, a crash).
fn is_reset(e: &WsError) -> bool {
    matches!(
        e,
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake)
            | WsError::ConnectionClosed
            | WsError::AlreadyClosed
    )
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

async fn relay<C, U>(
    client: WebSocketStream<C>,
    upstream: WebSocketStream<U>,
    r: Relay<'_>,
) -> CloseCause
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (cw, mut cr) = client.split();
    let (mut uw, mut ur) = upstream.split();
    let cw = tokio::sync::Mutex::new(cw);

    let up = async {
        let mut pacer = Pacer::new(r.policy.max_messages_per_second);
        loop {
            let msg = match cr.next().await {
                None => return Ended::ClientGone,
                Some(Err(e)) if is_capacity(&e) => return Ended::ClientTooLarge,
                Some(Err(_)) => return Ended::ClientGone,
                Some(Ok(m)) => m,
            };
            let text = match msg {
                Message::Text(t) => t,
                Message::Binary(_) => return Ended::Policy(BINARY_REASON),
                Message::Close(_) => return Ended::ClientClose,
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
            };
            pacer.admit().await;
            let out = match check_client_message(text.as_str(), r.policy) {
                ClientMessage::Forward { navigation } => {
                    if let Some((url, via)) = navigation {
                        r.hooks.on_navigation(r.conn, &url, via);
                    }
                    text
                }
                ClientMessage::Rewritten { text } => Utf8Bytes::from(text),
                ClientMessage::Blocked {
                    method,
                    reason,
                    reply,
                } => {
                    tracing::info!(session = %r.conn.session, method, "CDP command blocked");
                    r.hooks.on_blocked(r.conn, method, &reason);
                    if cw.lock().await.send(Message::text(reply)).await.is_err() {
                        return Ended::ClientGone;
                    }
                    continue;
                }
                ClientMessage::Invalid(why) => return Ended::Policy(why),
            };
            let n = out.len() as u64;
            if uw.send(Message::Text(out)).await.is_err() {
                return Ended::UpstreamFailed;
            }
            r.counters.to_browser.fetch_add(n, Ordering::Relaxed);
        }
    };

    let down = async {
        loop {
            let msg = match ur.next().await {
                None => return Ended::UpstreamEof,
                Some(Err(e)) if is_capacity(&e) => return Ended::UpstreamTooLarge,
                Some(Err(e)) if is_reset(&e) => return Ended::UpstreamEof,
                Some(Err(_)) => return Ended::UpstreamFailed,
                Some(Ok(m)) => m,
            };
            match msg {
                Message::Text(_) | Message::Binary(_) => {
                    let n = msg.len() as u64;
                    if cw.lock().await.send(msg).await.is_err() {
                        return Ended::ClientGone;
                    }
                    r.counters.to_client.fetch_add(n, Ordering::Relaxed);
                }
                Message::Close(f) => return Ended::UpstreamClose(f),
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    };

    let ended = tokio::select! {
        biased;
        c = r.stop.fired() => Ended::Stopped(c),
        e = up => e,
        e = down => e,
    };
    let mut cw = cw.into_inner();
    let reason_stop = |c: CloseCause| match c {
        CloseCause::Shutdown => "FastSteer: the broker is shutting down",
        CloseCause::MaxTtl => "FastSteer: the session reached its max TTL",
        _ => "FastSteer: the session ended",
    };
    // What the client gets (None: nothing more to send), whether to wait for its close echo, and
    // the cause.
    let (to_client, cause): (Option<Option<CloseFrame>>, CloseCause) = match ended {
        Ended::Stopped(c) => (Some(close_frame(CloseCode::Away, reason_stop(c).into())), c),
        Ended::ClientClose => (Some(None), CloseCause::ClientClosed),
        Ended::ClientGone => (None, CloseCause::ClientClosed),
        Ended::ClientTooLarge => (
            Some(close_frame(
                CloseCode::Size,
                format!(
                    "FastSteer: a CDP message is larger than {} bytes",
                    r.policy.max_client_message
                ),
            )),
            CloseCause::MessageTooLarge,
        ),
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
                    r.policy.max_browser_message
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
    let client_side = async {
        if let Some(frame) = to_client {
            let _ = cw.send(Message::Close(frame)).await;
            while let Some(Ok(m)) = cr.next().await {
                if m.is_close() {
                    break;
                }
            }
        }
        let _ = cw.close().await;
    };
    let upstream_side = async {
        let _ = uw.send(Message::Close(None)).await;
        while let Some(Ok(m)) = ur.next().await {
            if m.is_close() {
                break;
            }
        }
        let _ = uw.close().await;
    };
    let _ = tokio::time::timeout(r.grace, async { tokio::join!(client_side, upstream_side) }).await;
    cause
}
