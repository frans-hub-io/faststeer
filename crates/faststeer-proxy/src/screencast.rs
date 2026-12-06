//! The live-view client (`30-interfaces.md` §4.4, FS-R36): the broker's own CDP connection to a
//! session's browser that discovers page targets, attaches to one (flattened session), runs
//! `Page.startScreencast` and acknowledges frames at most `max_fps` times per second. Viewers
//! never talk to this connection; the server relays [`Frame`]s and [`TargetInfo`] lists.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use faststeer_core::config::LiveViewConfig;
use faststeer_core::ids::TargetId;
use faststeer_core::limits;
use faststeer_core::model::truncate_utf8;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;

use crate::ProxyError;
use crate::cdp::browser_ws_path;
use crate::upgrade::io_reason;

/// Largest message read on the live-view connection (frames are JPEG in base64).
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;
/// Page targets tracked at most; more are ignored.
pub const MAX_TARGETS: usize = 64;
/// Longest `url` and `title` kept for a target, in bytes.
pub const MAX_URL: usize = 2048;
/// Longest `title` kept for a target, in bytes.
pub const MAX_TITLE: usize = 256;

/// The CDP methods the live-view connection sends; anything else is refused before it is
/// written. None of them navigates, evaluates script, sends input or changes what the
/// session's own client sees.
pub const ALLOWED_METHODS: &[&str] = &[
    "Target.setDiscoverTargets",
    "Target.attachToTarget",
    "Target.detachFromTarget",
    "Page.startScreencast",
    "Page.stopScreencast",
    "Page.screencastFrameAck",
];

/// Whether the live-view connection may send `method` (exact name).
pub fn method_allowed(method: &str) -> bool {
    ALLOWED_METHODS.contains(&method)
}

/// Screencast settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveViewOptions {
    /// Frames per second at most (acks are paced to this).
    pub max_fps: u32,
    /// JPEG quality, 1-100.
    pub quality: u32,
    /// Largest frame width.
    pub max_width: u32,
    /// Largest frame height.
    pub max_height: u32,
    /// Discovery request plus WebSocket handshake.
    pub connect_timeout: Duration,
}

impl Default for LiveViewOptions {
    fn default() -> Self {
        Self::from(&LiveViewConfig::default())
    }
}

impl From<&LiveViewConfig> for LiveViewOptions {
    fn from(c: &LiveViewConfig) -> Self {
        Self {
            max_fps: limits::LIVE_VIEW_FPS.clamp(c.max_fps.into()) as u32,
            quality: c.quality.clamp(1, 100),
            max_width: limits::LIVE_VIEW_WIDTH.clamp(c.max_width.into()) as u32,
            max_height: limits::LIVE_VIEW_HEIGHT.clamp(c.max_height.into()) as u32,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

/// A page target of the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetInfo {
    /// Target id.
    pub id: TargetId,
    /// Full URL (at most 2 KiB); the server reduces it to the origin for non-owners.
    pub url: String,
    /// Title (at most 256 bytes).
    pub title: String,
    /// CDP target type (always `page` here).
    pub kind: String,
}

/// One JPEG frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The target it shows.
    pub target: TargetId,
    /// Device width in CSS pixels as Chrome reports it.
    pub width: u32,
    /// Device height in CSS pixels as Chrome reports it.
    pub height: u32,
    /// When the broker received it.
    pub at: SystemTime,
    /// The JPEG bytes.
    pub jpeg: Bytes,
}

/// What a running screencast produces. `frames` ends (`None`) when the browser connection ends
/// or the screencast is stopped. At most 2 frames wait in the channel plus the newest one held
/// back; older undelivered frames are dropped.
#[derive(Debug)]
pub struct Screencast {
    /// Frames of the selected target.
    pub frames: mpsc::Receiver<Frame>,
    /// Current page targets.
    pub targets: watch::Receiver<Vec<TargetInfo>>,
}

/// Steers a running screencast.
#[derive(Debug)]
pub struct ScreencastControl {
    cmds: mpsc::Sender<TargetId>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl ScreencastControl {
    /// Switches to another page target (ignored when the browser has no such page).
    pub async fn select(&self, t: TargetId) {
        let _ = self.cmds.send(t).await;
    }

    /// Stops the screencast and closes the browser connection (waits at most 5 s).
    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

/// Connects to the browser at `cdp_addr` (its `/json/version` names the browser socket) and
/// starts the screencast on the first page target; later pages can be chosen with
/// [`ScreencastControl::select`]. When the selected page closes, the next one is taken.
pub async fn start(
    cdp_addr: SocketAddr,
    opts: LiveViewOptions,
) -> Result<(Screencast, ScreencastControl), ProxyError> {
    let ws = tokio::time::timeout(
        opts.connect_timeout,
        connect(cdp_addr, opts.connect_timeout),
    )
    .await
    .map_err(|_| ProxyError::Timeout(opts.connect_timeout.as_secs().max(1)))??;
    let (frames_tx, frames) = mpsc::channel(limits::LIVE_VIEW_BUFFER.default as usize);
    let (targets_tx, targets) = watch::channel(Vec::new());
    let (cmds, cmd_rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let mut task = Task {
        ws,
        opts,
        next_id: 1,
        targets: Vec::new(),
        selected: None,
        attached: None,
        pending: HashMap::new(),
        ack_due: None,
        last_ack: Instant::now() - Duration::from_secs(1),
        latest: None,
        targets_tx,
    };
    task.send("Target.setDiscoverTargets", None, json!({"discover": true}))
        .await?;
    let c = cancel.clone();
    let handle = tokio::spawn(async move { task.run(cmd_rx, frames_tx, c).await });
    Ok((
        Screencast { frames, targets },
        ScreencastControl {
            cmds,
            cancel,
            task: handle,
        },
    ))
}

async fn connect(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<WebSocketStream<TcpStream>, ProxyError> {
    let path = browser_ws_path(addr, timeout).await?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| ProxyError::Connect(io_reason(&e)))?;
    let _ = tcp.set_nodelay(true);
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(format!("ws://{addr}{path}"), tcp, Some(cfg))
            .await
            .map_err(|_| ProxyError::WebSocket("the WebSocket handshake failed".into()))?;
    Ok(ws)
}

struct Ack {
    due: Instant,
    session: String,
    frame: i64,
}

struct Task {
    ws: WebSocketStream<TcpStream>,
    opts: LiveViewOptions,
    next_id: i64,
    targets: Vec<TargetInfo>,
    /// The page the viewer wants.
    selected: Option<TargetId>,
    /// The page attached and its flattened session id.
    attached: Option<(TargetId, String)>,
    /// `Target.attachToTarget` calls in flight.
    pending: HashMap<i64, TargetId>,
    ack_due: Option<Ack>,
    last_ack: Instant,
    latest: Option<Frame>,
    targets_tx: watch::Sender<Vec<TargetInfo>>,
}

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

impl Task {
    async fn send(
        &mut self,
        method: &str,
        session: Option<&str>,
        params: Value,
    ) -> Result<i64, ProxyError> {
        if !method_allowed(method) {
            return Err(ProxyError::BadResponse(
                "the live view may only send screencast and target discovery commands",
            ));
        }
        let id = self.next_id;
        self.next_id += 1;
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = Value::String(s.to_string());
        }
        self.ws
            .send(Message::text(m.to_string()))
            .await
            .map_err(|_| ProxyError::Closed)?;
        Ok(id)
    }

    fn interval(&self) -> Duration {
        Duration::from_millis(1000 / u64::from(self.opts.max_fps.max(1)))
    }

    async fn run(
        &mut self,
        mut cmds: mpsc::Receiver<TargetId>,
        frames: mpsc::Sender<Frame>,
        cancel: CancellationToken,
    ) {
        loop {
            let ack_at = self.ack_due.as_ref().map(|a| a.due);
            let has_frame = self.latest.is_some();
            let step: Result<(), ProxyError> = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(t) = cmds.recv() => self.select(t).await,
                permit = frames.reserve(), if has_frame => match permit {
                    Ok(p) => {
                        if let Some(f) = self.latest.take() {
                            p.send(f);
                        }
                        Ok(())
                    }
                    Err(_) => break,
                },
                _ = tokio::time::sleep_until(ack_at.unwrap_or_else(Instant::now)), if ack_at.is_some() => {
                    self.send_ack().await
                }
                m = self.ws.next() => match m {
                    Some(Ok(Message::Text(t))) => self.on_message(t.as_str()).await,
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => Ok(()),
                    Some(Err(_)) => break,
                },
            };
            if step.is_err() {
                break;
            }
            if frames.is_closed() {
                break;
            }
        }
        if let Some((_, s)) = self.attached.take() {
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                self.send("Page.stopScreencast", Some(&s), json!({})),
            )
            .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.ws.close(None)).await;
    }

    async fn send_ack(&mut self) -> Result<(), ProxyError> {
        if let Some(a) = self.ack_due.take() {
            self.last_ack = Instant::now();
            self.send(
                "Page.screencastFrameAck",
                Some(&a.session),
                json!({"sessionId": a.frame}),
            )
            .await?;
        }
        Ok(())
    }

    fn publish(&self) {
        self.targets_tx.send_replace(self.targets.clone());
    }

    async fn select(&mut self, t: TargetId) -> Result<(), ProxyError> {
        if !self.targets.iter().any(|x| x.id == t) {
            return Ok(());
        }
        if self.attached.as_ref().is_some_and(|(a, _)| *a == t) {
            self.selected = Some(t);
            return Ok(());
        }
        self.detach().await?;
        self.selected = Some(t.clone());
        let id = self
            .send(
                "Target.attachToTarget",
                None,
                json!({"targetId": t.as_str(), "flatten": true}),
            )
            .await?;
        self.pending.insert(id, t);
        Ok(())
    }

    async fn detach(&mut self) -> Result<(), ProxyError> {
        self.ack_due = None;
        self.latest = None;
        if let Some((_, s)) = self.attached.take() {
            self.send("Page.stopScreencast", Some(&s), json!({}))
                .await?;
            self.send("Target.detachFromTarget", None, json!({"sessionId": s}))
                .await?;
        }
        Ok(())
    }

    async fn pick_first(&mut self) -> Result<(), ProxyError> {
        if self.selected.is_none()
            && let Some(t) = self.targets.first().map(|t| t.id.clone())
        {
            self.select(t).await?;
        }
        Ok(())
    }

    async fn on_message(&mut self, text: &str) -> Result<(), ProxyError> {
        let Ok(v) = serde_json::from_str::<Value>(text) else {
            return Ok(());
        };
        if let Some(id) = v.get("id").and_then(Value::as_i64) {
            return self.on_response(id, &v).await;
        }
        let params = v.get("params").cloned().unwrap_or(Value::Null);
        match str_field(&v, "method").unwrap_or("") {
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                if let Some(info) = params.get("targetInfo") {
                    self.upsert(info);
                    self.publish();
                    self.pick_first().await?;
                }
            }
            "Target.targetDestroyed" => {
                if let Some(id) = str_field(&params, "targetId") {
                    self.targets.retain(|t| t.id.as_str() != id);
                    self.publish();
                    if self.selected.as_ref().is_some_and(|s| s.as_str() == id) {
                        self.selected = None;
                        self.attached = None;
                        self.ack_due = None;
                        self.latest = None;
                        self.pick_first().await?;
                    }
                }
            }
            "Target.detachedFromTarget" => {
                let sid = str_field(&params, "sessionId");
                if sid.is_some() && self.attached.as_ref().map(|(_, s)| s.as_str()) == sid {
                    self.attached = None;
                    self.selected = None;
                    self.ack_due = None;
                    self.pick_first().await?;
                }
            }
            "Page.screencastFrame" => self.on_frame(&v, &params).await?,
            _ => {}
        }
        Ok(())
    }

    async fn on_response(&mut self, id: i64, v: &Value) -> Result<(), ProxyError> {
        let Some(target) = self.pending.remove(&id) else {
            return Ok(());
        };
        let sid = v
            .get("result")
            .and_then(|r| str_field(r, "sessionId"))
            .map(str::to_string);
        match sid {
            Some(sid) if self.selected.as_ref() == Some(&target) => {
                self.attached = Some((target, sid.clone()));
                let o = self.opts;
                self.send(
                    "Page.startScreencast",
                    Some(&sid),
                    json!({
                        "format": "jpeg",
                        "quality": o.quality,
                        "maxWidth": o.max_width,
                        "maxHeight": o.max_height,
                        "everyNthFrame": 1
                    }),
                )
                .await?;
            }
            Some(sid) => {
                self.send("Target.detachFromTarget", None, json!({"sessionId": sid}))
                    .await?;
            }
            None => {
                if self.selected.as_ref() == Some(&target) {
                    self.selected = None;
                }
            }
        }
        Ok(())
    }

    fn upsert(&mut self, info: &Value) {
        if str_field(info, "type") != Some("page") {
            return;
        }
        let Some(id) = str_field(info, "targetId").and_then(|s| TargetId::parse(s).ok()) else {
            return;
        };
        let t = TargetInfo {
            id,
            url: truncate_utf8(str_field(info, "url").unwrap_or(""), MAX_URL).to_string(),
            title: truncate_utf8(str_field(info, "title").unwrap_or(""), MAX_TITLE).to_string(),
            kind: "page".into(),
        };
        if let Some(x) = self.targets.iter_mut().find(|x| x.id == t.id) {
            *x = t;
        } else if self.targets.len() < MAX_TARGETS {
            self.targets.push(t);
        }
    }

    async fn on_frame(&mut self, v: &Value, params: &Value) -> Result<(), ProxyError> {
        let Some((target, sid)) = self.attached.clone() else {
            return Ok(());
        };
        if str_field(v, "sessionId") != Some(sid.as_str()) {
            return Ok(());
        }
        let Some(frame_no) = params.get("sessionId").and_then(Value::as_i64) else {
            return Ok(());
        };
        if self.ack_due.is_some() {
            self.send_ack().await?;
        }
        let due = (self.last_ack + self.interval()).max(Instant::now());
        self.ack_due = Some(Ack {
            due,
            session: sid,
            frame: frame_no,
        });
        let Some(jpeg) =
            str_field(params, "data").and_then(|d| data_encoding::BASE64.decode(d.as_bytes()).ok())
        else {
            return Ok(());
        };
        let meta = params.get("metadata").cloned().unwrap_or(Value::Null);
        let dim = |k: &str| {
            meta.get(k)
                .and_then(Value::as_f64)
                .filter(|x| x.is_finite() && *x >= 0.0)
                .map_or(0, |x| x.min(f64::from(u32::MAX)) as u32)
        };
        self.latest = Some(Frame {
            target,
            width: dim("deviceWidth"),
            height: dim("deviceHeight"),
            at: SystemTime::now(),
            jpeg: Bytes::from(jpeg),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::{CdpPolicy, Verdict, inspect};

    #[test]
    fn only_screencast_methods_and_each_passes_the_client_filter() {
        let policy = CdpPolicy::default();
        for m in ALLOWED_METHODS {
            assert!(method_allowed(m));
            let params = serde_json::value::RawValue::from_string("{}".into()).unwrap();
            assert_eq!(inspect(m, Some(&params), &policy), Verdict::Forward, "{m}");
        }
        for m in [
            "Runtime.evaluate",
            "Page.navigate",
            "Input.dispatchKeyEvent",
            "Target.createTarget",
            "Target.closeTarget",
            "Browser.close",
            "page.startScreencast",
            "",
        ] {
            assert!(!method_allowed(m), "{m}");
        }
    }
}
