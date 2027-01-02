//! The live-view client (`30-interfaces.md` §4.4, FS-R36): the broker's own CDP connection to a
//! session's browser that discovers page targets, attaches to one (flattened session), runs
//! `Page.startScreencast` and acknowledges frames at most `max_fps` times per second. Viewers
//! never talk to this connection; the server relays [`Frame`]s and [`TargetInfo`] lists.

use std::net::SocketAddr;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use faststeer_core::config::LiveViewConfig;
use faststeer_core::ids::TargetId;
use faststeer_core::limits;
use faststeer_core::model::truncate_utf8;
use futures::{Stream, StreamExt, stream};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::WriteHalf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Control, OpCode};
use tokio_util::sync::CancellationToken;

use crate::budget::{BudgetKey, MessageBudget, Reservation};
use crate::cdp::{UpstreamFailure, WsPath, connect_upstream};
use crate::frames::{
    Event, Frame as WsFrame, FrameWriter, MessageLimits, MessageReader, Peer, close_message, frame,
    text_frame,
};
use crate::text::Text;
use crate::{ProxyError, ProxyLimits};

/// Smallest limit for a message on the live-view connection; see
/// [`LiveViewOptions::max_message`].
const MIN_MESSAGE: usize = 4 * 1024 * 1024;
/// Longest session id of an attached target.
const MAX_SESSION_ID: usize = 256;
/// Largest side of the page a frame reports, in CSS pixels.
const MAX_SIDE: f64 = 8192.0;
/// Longest wait for an answer to `Target.attachToTarget`.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest wait for one write to the browser.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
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

impl LiveViewOptions {
    /// Largest message read from the browser: 4 bytes per pixel of a frame, at least 4 MiB. Larger
    /// ones are dropped.
    pub fn max_message(&self) -> usize {
        (self.max_width as usize * self.max_height as usize * 4).max(MIN_MESSAGE)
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
/// [`ScreencastControl::select`]. When the selected page closes, the next one is taken. Messages
/// of the browser and frames not yet sent to a viewer count against `budget` for `key`.
pub async fn start(
    cdp_addr: SocketAddr,
    opts: LiveViewOptions,
    budget: &MessageBudget,
    key: BudgetKey,
) -> Result<(Screencast, ScreencastControl), ProxyError> {
    let (events, writer) =
        tokio::time::timeout(opts.connect_timeout, connect(cdp_addr, opts, budget, key))
            .await
            .map_err(|_| ProxyError::Timeout(opts.connect_timeout.as_secs().max(1)))??;
    let (frames_tx, frames) = mpsc::channel(limits::LIVE_VIEW_BUFFER.default as usize);
    let (targets_tx, targets) = watch::channel(Vec::new());
    let (cmds, cmd_rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let mut task = Task {
        writer,
        opts,
        next_id: 1,
        targets: Vec::new(),
        selected: None,
        attached: None,
        pending: None,
        ack_due: None,
        last_ack: Instant::now() - Duration::from_secs(1),
        latest: None,
        targets_tx,
    };
    task.send("Target.setDiscoverTargets", None, json!({"discover": true}))
        .await?;
    let c = cancel.clone();
    let handle = tokio::spawn(async move { task.run(events, cmd_rx, frames_tx, c).await });
    Ok((
        Screencast { frames, targets },
        ScreencastControl {
            cmds,
            cancel,
            task: handle,
        },
    ))
}

type Events = Pin<Box<dyn Stream<Item = Event> + Send>>;
type Writer = FrameWriter<WriteHalf<TokioIo<Upgraded>>>;

async fn connect(
    addr: SocketAddr,
    opts: LiveViewOptions,
    budget: &MessageBudget,
    key: BudgetKey,
) -> Result<(Events, Writer), ProxyError> {
    let limits = ProxyLimits {
        connect_timeout: opts.connect_timeout,
        handshake_timeout: opts.connect_timeout,
        ..ProxyLimits::default()
    };
    let io = connect_upstream(addr, &WsPath::Browser, limits)
        .await
        .map_err(|e| match e {
            UpstreamFailure::Rejected(s) => ProxyError::Status(s),
            UpstreamFailure::Failed(e) => ProxyError::Connect(e),
        })?;
    let (r, w) = tokio::io::split(io);
    let reader = MessageReader::new(
        r,
        Peer::Server,
        budget.clone(),
        key,
        MessageLimits {
            max: opts.max_message(),
            // The message and the JPEG decoded from it.
            charge: |n| n + n / 4 * 3,
            skip_large: true,
        },
    );
    // The reader lives inside the stream, so a select that drops `next()` loses no bytes.
    let events = stream::unfold(reader, |mut r| async move {
        match r.next().await {
            Ok(e) => Some((e, r)),
            Err(e) => {
                tracing::debug!(error = ?e, "live-view connection ended");
                None
            }
        }
    });
    Ok((Box::pin(events), FrameWriter::new(w)))
}

/// Messages of the browser, as far as the live view reads them.
#[derive(Deserialize)]
struct Message<'a> {
    #[serde(default)]
    id: Option<i64>,
    #[serde(borrow, default)]
    method: Text<'a>,
    #[serde(borrow, default, rename = "sessionId")]
    session: Text<'a>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
}

/// The fields used of the events' params and of the answer to `Target.attachToTarget`.
#[derive(Deserialize)]
struct Ids<'a> {
    #[serde(borrow, default, rename = "targetId")]
    target: Text<'a>,
    #[serde(borrow, default, rename = "sessionId")]
    session: Text<'a>,
}

#[derive(Deserialize)]
struct TargetEvent<'a> {
    #[serde(borrow, rename = "targetInfo")]
    info: Info<'a>,
}

#[derive(Deserialize)]
struct Info<'a> {
    #[serde(borrow, default, rename = "targetId")]
    id: Text<'a>,
    #[serde(borrow, default, rename = "type")]
    kind: Text<'a>,
    #[serde(borrow, default)]
    url: Text<'a>,
    #[serde(borrow, default)]
    title: Text<'a>,
}

#[derive(Deserialize)]
struct FrameParams<'a> {
    #[serde(borrow, default)]
    data: Text<'a>,
    #[serde(rename = "sessionId")]
    number: i64,
    #[serde(default)]
    metadata: Metadata,
}

#[derive(Default, Deserialize)]
struct Metadata {
    #[serde(default, rename = "deviceWidth")]
    width: f64,
    #[serde(default, rename = "deviceHeight")]
    height: f64,
}

fn parse<'a, T: Deserialize<'a>>(raw: Option<&'a RawValue>) -> Option<T> {
    serde_json::from_str(raw?.get()).ok()
}

/// A decoded frame and the memory reserved for it until the last viewer has it.
struct Jpeg {
    data: Vec<u8>,
    _reserved: Reservation,
}

impl AsRef<[u8]> for Jpeg {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Width and height of a JPEG from its frame header; `None` when the data is no JPEG.
fn jpeg_size(data: &[u8]) -> Option<(u32, u32)> {
    let mut rest = data.strip_prefix(&[0xff, 0xd8])?;
    loop {
        let (&[0xff, marker], after) = rest.split_first_chunk::<2>()? else {
            return None;
        };
        match marker {
            0xff => {
                rest = &rest[1..];
                continue;
            }
            // No image without a frame header before the scan.
            0xd8..=0xda => return None,
            0x01 | 0xd0..=0xd7 => {
                rest = after;
                continue;
            }
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes(*after.first_chunk()?));
        let segment = after.get(2..len)?;
        if matches!(marker, 0xc0..=0xcf) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            let &[_, h1, h0, w1, w0] = segment.first_chunk()?;
            return Some((
                u16::from_be_bytes([w1, w0]).into(),
                u16::from_be_bytes([h1, h0]).into(),
            ));
        }
        rest = &after[len..];
    }
}

struct Ack {
    due: Instant,
    session: String,
    frame: i64,
}

struct Task {
    writer: Writer,
    opts: LiveViewOptions,
    next_id: i64,
    targets: Vec<TargetInfo>,
    /// The page the viewer wants.
    selected: Option<TargetId>,
    /// The page attached and its flattened session id.
    attached: Option<(TargetId, String)>,
    /// The one `Target.attachToTarget` in flight; the next waits for its answer.
    pending: Option<(i64, TargetId, Instant)>,
    ack_due: Option<Ack>,
    last_ack: Instant,
    latest: Option<Frame>,
    targets_tx: watch::Sender<Vec<TargetInfo>>,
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
        self.write(text_frame(&m.to_string(), Peer::Server)).await?;
        Ok(id)
    }

    async fn write(&mut self, f: WsFrame) -> Result<(), ProxyError> {
        match tokio::time::timeout(WRITE_TIMEOUT, self.writer.send(f)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(ProxyError::Closed),
        }
    }

    fn interval(&self) -> Duration {
        Duration::from_millis(1000 / u64::from(self.opts.max_fps.max(1)))
    }

    async fn run(
        &mut self,
        mut events: Events,
        mut cmds: mpsc::Receiver<TargetId>,
        frames: mpsc::Sender<Frame>,
        cancel: CancellationToken,
    ) {
        loop {
            let ack_at = self.ack_due.as_ref().map(|a| a.due);
            let has_frame = self.latest.is_some();
            let attach_by = self.pending.as_ref().map(|(_, _, t)| *t + ATTACH_TIMEOUT);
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
                _ = tokio::time::sleep_until(attach_by.unwrap_or_else(Instant::now)), if attach_by.is_some() => break,
                m = events.next() => match m {
                    Some(Event::Text(t)) => match t.text() {
                        Some(text) => match self.on_message(text).await {
                            Ok(Some(jpeg)) => {
                                self.keep(jpeg, t.reserved);
                                Ok(())
                            }
                            r => r.map(|_| ()),
                        },
                        None => break,
                    },
                    Some(Event::Ping(p)) => {
                        self.write(frame(OpCode::Control(Control::Pong), &p, Peer::Server)).await
                    }
                    Some(Event::Skipped | Event::Binary) => Ok(()),
                    Some(Event::Close(_)) | None => break,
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
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let _ = self.writer.send(close_message(None, Peer::Server)).await;
            while let Some(e) = events.next().await {
                if matches!(e, Event::Close(_)) {
                    break;
                }
            }
            self.writer.shutdown().await;
        })
        .await;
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
        self.selected = Some(t);
        self.attach().await
    }

    /// Attaches to the selected page, unless an earlier attach still waits for its answer.
    async fn attach(&mut self) -> Result<(), ProxyError> {
        let Some(t) = self.selected.clone().filter(|_| self.pending.is_none()) else {
            return Ok(());
        };
        let id = self
            .send(
                "Target.attachToTarget",
                None,
                json!({"targetId": t.as_str(), "flatten": true}),
            )
            .await?;
        self.pending = Some((id, t, Instant::now()));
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

    /// Handles one message; the base64 JPEG of a frame to keep is decoded and returned.
    async fn on_message(&mut self, text: &str) -> Result<Option<Decoded>, ProxyError> {
        let Ok(m) = serde_json::from_str::<Message<'_>>(text) else {
            return Ok(None);
        };
        if let Some(id) = m.id {
            let session = parse::<Ids<'_>>(m.result).and_then(|r| r.session.0);
            self.on_response(id, session.as_deref()).await?;
            return Ok(None);
        }
        match m.method.get().unwrap_or("") {
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                if let Some(e) = parse::<TargetEvent<'_>>(m.params) {
                    self.upsert(&e.info);
                    self.publish();
                    self.pick_first().await?;
                }
            }
            "Target.targetDestroyed" => {
                let ids = parse::<Ids<'_>>(m.params);
                if let Some(id) = ids.as_ref().and_then(|p| p.target.get()) {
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
                let ids = parse::<Ids<'_>>(m.params);
                let sid = ids.as_ref().and_then(|p| p.session.get());
                if sid.is_some() && self.attached.as_ref().map(|(_, s)| s.as_str()) == sid {
                    self.attached = None;
                    self.selected = None;
                    self.ack_due = None;
                    self.pick_first().await?;
                }
            }
            "Page.screencastFrame" => {
                if let Some(p) = parse::<FrameParams<'_>>(m.params) {
                    return self.on_frame(m.session.get(), &p).await;
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn on_response(&mut self, id: i64, session: Option<&str>) -> Result<(), ProxyError> {
        let Some((_, target, _)) = self.pending.take_if(|(p, _, _)| *p == id) else {
            return Ok(());
        };
        let wanted = self.selected.as_ref() == Some(&target);
        match session.filter(|s| s.len() <= MAX_SESSION_ID) {
            Some(sid) if wanted => {
                self.attached = Some((target, sid.to_string()));
                let o = self.opts;
                self.send(
                    "Page.startScreencast",
                    Some(sid),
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
            None if wanted => self.selected = None,
            None => {}
        }
        if wanted { Ok(()) } else { self.attach().await }
    }

    fn upsert(&mut self, info: &Info<'_>) {
        if info.kind.get() != Some("page") {
            return;
        }
        let Some(id) = info.id.get().and_then(|s| TargetId::parse(s).ok()) else {
            return;
        };
        let t = TargetInfo {
            id,
            url: truncate_utf8(info.url.get().unwrap_or(""), MAX_URL).to_string(),
            title: truncate_utf8(info.title.get().unwrap_or(""), MAX_TITLE).to_string(),
            kind: "page".into(),
        };
        if let Some(x) = self.targets.iter_mut().find(|x| x.id == t.id) {
            *x = t;
        } else if self.targets.len() < MAX_TARGETS {
            self.targets.push(t);
        }
    }

    /// Acknowledges a frame and decodes it when it is a JPEG of about the size asked for.
    async fn on_frame(
        &mut self,
        session: Option<&str>,
        p: &FrameParams<'_>,
    ) -> Result<Option<Decoded>, ProxyError> {
        let Some((target, sid)) = self.attached.clone() else {
            return Ok(None);
        };
        if session != Some(sid.as_str()) {
            return Ok(None);
        }
        if self.ack_due.is_some() {
            self.send_ack().await?;
        }
        let due = (self.last_ack + self.interval()).max(Instant::now());
        self.ack_due = Some(Ack {
            due,
            session: sid,
            frame: p.number,
        });
        let jpeg = p
            .data
            .get()
            .filter(|d| d.starts_with("/9j/"))
            .and_then(|d| data_encoding::BASE64.decode(d.as_bytes()).ok());
        // Chrome scales a frame to the asked size; twice that leaves room for its rounding.
        let fits = |(w, h): (u32, u32)| {
            (1..=2 * self.opts.max_width).contains(&w)
                && (1..=2 * self.opts.max_height).contains(&h)
        };
        let Some(jpeg) = jpeg.filter(|j| jpeg_size(j).is_some_and(fits)) else {
            return Ok(None);
        };
        Ok(Some(Decoded {
            target,
            width: p.metadata.width.clamp(0.0, MAX_SIDE) as u32,
            height: p.metadata.height.clamp(0.0, MAX_SIDE) as u32,
            jpeg,
        }))
    }

    fn keep(&mut self, d: Decoded, mut reserved: Reservation) {
        reserved.shrink(d.jpeg.len());
        self.latest = Some(Frame {
            target: d.target,
            width: d.width,
            height: d.height,
            at: SystemTime::now(),
            jpeg: Bytes::from_owner(Jpeg {
                data: d.jpeg,
                _reserved: reserved,
            }),
        });
    }
}

/// A frame before its memory is accounted.
struct Decoded {
    target: TargetId,
    width: u32,
    height: u32,
    jpeg: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::{CdpPolicy, Verdict, inspect};

    #[test]
    fn jpeg_sizes() {
        let sof = [0xff, 0xc2, 0, 11, 8, 2, 0x58, 3, 0x20, 1, 1, 0x11, 0];
        let app = [0xff, 0xe0, 0, 4, 0xff, 0xc0];
        let whole = [&[0xff, 0xd8][..], &app, &[0xff], &sof, &[0xff, 0xda]].concat();
        assert_eq!(jpeg_size(&whole), Some((800, 600)));
        for bad in [
            &b""[..],
            b"\x89PNG\r\n\x1a\n",
            &[0xff, 0xd8],
            &[0xff, 0xd8, 0xff, 0xda, 0, 2],
            &[0xff, 0xd8, 0xff, 0xe0, 0, 0],
            &[0xff, 0xd8, 0xff, 0xe0, 0, 1, 0],
            &[0xff, 0xd8, 0x00, 0xc0],
            &whole[..16],
        ] {
            assert_eq!(jpeg_size(bad), None, "{bad:02x?}");
        }
    }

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
