//! Optional FastProof signals (FS-R43): when a session that carried a `traceparent` ends
//! abnormally (`crashed`, `oom_killed`, `startup_timeout`, `node_lost`, `evicted`), the broker
//! pushes one `grid` signal to FastProof's `POST /api/v1/projects/{key}/signals` with the trace id,
//! so FastProof can attach it to the test attempt.
//!
//! Configuration: `fastproof.url` (signals are off without it), `fastproof.tokenFile` (or
//! `FASTSTEER_FASTPROOF_TOKEN_FILE`; an API token with `launches:write`, read on every push so a
//! rotated Secret is picked up) and the team's `fastproofProject` (teams without one send
//! nothing).
//!
//! The session path never waits: ends are queued (at most [`QUEUE`] waiting; more are dropped
//! and counted) and a background task pushes them, at most [`PARALLEL`] at once, with
//! [`RETRY_DELAYS`] between attempts (3 retries over 60 s) on network errors, 429 and 5xx.
//! Every outcome is counted in `faststeer_fastproof_signals_total{result}` (`sent`, `rejected`,
//! `failed`, `dropped`). The token goes only into the `Authorization` header: never into logs,
//! errors or metrics. `at` is the session's end time, so the same end seen by several replicas is
//! the same signal and FastProof refuses the copies as duplicates.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use faststeer_core::config::Config;
use faststeer_core::ids::SessionId;
use faststeer_core::metrics as m;
use faststeer_core::model::{EndReason, SessionEvent, SessionRecord, trace_id};
use faststeer_core::policy::TeamPolicy;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper::header;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use url::Url;

/// Signals waiting to be pushed, at most.
pub const QUEUE: usize = 100;
/// Pushes in flight, at most.
pub const PARALLEL: usize = 4;
/// Waits between the attempts of one signal: 3 retries over 60 s.
pub const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(40),
];
/// Timeout of one attempt (connect, TLS, request and answer).
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest token file read.
const MAX_TOKEN_FILE: u64 = 4096;
/// Largest answer read.
const MAX_ANSWER: usize = 64 * 1024;
/// Session ids remembered to push each end once per replica.
const REMEMBERED: usize = 4096;

/// `result` label values.
pub mod result {
    /// FastProof accepted the signal.
    pub const SENT: &str = "sent";
    /// FastProof refused the signal (4xx, or the item rejected, such as a duplicate).
    pub const REJECTED: &str = "rejected";
    /// No attempt succeeded.
    pub const FAILED: &str = "failed";
    /// The queue was full.
    pub const DROPPED: &str = "dropped";
}

/// The FastProof `grid` kind of an end reason, for the reasons that send a signal.
pub fn grid_kind(r: EndReason) -> Option<&'static str> {
    match r {
        EndReason::Crashed => Some("session_crashed"),
        EndReason::OomKilled => Some("browser_oom"),
        EndReason::StartupTimeout => Some("startup_timeout"),
        EndReason::NodeLost => Some("node_lost"),
        EndReason::Evicted => Some("evicted"),
        _ => None,
    }
}

/// One signal to push.
#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    /// FastProof project key (the team's `fastproofProject`).
    pub project: String,
    /// The item of `{"items": [...]}`.
    pub item: Value,
}

/// The signal of a session end, if it sends one: an abnormal reason, a `traceparent`, and a
/// FastProof project for the team. `detail` holds no URL, token or label. The trace id comes
/// from the client that created the session, so the signal is that client's assertion: `owner`
/// and `ownerKind` name the session's owner (principal name and kind), for FastProof to compare
/// with the principal of the launch the trace id belongs to.
pub fn signal_for(rec: &SessionRecord, project: Option<&str>) -> Option<Signal> {
    let reason = rec.end_reason?;
    let kind = grid_kind(reason)?;
    debug_assert!(reason.is_abnormal());
    let trace = trace_id(rec.spec.traceparent.as_deref()?)?;
    let project = project?.to_string();
    let at: DateTime<Utc> = rec.ended_at.unwrap_or_else(Utc::now);
    let mut detail = Map::new();
    detail.insert("sessionId".into(), json!(rec.spec.id.as_str()));
    detail.insert("team".into(), json!(rec.spec.team.as_str()));
    detail.insert("sessionKind".into(), json!(rec.spec.kind.as_str()));
    detail.insert("browser".into(), json!(rec.spec.browser.as_str()));
    detail.insert("version".into(), json!(rec.spec.image.version));
    detail.insert("reason".into(), json!(reason.as_str()));
    detail.insert(
        "owner".into(),
        json!(faststeer_core::model::truncate_utf8(
            &rec.spec.owner.name,
            256
        )),
    );
    detail.insert("ownerKind".into(), json!(rec.spec.owner.kind.as_str()));
    if let Some(n) = &rec.node {
        detail.insert(
            "node".into(),
            json!(faststeer_core::model::truncate_utf8(n, 253)),
        );
    }
    if let Some(r) = &rec.spec.client_ref {
        detail.insert("ref".into(), json!(r.as_str()));
    }
    Some(Signal {
        project,
        item: json!({
            "traceId": trace,
            "source": "grid",
            "kind": kind,
            "at": at,
            "detail": Value::Object(detail),
        }),
    })
}

/// Where and how signals go.
#[derive(Clone)]
pub struct Target {
    /// FastProof base URL.
    pub base: Url,
    /// File with the API token.
    pub token_file: Option<PathBuf>,
    /// Waits between attempts.
    pub retry_delays: Vec<Duration>,
    /// Timeout of one attempt.
    pub attempt_timeout: Duration,
    /// Extra trusted CA certificates (PEM), on top of the system bundle.
    pub extra_roots_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("base", &self.base.as_str())
            .field("token_file", &self.token_file)
            .finish_non_exhaustive()
    }
}

/// The push queue.
pub struct Signals {
    tx: mpsc::Sender<Signal>,
    seen: Mutex<(HashSet<SessionId>, VecDeque<SessionId>)>,
}

impl Signals {
    /// The signals of `cfg`, `None` when `fastproof.url` is not set.
    pub fn from_config(cfg: &Config, stop: CancellationToken) -> Option<Arc<Self>> {
        let base = cfg.fastproof.url.clone()?;
        if cfg.fastproof.token_file.is_none() {
            tracing::warn!(
                "fastproof.url is set without fastproof.tokenFile: FastProof will refuse the signals"
            );
        }
        Some(Self::start(
            Target {
                base,
                token_file: cfg.fastproof.token_file.clone(),
                retry_delays: RETRY_DELAYS.to_vec(),
                attempt_timeout: ATTEMPT_TIMEOUT,
                extra_roots_pem: None,
            },
            stop,
        ))
    }

    /// Starts the push task (inside a Tokio runtime) until `stop`.
    pub fn start(target: Target, stop: CancellationToken) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(worker(Arc::new(target), rx, stop));
        Arc::new(Self {
            tx,
            seen: Mutex::new((HashSet::new(), VecDeque::new())),
        })
    }

    /// Queues the signal of an ended session, at most once per session; never waits.
    pub fn on_end(&self, rec: &SessionRecord, team: Option<&TeamPolicy>) {
        let Some(sig) = signal_for(rec, team.and_then(|t| t.fastproof_project.as_deref())) else {
            return;
        };
        {
            let mut g = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            let (set, order) = &mut *g;
            if !set.insert(rec.spec.id.clone()) {
                return;
            }
            order.push_back(rec.spec.id.clone());
            while order.len() > REMEMBERED {
                if let Some(old) = order.pop_front() {
                    set.remove(&old);
                }
            }
        }
        if self.tx.try_send(sig).is_err() {
            metrics::counter!(m::FASTPROOF_SIGNALS_TOTAL, "result" => result::DROPPED).increment(1);
            tracing::warn!(session_id = %rec.spec.id, "FastProof signal dropped: the queue is full");
        }
    }

    /// Follows the backend's session events until `stop`, queueing a signal for each abnormal
    /// end.
    pub fn follow(
        self: &Arc<Self>,
        mut events: broadcast::Receiver<SessionEvent>,
        teams: Vec<TeamPolicy>,
        stop: CancellationToken,
    ) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = stop.cancelled() => return,
                    ev = events.recv() => ev,
                };
                match ev {
                    Ok(SessionEvent::Ended(r)) => {
                        let team = teams.iter().find(|t| t.name == r.spec.team);
                        me.on_end(&r, team);
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }
}

async fn worker(target: Arc<Target>, mut rx: mpsc::Receiver<Signal>, stop: CancellationToken) {
    let gate = Arc::new(Semaphore::new(PARALLEL));
    loop {
        let sig = tokio::select! {
            _ = stop.cancelled() => return,
            s = rx.recv() => match s { Some(s) => s, None => return },
        };
        let Ok(permit) = gate.clone().acquire_owned().await else {
            return;
        };
        let t = target.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = stop.cancelled() => {}
                r = push(&t, &sig) => {
                    metrics::counter!(m::FASTPROOF_SIGNALS_TOTAL, "result" => r).increment(1);
                }
            }
        });
    }
}

/// What one attempt got.
#[derive(Debug, PartialEq, Eq)]
enum Attempt {
    Sent,
    Rejected(String),
    Retry(String),
}

/// Pushes one signal with retries; returns the `result` label.
pub async fn push(t: &Target, sig: &Signal) -> &'static str {
    let mut last = String::new();
    for i in 0..=t.retry_delays.len() {
        if i > 0 {
            tokio::time::sleep(t.retry_delays[i - 1]).await;
        }
        let a = match tokio::time::timeout(t.attempt_timeout, attempt(t, sig)).await {
            Ok(a) => a,
            Err(_) => Attempt::Retry(format!(
                "no answer within {} seconds",
                t.attempt_timeout.as_secs()
            )),
        };
        match a {
            Attempt::Sent => {
                tracing::info!(project = %sig.project, kind = %sig.item["kind"], "FastProof signal sent");
                return result::SENT;
            }
            Attempt::Rejected(why) => {
                tracing::warn!(project = %sig.project, reason = %why, "FastProof refused the signal");
                return result::REJECTED;
            }
            Attempt::Retry(why) => last = why,
        }
    }
    tracing::warn!(project = %sig.project, reason = %last, "FastProof signal not delivered");
    result::FAILED
}

fn read_token(t: &Target) -> Result<Option<String>, String> {
    let Some(path) = &t.token_file else {
        return Ok(None);
    };
    let meta = std::fs::metadata(path).map_err(|_| "the token file cannot be read".to_string())?;
    if meta.len() > MAX_TOKEN_FILE {
        return Err("the token file is larger than 4096 bytes".into());
    }
    let s = std::fs::read_to_string(path).map_err(|_| "the token file cannot be read")?;
    let tok = s.trim().to_string();
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the token file does not hold one token".into());
    }
    Ok(Some(tok))
}

/// `<base>/api/v1/projects/<key>/signals`.
pub fn signals_url(base: &Url, project: &str) -> Option<Url> {
    let mut u = base.clone();
    u.set_query(None);
    u.set_fragment(None);
    {
        let mut segs = u.path_segments_mut().ok()?;
        segs.pop_if_empty();
        segs.extend(["api", "v1", "projects", project, "signals"]);
    }
    Some(u)
}

async fn attempt(t: &Target, sig: &Signal) -> Attempt {
    let token = match read_token(t) {
        Ok(tok) => tok,
        Err(e) => return Attempt::Retry(e),
    };
    let Some(url) = signals_url(&t.base, &sig.project) else {
        return Attempt::Rejected("fastproof.url cannot carry a path".into());
    };
    let body = json!({"items": [sig.item]}).to_string();
    match post(t, &url, token.as_deref(), body).await {
        Err(e) => Attempt::Retry(e),
        Ok((status, answer)) => classify(status, &answer),
    }
}

fn classify(status: u16, answer: &[u8]) -> Attempt {
    match status {
        200..=299 => {
            let v: Value = serde_json::from_slice(answer).unwrap_or(Value::Null);
            match v["rejected"].as_array().and_then(|r| r.first()) {
                Some(r) => Attempt::Rejected(format!(
                    "item refused: {}",
                    r["code"].as_str().unwrap_or("unknown")
                )),
                None => Attempt::Sent,
            }
        }
        429 | 500..=599 => Attempt::Retry(format!("HTTP {status}")),
        _ => {
            let v: Value = serde_json::from_slice(answer).unwrap_or(Value::Null);
            Attempt::Rejected(format!(
                "HTTP {status} {}",
                v["code"].as_str().unwrap_or("")
            ))
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

fn roots(extra: Option<&[u8]>) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    let mut add = |pem: &[u8]| {
        for c in CertificateDer::pem_slice_iter(pem).flatten() {
            let _ = store.add(c);
        }
    };
    let files = std::env::var_os("SSL_CERT_FILE")
        .map(PathBuf::from)
        .into_iter()
        .chain(
            [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ]
            .map(PathBuf::from),
        );
    for f in files {
        if let Ok(pem) = std::fs::read(&f) {
            add(&pem);
            break;
        }
    }
    if let Some(pem) = extra {
        add(pem);
    }
    store
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn connect(t: &Target, url: &Url) -> Result<Box<dyn Io>, String> {
    let host = url
        .host_str()
        .ok_or("fastproof.url has no host")?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or("fastproof.url has no port")?;
    let tcp = TcpStream::connect((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|e| format!("could not connect to FastProof: {}", e.kind()))?;
    let _ = tcp.set_nodelay(true);
    if url.scheme() != "https" {
        return Ok(Box::new(tcp));
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(ring_provider);
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS setup failed")?
        .with_root_certificates(roots(t.extra_roots_pem.as_deref()))
        .with_no_client_auth();
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
        .map_err(|_| "fastproof.url has an invalid host name")?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|_| "the TLS handshake with FastProof failed")?;
    Ok(Box::new(tls))
}

async fn post(
    t: &Target,
    url: &Url,
    token: Option<&str>,
    body: String,
) -> Result<(u16, Bytes), String> {
    let io = connect(t, url).await?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|_| "the HTTP exchange with FastProof failed")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let authority = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let path = url.path().to_string();
    let mut b = Request::post(path)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::USER_AGENT,
            concat!("FastSteer/", env!("CARGO_PKG_VERSION")),
        );
    if let Some(tok) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = b
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "the request could not be built")?;
    let resp = send
        .send_request(req)
        .await
        .map_err(|_| "the HTTP exchange with FastProof failed")?;
    let status = resp.status().as_u16();
    let answer = Limited::new(resp.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    Ok((status, answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_follow_the_fastproof_grid_contract() {
        assert_eq!(grid_kind(EndReason::Crashed), Some("session_crashed"));
        assert_eq!(grid_kind(EndReason::OomKilled), Some("browser_oom"));
        assert_eq!(
            grid_kind(EndReason::StartupTimeout),
            Some("startup_timeout")
        );
        assert_eq!(grid_kind(EndReason::NodeLost), Some("node_lost"));
        assert_eq!(grid_kind(EndReason::Evicted), Some("evicted"));
        for r in [
            EndReason::ClientClosed,
            EndReason::EndedByUser,
            EndReason::IdleTimeout,
            EndReason::MaxTtl,
            EndReason::Shutdown,
        ] {
            assert_eq!(grid_kind(r), None);
            assert!(!r.is_abnormal());
        }
    }

    #[test]
    fn urls_and_answers() {
        let b = Url::parse("https://fastproof.example.com/").unwrap();
        assert_eq!(
            signals_url(&b, "web-e2e").unwrap().as_str(),
            "https://fastproof.example.com/api/v1/projects/web-e2e/signals"
        );
        let b = Url::parse("http://fastproof.example.com:8080/base?x=1").unwrap();
        assert_eq!(
            signals_url(&b, "p").unwrap().as_str(),
            "http://fastproof.example.com:8080/base/api/v1/projects/p/signals"
        );
        assert_eq!(
            classify(
                200,
                br#"{"accepted":1,"matched":1,"pending":0,"rejected":[]}"#
            ),
            Attempt::Sent
        );
        assert_eq!(
            classify(
                200,
                br#"{"accepted":0,"matched":0,"pending":0,"rejected":[{"index":0,"code":"duplicate"}]}"#
            ),
            Attempt::Rejected("item refused: duplicate".into())
        );
        assert!(matches!(classify(503, b""), Attempt::Retry(_)));
        assert!(matches!(classify(429, b""), Attempt::Retry(_)));
        assert!(matches!(
            classify(409, br#"{"code":"analysis_disabled"}"#),
            Attempt::Rejected(_)
        ));
    }
}
