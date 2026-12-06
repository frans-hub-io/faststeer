//! `GET /api/v1/sessions/{id}/events`: the audit events of one session that this replica
//! recorded, oldest first, at most [`EVENTS_PER_SESSION`] (`30-interfaces.md` §4.1). The hooks
//! feed every audit record that names a session into a bounded ring per session; at most
//! [`SESSIONS_KEPT`] sessions are kept (the least recently written is dropped first).
//!
//! `session.denied` records are not kept: they name other principals and client addresses,
//! which readers of the session must not learn (they stay in the audit sink). Callers that are
//! not the owner see navigation URLs reduced to their origin. Session-token holders do not see
//! where the session runs: [`INFRA_KEYS`] are removed for them (principals of the team keep them).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use faststeer_core::access::SessionAction;
use faststeer_core::audit::action;
use faststeer_core::ids::SessionId;
use franshub_access::AuditEvent;
use serde_json::{Value, json};

use crate::refusal;
use crate::session_auth::{self, Family};
use crate::state::AppState;

/// Route of a session's events.
pub const ROUTE: &str = "/api/v1/sessions/{id}/events";
/// Events kept per session.
pub const EVENTS_PER_SESSION: usize = 100;
/// Sessions whose events are kept.
pub const SESSIONS_KEPT: usize = 512;

#[derive(Default)]
struct Inner {
    by_session: HashMap<SessionId, VecDeque<AuditEvent>>,
    order: VecDeque<SessionId>,
    next_id: i64,
}

/// The per-session rings.
#[derive(Default)]
pub struct SessionEvents {
    inner: Mutex<Inner>,
}

fn session_of(e: &AuditEvent) -> Option<SessionId> {
    e.detail
        .get("sessionId")
        .and_then(Value::as_str)
        .and_then(|s| SessionId::parse(s).ok())
}

impl SessionEvents {
    /// Keeps `e` when it names a session and is not a `session.denied` record.
    pub fn push(&self, e: &AuditEvent) {
        if e.action == action::SESSION_DENIED {
            return;
        }
        let Some(id) = session_of(e) else { return };
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Inner {
            by_session,
            order,
            next_id,
        } = &mut *g;
        *next_id += 1;
        let mut e = e.clone();
        e.id = *next_id;
        if let Some(pos) = order.iter().position(|x| *x == id) {
            order.remove(pos);
        }
        order.push_back(id.clone());
        let ring = by_session.entry(id).or_default();
        if ring.len() == EVENTS_PER_SESSION {
            ring.pop_front();
        }
        ring.push_back(e);
        while order.len() > SESSIONS_KEPT {
            if let Some(old) = order.pop_front() {
                by_session.remove(&old);
            }
        }
    }

    /// The kept events of a session, oldest first.
    pub fn of(&self, id: &SessionId) -> Vec<AuditEvent> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.by_session
            .get(id)
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// The URL of a navigation record reduced to its origin (`about:blank` kept, other non-HTTP
/// URLs reduced to their scheme).
pub fn origin_only(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u.origin().ascii_serialization(),
        Ok(u) if u.as_str() == "about:blank" => "about:blank".into(),
        Ok(u) => format!("{}:", u.scheme()),
        Err(_) => String::new(),
    }
}

/// Detail keys that name the cluster's infrastructure (`session.start`): left out for
/// session-token readers.
pub const INFRA_KEYS: &[&str] = &["pod", "node"];

/// Who reads a session's events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// The session's owner: everything.
    Owner,
    /// Another principal allowed to read the session: navigation URLs reduced to their origin.
    Principal,
    /// A session-token holder: URLs reduced and no [`INFRA_KEYS`].
    SessionToken,
}

/// The API shape of an event: the platform `AuditEvent`; `id` numbers the events this replica
/// kept (increasing, per replica).
pub fn view(e: &AuditEvent, reader: Reader) -> Value {
    let owner = reader == Reader::Owner;
    let mut detail = e.detail.clone();
    if reader == Reader::SessionToken
        && let Some(d) = detail.as_object_mut()
    {
        for k in INFRA_KEYS {
            d.remove(*k);
        }
    }
    if !owner
        && e.action == action::NAVIGATION_REQUESTED
        && let Some(u) = detail.get("url").and_then(Value::as_str).map(origin_only)
    {
        detail["url"] = Value::String(u);
    }
    json!({
        "id": e.id,
        "at": e.at,
        "principal": e.principal,
        "principalKind": e.principal_kind,
        "roles": e.roles,
        "scope": e.scope,
        "action": e.action,
        "detail": detail,
    })
}

/// `GET /api/v1/sessions/{id}/events`.
pub async fn list(State(s): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let route = crate::redact::template(parts.uri.path());
    let a = match session_auth::authorize(
        &s,
        &parts,
        &id,
        SessionAction::Read,
        Family::Api,
        &route,
        session_auth::remote(&parts),
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return refusal::json(&r),
    };
    let reader = match a.principal.as_ref() {
        None => Reader::SessionToken,
        Some(p) if session_auth::is_owner(&s, p, &a.record) => Reader::Owner,
        Some(_) => Reader::Principal,
    };
    let items: Vec<Value> = s
        .hooks
        .events()
        .of(&a.record.spec.id)
        .iter()
        .map(|e| view(e, reader))
        .collect();
    let mut r = (StatusCode::OK, axum::Json(json!({"items": items}))).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn ev(action: &str, id: &SessionId) -> AuditEvent {
        AuditEvent {
            id: 0,
            at: Utc::now(),
            principal: "alice@example.com".into(),
            principal_kind: Some("user".into()),
            roles: String::new(),
            scope: Some("web".into()),
            action: action.into(),
            detail: json!({"sessionId": id.as_str(), "url": "https://example.com/private/path?q=1"}),
        }
    }

    #[test]
    fn rings_are_bounded() {
        let e = SessionEvents::default();
        let a = SessionId::generate();
        for _ in 0..(EVENTS_PER_SESSION + 20) {
            e.push(&ev("session.attach", &a));
        }
        assert_eq!(e.of(&a).len(), EVENTS_PER_SESSION);
        let ids: Vec<i64> = e.of(&a).iter().map(|x| x.id).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]) && ids[0] > 0);
        e.push(&ev("session.denied", &a));
        assert!(e.of(&a).iter().all(|x| x.action != "session.denied"));
        let first = SessionId::generate();
        e.push(&ev("session.create", &first));
        for _ in 0..SESSIONS_KEPT {
            e.push(&ev("session.create", &SessionId::generate()));
        }
        assert!(e.of(&first).is_empty());
        assert!(e.of(&SessionId::generate()).is_empty());
    }

    #[test]
    fn navigation_urls_are_origins_for_non_owners() {
        let id = SessionId::generate();
        let n = ev("navigation.requested", &id);
        assert_eq!(
            view(&n, Reader::Principal)["detail"]["url"],
            "https://example.com"
        );
        assert_eq!(
            view(&n, Reader::SessionToken)["detail"]["url"],
            "https://example.com"
        );
        assert_eq!(
            view(&n, Reader::Owner)["detail"]["url"],
            "https://example.com/private/path?q=1"
        );
        assert_eq!(view(&n, Reader::Owner)["id"], 0);
        assert_eq!(origin_only("about:blank"), "about:blank");
        assert_eq!(origin_only("data:text/html,secret"), "data:");
        assert_eq!(origin_only("not a url"), "");
    }

    /// I-02: session-token readers do not learn the pod and node; principals do.
    #[test]
    fn session_token_readers_do_not_see_pod_and_node() {
        let id = SessionId::generate();
        let mut e = ev("session.start", &id);
        e.detail =
            json!({"sessionId": id.as_str(), "pod": "fs-abc", "node": "node-1", "warm": false});
        let v = view(&e, Reader::SessionToken);
        assert!(
            v["detail"].get("pod").is_none() && v["detail"].get("node").is_none(),
            "{v}"
        );
        assert_eq!(v["detail"]["warm"], false);
        assert_eq!(v["detail"]["sessionId"], id.as_str());
        for r in [Reader::Owner, Reader::Principal] {
            let v = view(&e, r);
            assert_eq!(
                (v["detail"]["pod"].as_str(), v["detail"]["node"].as_str()),
                (Some("fs-abc"), Some("node-1"))
            );
        }
    }
}
