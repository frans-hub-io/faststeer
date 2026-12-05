//! Audit output. FastSteer's own records ([`AuditRecord`]) and the platform's token events both
//! go through [`Platform::audit`] into [`LineAudit`], which writes one JSON line per event in the
//! shape of `30-interfaces.md` §8 (`{"timestamp", "level", "target": "audit", "fields",
//! "session_id", "trace_id"}`).

use std::io::Write;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use faststeer_core::audit::{AuditRecord, stdout_line};
use faststeer_core::ids::SessionId;
use franshub_access::{AuditEvent, AuditFilter, AuditPage, AuditStore, Principal};
use franshub_auth::Platform;

/// Where audit lines go.
#[derive(Clone)]
pub enum AuditOut {
    /// Standard output.
    Stdout,
    /// Kept in memory (tests).
    Memory(Arc<Mutex<Vec<String>>>),
    /// Dropped (`audit.stdout: false`).
    Off,
}

/// An [`AuditStore`] that writes each event as one line and keeps nothing to query.
pub struct LineAudit {
    out: AuditOut,
}

impl LineAudit {
    /// A store writing to `out`.
    pub fn new(out: AuditOut) -> Self {
        Self { out }
    }

    /// The line for an event.
    pub fn line(event: &AuditEvent) -> String {
        let session = event
            .detail
            .get("sessionId")
            .and_then(|v| v.as_str())
            .and_then(|s| SessionId::parse(s).ok());
        let mut fields = serde_json::to_value(event).unwrap_or_default();
        if let Some(m) = fields.as_object_mut() {
            m.remove("id");
        }
        stdout_line(event.at, fields, session.as_ref(), None)
    }
}

#[async_trait]
impl AuditStore for LineAudit {
    async fn append(&self, event: &AuditEvent) -> anyhow::Result<i64> {
        match &self.out {
            AuditOut::Off => {}
            AuditOut::Stdout => {
                let line = Self::line(event);
                let mut out = std::io::stdout().lock();
                writeln!(out, "{line}")?;
            }
            AuditOut::Memory(v) => {
                let line = Self::line(event);
                v.lock().unwrap_or_else(|e| e.into_inner()).push(line);
            }
        }
        Ok(0)
    }

    async fn query(&self, filter: &AuditFilter) -> anyhow::Result<AuditPage> {
        Ok(AuditPage::from_rows(Vec::new(), filter.page_size()))
    }

    async fn purge_older_than(&self, _at: DateTime<Utc>) -> anyhow::Result<u64> {
        Ok(0)
    }
}

/// Who an audit record is attributed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    /// Principal name.
    pub name: String,
    /// `user`, `token`, `apiToken`, or `system` for the broker itself.
    pub kind: String,
    /// Role names, comma-separated.
    pub roles: String,
}

impl Actor {
    /// The caller of a request.
    pub fn from_principal(p: &Principal) -> Self {
        Self {
            name: p.name.clone(),
            kind: p.kind.as_str().to_string(),
            roles: p.role_label(),
        }
    }

    /// The broker itself.
    pub fn system() -> Self {
        Self {
            name: "faststeer".into(),
            kind: "system".into(),
            roles: String::new(),
        }
    }
}

/// The platform event of a record.
pub fn event(actor: &Actor, rec: &AuditRecord) -> AuditEvent {
    AuditEvent {
        id: 0,
        at: Utc::now(),
        principal: actor.name.clone(),
        principal_kind: Some(actor.kind.clone()),
        roles: actor.roles.clone(),
        scope: rec.team.as_ref().map(|t| t.as_str().to_string()),
        action: rec.action.to_string(),
        detail: rec.detail_value(),
    }
}

/// Records an audit event through the platform (failures are logged there).
pub async fn record(platform: &Platform, actor: &Actor, rec: AuditRecord) {
    platform.audit(event(actor, &rec)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use faststeer_core::ids::TeamName;
    use serde_json::{Value, json};

    #[tokio::test]
    async fn line_shape() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let store = LineAudit::new(AuditOut::Memory(lines.clone()));
        let id = SessionId::generate();
        let team = TeamName::parse("web").unwrap();
        let rec = AuditRecord::token_rotate(&team, &id);
        let actor = Actor {
            name: "alice@example.com".into(),
            kind: "user".into(),
            roles: "user".into(),
        };
        store.append(&event(&actor, &rec)).await.unwrap();
        let line = lines.lock().unwrap()[0].clone();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["target"], "audit");
        assert_eq!(v["session_id"], json!(id.as_str()));
        assert_eq!(v["trace_id"], Value::Null);
        assert_eq!(v["fields"]["action"], "session.token.rotate");
        assert_eq!(v["fields"]["principal"], "alice@example.com");
        assert_eq!(v["fields"]["principalKind"], "user");
        assert_eq!(v["fields"]["scope"], "web");
        assert_eq!(v["fields"]["detail"]["sessionId"], json!(id.as_str()));
        assert!(v["fields"].get("id").is_none());
        assert!(v["timestamp"].is_string());
    }
}
