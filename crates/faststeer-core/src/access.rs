//! The permission catalog and built-in roles (`30-interfaces.md` §3.1). The server registers
//! them with `franshub_access::Catalog::builder()`, which already holds `tokens:read` and
//! `tokens:write`; scopes are team names.

/// List sessions, details, recently ended, `/r/{ref}`.
pub const SESSIONS_READ: &str = "sessions:read";
/// Create sessions (REST, MCP, implicit WebSocket).
pub const SESSIONS_CREATE: &str = "sessions:create";
/// End another member's session.
pub const SESSIONS_END: &str = "sessions:end";
/// Live view of another member's session.
pub const SESSIONS_WATCH: &str = "sessions:watch";
/// Query the audit log (PostgreSQL store only).
pub const AUDIT_READ: &str = "audit:read";
/// `/api/v1/info` details beyond versions (global only).
pub const SETTINGS_READ: &str = "settings:read";
/// Reach managed tokens that other people created.
pub const TOKENS_MANAGE: &str = "tokens:manage";
/// Platform permission: list managed tokens, the caller's own without [`TOKENS_MANAGE`].
pub const TOKENS_READ: &str = "tokens:read";
/// Platform permission: create managed tokens and revoke them, the caller's own without
/// [`TOKENS_MANAGE`].
pub const TOKENS_WRITE: &str = "tokens:write";

/// Whether a permission is granted per team or only globally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionScope {
    /// Scoped by team (or global).
    Team,
    /// Only a global binding grants it.
    Global,
}

/// One FastSteer permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionDef {
    /// Name.
    pub name: &'static str,
    /// Scope.
    pub scope: PermissionScope,
    /// Description shown in the platform's access views.
    pub description: &'static str,
}

/// FastSteer's own permissions (the platform registers the token permissions).
pub const PERMISSIONS: &[PermissionDef] = &[
    PermissionDef {
        name: SESSIONS_READ,
        scope: PermissionScope::Team,
        description: "List sessions of the team and read their details",
    },
    PermissionDef {
        name: SESSIONS_CREATE,
        scope: PermissionScope::Team,
        description: "Create browser sessions in the team",
    },
    PermissionDef {
        name: SESSIONS_END,
        scope: PermissionScope::Team,
        description: "End sessions of other team members",
    },
    PermissionDef {
        name: SESSIONS_WATCH,
        scope: PermissionScope::Team,
        description: "Watch the live view of other team members' sessions",
    },
    PermissionDef {
        name: AUDIT_READ,
        scope: PermissionScope::Team,
        description: "Query the audit log of the team",
    },
    PermissionDef {
        name: TOKENS_MANAGE,
        scope: PermissionScope::Team,
        description: "List and revoke API tokens that other team members created",
    },
    PermissionDef {
        name: SETTINGS_READ,
        scope: PermissionScope::Global,
        description: "Read egress, pre-pull and configuration details of the installation",
    },
];

/// A built-in role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleDef {
    /// Name.
    pub name: &'static str,
    /// Description.
    pub description: &'static str,
    /// Permissions and wildcards (`*`, `resource:*`) as the platform expands them.
    pub permissions: &'static [&'static str],
}

/// Built-in roles: `viewer`, `user`, `lead`, `admin`.
pub const ROLES: &[RoleDef] = &[
    RoleDef {
        name: "viewer",
        description: "Sees the team's sessions",
        permissions: &[SESSIONS_READ],
    },
    RoleDef {
        name: "user",
        description: "Creates sessions and manages own API tokens",
        permissions: &[SESSIONS_READ, SESSIONS_CREATE, TOKENS_READ, TOKENS_WRITE],
    },
    RoleDef {
        name: "lead",
        description: "A user who can also end and watch teammates' sessions, manage the team's API tokens and read the audit log",
        permissions: &[
            SESSIONS_READ,
            SESSIONS_CREATE,
            TOKENS_READ,
            TOKENS_WRITE,
            TOKENS_MANAGE,
            SESSIONS_END,
            SESSIONS_WATCH,
            AUDIT_READ,
        ],
    },
    RoleDef {
        name: "admin",
        description: "Every permission",
        permissions: &["*"],
    },
];

/// An action on one session (`30-interfaces.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAction {
    /// Read details.
    Read,
    /// Attach a control connection (CDP, `/json/*`).
    Attach,
    /// Live view.
    Watch,
    /// End.
    End,
    /// Rotate the session token.
    RotateToken,
}

/// How the caller relates to a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRelation {
    /// The caller is the owner (principal auth).
    pub owner: bool,
    /// The caller presented the session's valid token.
    pub token_holder: bool,
    /// The caller holds the permission the action needs in the session's team
    /// ([`SessionAction::team_permission`]).
    pub team_permission: bool,
    /// The caller holds `sessions:read` in the session's team (decides 403 versus 404).
    pub can_read: bool,
}

/// Result of [`SessionAction::decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed.
    Allow,
    /// 403: the session is visible but the action is not allowed.
    Forbidden,
    /// 404: the session is not visible to the caller.
    NotFound,
}

impl SessionAction {
    /// The team permission that allows the action for non-owners, if any. Attaching and
    /// rotating the token are owner-only: a new token is full control of the browser, so a
    /// permission that may only end a teammate's session must not obtain one (S1-01).
    pub fn team_permission(self) -> Option<&'static str> {
        match self {
            SessionAction::Read => Some(SESSIONS_READ),
            SessionAction::Watch => Some(SESSIONS_WATCH),
            SessionAction::End => Some(SESSIONS_END),
            SessionAction::Attach | SessionAction::RotateToken => None,
        }
    }

    /// The table of §3.2: owners may do everything; token holders may read, attach and end;
    /// team members need the action's permission and can never attach or rotate the token
    /// (403); everyone else gets 404.
    pub fn decide(self, r: SessionRelation) -> Decision {
        if r.owner {
            return Decision::Allow;
        }
        let token_ok = matches!(
            self,
            SessionAction::Read | SessionAction::Attach | SessionAction::End
        );
        if r.token_holder && token_ok {
            return Decision::Allow;
        }
        if self.team_permission().is_some() && r.team_permission {
            return Decision::Allow;
        }
        if r.can_read || r.token_holder {
            Decision::Forbidden
        } else {
            Decision::NotFound
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_names() {
        let names: Vec<_> = PERMISSIONS.iter().map(|p| p.name).collect();
        assert_eq!(
            names,
            [
                "sessions:read",
                "sessions:create",
                "sessions:end",
                "sessions:watch",
                "audit:read",
                "tokens:manage",
                "settings:read"
            ]
        );
        assert_eq!(
            PERMISSIONS
                .iter()
                .filter(|p| p.scope == PermissionScope::Global)
                .count(),
            1
        );
        for p in PERMISSIONS {
            assert!(p.description.len() < 200 && !p.description.contains('\n'));
        }
    }

    #[test]
    fn roles_build_on_each_other() {
        let role = |n: &str| ROLES.iter().find(|r| r.name == n).unwrap().permissions;
        for p in role("viewer") {
            assert!(role("user").contains(p));
        }
        for p in role("user") {
            assert!(role("lead").contains(p));
        }
        assert_eq!(role("admin"), &["*"]);
        assert!(!role("user").contains(&TOKENS_MANAGE));
        assert!(role("lead").contains(&TOKENS_MANAGE));
        let known: Vec<_> = PERMISSIONS
            .iter()
            .map(|p| p.name)
            .chain([TOKENS_READ, TOKENS_WRITE, "*"])
            .collect();
        for r in ROLES {
            for p in r.permissions {
                assert!(known.contains(p), "{p}");
            }
        }
    }

    #[test]
    fn session_table() {
        use Decision::*;
        use SessionAction::*;
        let rel = |owner, token_holder, team_permission, can_read| SessionRelation {
            owner,
            token_holder,
            team_permission,
            can_read,
        };
        for a in [Read, Attach, Watch, End, RotateToken] {
            assert_eq!(a.decide(rel(true, false, false, false)), Allow);
            assert_eq!(a.decide(rel(false, false, false, false)), NotFound);
        }
        assert_eq!(Read.decide(rel(false, true, false, false)), Allow);
        assert_eq!(Attach.decide(rel(false, true, false, false)), Allow);
        assert_eq!(End.decide(rel(false, true, false, false)), Allow);
        assert_eq!(Watch.decide(rel(false, true, false, false)), Forbidden);
        assert_eq!(
            RotateToken.decide(rel(false, true, false, false)),
            Forbidden
        );
        assert_eq!(Read.decide(rel(false, false, true, true)), Allow);
        assert_eq!(Attach.decide(rel(false, false, true, true)), Forbidden);
        assert_eq!(Watch.decide(rel(false, false, true, true)), Allow);
        assert_eq!(Watch.decide(rel(false, false, false, true)), Forbidden);
        assert_eq!(End.decide(rel(false, false, true, true)), Allow);
        assert_eq!(RotateToken.decide(rel(false, false, true, true)), Forbidden);
        assert_eq!(
            RotateToken.decide(rel(false, false, false, false)),
            NotFound
        );
        assert_eq!(End.team_permission(), Some("sessions:end"));
        assert_eq!(Attach.team_permission(), None);
        assert_eq!(RotateToken.team_permission(), None);
    }
}
