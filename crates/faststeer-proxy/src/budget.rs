//! The broker-wide budget for messages it has to hold whole: CDP commands on their way through
//! the filter, live-view frames and `/json` answers. Traffic that is only passed on (browser
//! answers, Playwright) is copied through fixed buffers and needs no budget.
//!
//! Every reservation counts against the session, its team and the whole replica, in that order,
//! so one session or one team can use up only its own share. A reservation that is not granted
//! within [`BudgetLimits::wait`] fails with [`Busy`].

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::limits;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio::time::Instant;

/// Messages up to this size are not counted: they fit the fixed buffers of a connection.
pub const SMALL_MESSAGE: usize = 32 * 1024;
/// Messages above this size are checked one at a time.
const LARGE_CHECK: usize = 1024 * 1024;
/// Smallest share of a session, so that one live-view frame of the largest size always fits.
const MIN_SESSION_SHARE: usize = 16 * 1024 * 1024;
const UNIT: usize = 1024;

/// How much a replica holds and how it is shared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetLimits {
    /// Bytes for all sessions together.
    pub total: usize,
    /// Bytes for the sessions of one team.
    pub per_team: usize,
    /// Bytes for one session.
    pub per_session: usize,
    /// Longest wait for a reservation.
    pub wait: Duration,
}

impl BudgetLimits {
    /// Shares of `total`: half for a team, a sixth for a session, and always enough for one
    /// client message of `largest_client_message` bytes.
    pub fn new(total: usize, largest_client_message: usize) -> Self {
        let per_session = (total / 6)
            .max(largest_client_message)
            .max(MIN_SESSION_SHARE);
        let per_team = (total / 2).max(per_session);
        Self {
            total: total.max(per_team),
            per_team,
            per_session,
            wait: Duration::from_secs(30),
        }
    }
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self::new(
            limits::MESSAGE_MEMORY.default as usize,
            limits::CDP_CLIENT_MESSAGE.default as usize,
        )
    }
}

/// No room in the budget within the wait limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the broker holds too many large messages; try again")]
pub struct Busy;

/// Whom a reservation is counted for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetKey {
    /// The session.
    pub session: SessionId,
    /// Its team.
    pub team: TeamName,
}

#[derive(Debug)]
struct Pool {
    bytes: Arc<Semaphore>,
    json: Arc<Semaphore>,
}

impl Pool {
    fn new(bytes: usize) -> Self {
        Self {
            bytes: Arc::new(Semaphore::new(bytes / UNIT)),
            json: Arc::new(Semaphore::new(1)),
        }
    }
}

/// Pools that exist while somebody holds or waits for a part of them.
#[derive(Debug)]
struct Pools<K> {
    map: HashMap<K, Weak<Pool>>,
    sweep_at: usize,
}

impl<K: Eq + Hash + Clone> Pools<K> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            sweep_at: 64,
        }
    }

    fn get(&mut self, key: &K, bytes: usize) -> Arc<Pool> {
        if let Some(p) = self.map.get(key).and_then(Weak::upgrade) {
            return p;
        }
        if self.map.len() >= self.sweep_at {
            self.map.retain(|_, p| p.strong_count() > 0);
            self.sweep_at = 64 + 2 * self.map.len();
        }
        let p = Arc::new(Pool::new(bytes));
        self.map.insert(key.clone(), Arc::downgrade(&p));
        p
    }
}

#[derive(Debug)]
struct Inner {
    limits: BudgetLimits,
    total: Arc<Semaphore>,
    teams: Mutex<Pools<TeamName>>,
    sessions: Mutex<Pools<SessionId>>,
    checks: Semaphore,
}

/// The budget of one broker replica; clones share it.
#[derive(Clone, Debug)]
pub struct MessageBudget(Arc<Inner>);

impl Default for MessageBudget {
    fn default() -> Self {
        Self::new(BudgetLimits::default())
    }
}

#[derive(Debug)]
struct Held {
    permits: [OwnedSemaphorePermit; 3],
    // The pools must live as long as a part of them is taken: a new pool would start full.
    _pools: [Arc<Pool>; 2],
}

/// Reserved bytes; dropping it gives them back.
#[derive(Debug)]
pub struct Reservation(Option<Held>);

impl Reservation {
    /// Gives back everything above `bytes`.
    pub(crate) fn shrink(&mut self, bytes: usize) {
        if bytes <= SMALL_MESSAGE {
            self.0 = None;
        }
        if let Some(h) = &mut self.0 {
            for p in &mut h.permits {
                let extra = p.num_permits().saturating_sub(bytes.div_ceil(UNIT));
                drop(p.split(extra));
            }
        }
    }
}

/// The only `/json` request of a session.
#[derive(Debug)]
pub(crate) struct JsonTurn {
    _permit: OwnedSemaphorePermit,
    _pool: Arc<Pool>,
}

async fn take(s: &Arc<Semaphore>, units: u32) -> Result<OwnedSemaphorePermit, Busy> {
    s.clone().acquire_many_owned(units).await.map_err(|_| Busy)
}

impl MessageBudget {
    /// A budget with these limits.
    pub fn new(limits: BudgetLimits) -> Self {
        Self(Arc::new(Inner {
            limits,
            total: Arc::new(Semaphore::new(limits.total / UNIT)),
            teams: Mutex::new(Pools::new()),
            sessions: Mutex::new(Pools::new()),
            checks: Semaphore::new(1),
        }))
    }

    /// The limits.
    pub fn limits(&self) -> BudgetLimits {
        self.0.limits
    }

    /// Bytes reserved now.
    pub fn reserved(&self) -> usize {
        self.0.limits.total / UNIT * UNIT - self.0.total.available_permits() * UNIT
    }

    fn session(&self, key: &BudgetKey) -> Arc<Pool> {
        let mut m = self.0.sessions.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&key.session, self.0.limits.per_session)
    }

    fn team(&self, key: &BudgetKey) -> Arc<Pool> {
        let mut m = self.0.teams.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&key.team, self.0.limits.per_team)
    }

    /// Reserves `bytes` for a session, waiting at most [`BudgetLimits::wait`]. Messages up to
    /// [`SMALL_MESSAGE`] pass at once. More than a session's share is [`Busy`] at once.
    pub async fn reserve(&self, key: &BudgetKey, bytes: usize) -> Result<Reservation, Busy> {
        if bytes <= SMALL_MESSAGE {
            return Ok(Reservation(None));
        }
        let l = &self.0.limits;
        if bytes > l.per_session {
            return Err(Busy);
        }
        let units = u32::try_from(bytes.div_ceil(UNIT)).map_err(|_| Busy)?;
        let (session, team) = (self.session(key), self.team(key));
        // The narrowest share first: whoever used up their own share waits there and holds
        // nothing the others need.
        let all = async {
            Ok([
                take(&session.bytes, units).await?,
                take(&team.bytes, units).await?,
                take(&self.0.total, units).await?,
            ])
        };
        let permits = tokio::time::timeout(l.wait, all)
            .await
            .map_err(|_| Busy)??;
        Ok(Reservation(Some(Held {
            permits,
            _pools: [session, team],
        })))
    }

    /// Waits until this is the only `/json` request of the session, at most until `deadline`.
    pub(crate) async fn json_turn(
        &self,
        key: &BudgetKey,
        deadline: Instant,
    ) -> Result<JsonTurn, Busy> {
        let pool = self.session(key);
        let permit = tokio::time::timeout_at(deadline, take(&pool.json, 1))
            .await
            .map_err(|_| Busy)??;
        Ok(JsonTurn {
            _permit: permit,
            _pool: pool,
        })
    }

    /// Held while a large message is parsed: parsing needs up to a few times the size of the
    /// message, so only one runs at a time.
    pub(crate) async fn check_turn(&self, bytes: usize) -> Option<SemaphorePermit<'_>> {
        if bytes <= LARGE_CHECK {
            return None;
        }
        self.0.checks.acquire().await.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn key(team: &str) -> BudgetKey {
        BudgetKey {
            session: SessionId::generate(),
            team: TeamName::parse(team).unwrap(),
        }
    }

    fn budget() -> MessageBudget {
        MessageBudget::new(BudgetLimits {
            total: 12 * MIB,
            per_team: 6 * MIB,
            per_session: 4 * MIB,
            wait: Duration::from_millis(100),
        })
    }

    #[test]
    fn shares_always_fit_the_largest_message() {
        let d = BudgetLimits::default();
        assert_eq!(d.total, 192 * MIB);
        assert_eq!((d.per_team, d.per_session), (96 * MIB, 32 * MIB));
        let big = BudgetLimits::new(128 * MIB, 64 * MIB);
        assert_eq!((big.per_team, big.per_session), (64 * MIB, 64 * MIB));
    }

    #[tokio::test]
    async fn one_session_or_team_cannot_use_up_the_budget() {
        let b = budget();
        let (a1, a2, c) = (key("a"), key("a"), key("c"));
        let held = b.reserve(&a1, 4 * MIB).await.unwrap();
        assert_eq!(b.reserve(&a1, MIB).await.unwrap_err(), Busy);
        let held2 = b.reserve(&a2, 2 * MIB).await.unwrap();
        assert_eq!(b.reserve(&a2, MIB).await.unwrap_err(), Busy);
        let other = b.reserve(&c, 4 * MIB).await.unwrap();
        assert_eq!(b.reserved(), 10 * MIB);
        drop((held, held2, other));
        assert_eq!(b.reserved(), 0);
        assert!(b.reserve(&a1, 4 * MIB).await.is_ok());
        assert_eq!(b.reserve(&a1, 5 * MIB).await.unwrap_err(), Busy);
    }

    #[tokio::test]
    async fn small_messages_pass_and_shrinking_gives_back() {
        let b = budget();
        let k = key("a");
        let mut held = b.reserve(&k, 4 * MIB).await.unwrap();
        assert!(b.reserve(&k, SMALL_MESSAGE).await.is_ok());
        held.shrink(MIB);
        assert_eq!(b.reserved(), MIB);
        assert!(b.reserve(&k, 3 * MIB).await.is_ok());
        held.shrink(10);
        assert_eq!(b.reserved(), 0);
    }

    #[tokio::test]
    async fn a_waiter_gets_what_is_given_back() {
        let b = MessageBudget::new(BudgetLimits {
            wait: Duration::from_secs(5),
            ..budget().limits()
        });
        let k = key("a");
        let held = b.reserve(&k, 4 * MIB).await.unwrap();
        let (b2, k2) = (b.clone(), k.clone());
        let waiting = tokio::spawn(async move { b2.reserve(&k2, 2 * MIB).await.is_ok() });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert!(waiting.await.unwrap());
    }

    #[tokio::test]
    async fn pools_of_gone_sessions_are_dropped() {
        let b = budget();
        for _ in 0..1000 {
            b.reserve(&key("a"), MIB).await.unwrap();
        }
        assert!(b.0.sessions.lock().unwrap().map.len() <= 65);
    }
}
