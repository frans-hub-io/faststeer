//! Limits of failed credential checks per client address (`limits.tokenFailuresPerMinute`), for
//! sign-in cookies and API tokens before the store is read, and for session tokens.
//!
//! - [`Failures::enter`] reserves a place in the address's budget for the time of one lookup, not
//!   of the request: a request that then waits for a browser holds nothing. While only lookups
//!   that are not decided yet use the budget up, a further one waits for them.
//! - A failure keeps the place, a success gives it back, so random credentials from one address
//!   cost the store about `limits.tokenFailuresPerMinute` reads a minute.
//! - A credential accepted from an address in the last [`ACCEPTED_TTL`] skips the budget of that
//!   address, so failures of somebody behind the same address do not refuse it. Only the budget is
//!   skipped: the credential is checked as always, and forgotten when that fails. The list is kept
//!   per address, so it does not tell another address whether a guess is right.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use franshub_auth::hash_token;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::edge::client_key;
use crate::ratelimit::Buckets;

/// How long an accepted credential skips the failure budget of its address; every use renews it. A
/// job that runs once a day stays remembered.
pub const ACCEPTED_TTL: Duration = Duration::from_secs(25 * 3600);
/// Most accepted credentials remembered; the one used longest ago is forgotten first.
pub const ACCEPTED_MAX: usize = 10_000;
/// Longest wait for lookups of the same address that are not decided yet.
const WAIT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct State {
    /// Last use by address and credential hash.
    accepted: HashMap<(String, String), Instant>,
    /// Undecided lookups by address.
    open: HashMap<String, (u32, Arc<Notify>)>,
}

/// Failed credential checks per client address.
pub struct Failures {
    budget: Buckets,
    state: Mutex<State>,
}

/// A credential of a request: its hash, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential(String);

impl Credential {
    /// A credential of a kind (`cookie`, `bearer`), so that equal values of two kinds differ.
    pub fn new(kind: &str, value: &str) -> Self {
        Self(hash_token(&format!("{kind}:{value}")))
    }
}

/// One lookup that [`Failures::enter`] let through. Dropped without a result (the client went
/// away), it counts as a failure.
pub struct Lookup<'a> {
    failures: &'a Failures,
    key: (String, String),
    reserved: bool,
}

impl Failures {
    /// Limits of `per_minute` failures per client address.
    pub fn per_minute(per_minute: u32) -> Self {
        Self {
            budget: Buckets::per_minute(per_minute),
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_accepted(state: &State, key: &(String, String)) -> bool {
        state
            .accepted
            .get(key)
            .is_some_and(|at| at.elapsed() < ACCEPTED_TTL)
    }

    fn accept(state: &mut State, key: (String, String)) {
        if state.accepted.len() >= ACCEPTED_MAX && !state.accepted.contains_key(&key) {
            state.accepted.retain(|_, at| at.elapsed() < ACCEPTED_TTL);
            if state.accepted.len() >= ACCEPTED_MAX
                && let Some(oldest) = state
                    .accepted
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone())
            {
                state.accepted.remove(&oldest);
            }
        }
        state.accepted.insert(key, Instant::now());
    }

    /// Lets one lookup of `credential` from `remote` through, or answers the seconds to wait.
    pub async fn enter(&self, remote: IpAddr, credential: &Credential) -> Result<Lookup<'_>, u64> {
        let key = (client_key(remote), credential.0.clone());
        let give_up = Instant::now() + WAIT;
        loop {
            let (seconds, decided) = {
                let mut state = self.state();
                if Self::is_accepted(&state, &key) {
                    return Ok(Lookup {
                        failures: self,
                        key,
                        reserved: false,
                    });
                }
                match self.budget.take(&key.0) {
                    Ok(()) => {
                        state.open.entry(key.0.clone()).or_default().0 += 1;
                        return Ok(Lookup {
                            failures: self,
                            key,
                            reserved: true,
                        });
                    }
                    Err(seconds) => match state.open.get(&key.0) {
                        None => return Err(seconds),
                        // Created under the lock: a result after this wakes it.
                        Some((_, n)) => (seconds, n.clone().notified_owned()),
                    },
                }
            };
            if tokio::time::timeout_at(give_up, decided).await.is_err() {
                return Err(seconds);
            }
        }
    }

    /// Whether a credential that is checked in memory may be checked: the seconds to wait when the
    /// budget of `remote` is empty and the credential was not accepted from there lately.
    pub fn refused(&self, remote: IpAddr, credential: &Credential) -> Option<u64> {
        let key = (client_key(remote), credential.0.clone());
        if Self::is_accepted(&self.state(), &key) {
            return None;
        }
        self.budget.exhausted(&key.0)
    }

    /// Remembers a credential that `remote` used with success or was just given.
    pub fn accepted(&self, remote: IpAddr, credential: &Credential) {
        let key = (client_key(remote), credential.0.clone());
        Self::accept(&mut self.state(), key);
    }

    /// Records a failure of `remote`, with the credential it presented, if any: the seconds to wait
    /// when the budget was empty already.
    pub fn failed(&self, remote: IpAddr, credential: Option<&Credential>) -> Option<u64> {
        let addr = client_key(remote);
        if let Some(c) = credential {
            self.state().accepted.remove(&(addr.clone(), c.0.clone()));
        }
        let over = self.budget.exhausted(&addr);
        self.budget.spend(&addr);
        over
    }
}

impl Lookup<'_> {
    /// The credential is valid: its place is free again and it is remembered.
    pub fn accepted(mut self) {
        let mut state = self.failures.state();
        Failures::accept(&mut state, self.key.clone());
        self.free(&mut state);
    }

    /// Nothing was decided about the credential (the store failed, or the request was refused for
    /// another reason), or it was valid and is used up: its place is free again.
    pub fn undecided(mut self) {
        let failures = self.failures;
        self.free(&mut failures.state());
    }

    /// The credential is not valid.
    pub fn failed(self) {
        if !self.reserved {
            self.failures.state().accepted.remove(&self.key);
            self.failures.budget.spend(&self.key.0);
        }
    }

    fn free(&mut self, state: &mut State) {
        if self.reserved {
            self.failures.budget.give_back(&self.key.0);
            self.close(state);
        }
    }

    fn close(&mut self, state: &mut State) {
        self.reserved = false;
        if let Some((n, decided)) = state.open.get_mut(&self.key.0) {
            *n -= 1;
            decided.notify_waiters();
            if *n == 0 {
                state.open.remove(&self.key.0);
            }
        }
    }
}

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        if self.reserved {
            let failures = self.failures;
            self.close(&mut failures.state());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));
    const TWO: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 8));

    fn cred(v: impl std::fmt::Display) -> Credential {
        Credential::new("bearer", &v.to_string())
    }

    async fn exhaust(f: &Failures, n: u32) {
        for i in 0..n {
            f.enter(ONE, &cred(i)).await.ok().unwrap().failed();
        }
        assert!(f.enter(ONE, &cred("another")).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn an_accepted_credential_skips_an_empty_budget_of_its_address_for_a_while() {
        let f = Failures::per_minute(3);
        f.enter(ONE, &cred("ci")).await.ok().unwrap().accepted();
        exhaust(&f, 3).await;
        f.enter(ONE, &cred("ci")).await.ok().unwrap().accepted();
        assert!(f.refused(ONE, &cred("ci")).is_none());
        assert!(f.refused(ONE, &cred("new")).is_some());
        // Another address has a budget, and no answer about credentials of this one.
        for i in 0..3 {
            f.enter(TWO, &cred(i)).await.ok().unwrap().failed();
        }
        assert!(f.enter(TWO, &cred("ci")).await.is_err());
        // Once it fails (revoked, expired) it is like any other.
        f.enter(ONE, &cred("ci")).await.ok().unwrap().failed();
        assert!(f.enter(ONE, &cred("ci")).await.is_err());
        // Not used for the whole time.
        f.accepted(ONE, &cred("ci"));
        tokio::time::advance(ACCEPTED_TTL).await;
        for i in 0..3 {
            f.enter(ONE, &cred(i)).await.ok().unwrap().failed();
        }
        assert!(f.enter(ONE, &cred("ci")).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_wait_for_undecided_ones_and_not_for_failed_ones() {
        let f = Arc::new(Failures::per_minute(2));
        let (a, b) = (
            f.enter(ONE, &cred("a")).await.ok().unwrap(),
            f.enter(ONE, &cred("b")).await.ok().unwrap(),
        );
        let waiter = {
            let f = f.clone();
            tokio::spawn(async move { f.enter(ONE, &cred("c")).await.map(Lookup::accepted) })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        a.accepted();
        assert!(waiter.await.unwrap().is_ok());
        // Failures, and clients that went away, leave nothing to wait for.
        drop(b);
        f.enter(ONE, &cred("d")).await.ok().unwrap().failed();
        let before = Instant::now();
        assert!(f.enter(ONE, &cred("e")).await.is_err());
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert!(f.state().open.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn random_credentials_at_the_same_time_get_no_more_lookups() {
        let f = Arc::new(Failures::per_minute(5));
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let f = f.clone();
                tokio::spawn(async move {
                    let Ok(l) = f.enter(ONE, &cred(i)).await else {
                        return 0;
                    };
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    l.failed();
                    1
                })
            })
            .collect();
        let mut lookups = 0;
        for t in tasks {
            lookups += t.await.unwrap();
        }
        assert_eq!(lookups, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn the_list_is_bounded_and_forgets_the_oldest() {
        let f = Failures::per_minute(1);
        for i in 0..=ACCEPTED_MAX {
            f.accepted(ONE, &cred(i));
            tokio::time::advance(Duration::from_micros(10)).await;
        }
        assert_eq!(f.state().accepted.len(), ACCEPTED_MAX);
        f.failed(ONE, None);
        assert!(f.refused(ONE, &cred(0)).is_some());
        assert!(f.refused(ONE, &cred(ACCEPTED_MAX)).is_none());
    }
}
