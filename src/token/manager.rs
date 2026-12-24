//! `TokenManager` — holds the SDK's current access/refresh token state.
//!
//! CONTRACT.md §7: tokens are wrapped in [`crate::Sensitive`] immediately on
//! extraction from the cookie jar and never leave that wrapper except via
//! `pub(crate)`-only accessors.
//!
//! A fast, non-blocking cached-token read primitive
//! ([`TokenManager::cached_access_token`]) is provided for the sync gRPC
//! interceptor (RESEARCH.md Pitfall 3): `tonic::service::Interceptor::call`
//! is synchronous and must never `.lock().await` the async single-flight
//! refresh mutex owned by [`crate::token::refresh_guard`].

use crate::token::refresh_guard::{inside_refresh, within_deadline};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use crate::AxiamError;

use crate::Sensitive;

/// The cookie name AXIAM sets for the access token (CONTRACT.md §4, D-05).
pub const COOKIE_ACCESS: &str = "axiam_access";
/// The cookie name AXIAM sets for the refresh token.
pub const COOKIE_REFRESH: &str = "axiam_refresh";
/// The cookie name AXIAM sets for the (non-`HttpOnly`) CSRF token (§3).
pub const COOKIE_CSRF: &str = "axiam_csrf";

/// The token state of the current session, and what belongs to that session
/// alone.
#[derive(Default)]
pub(crate) struct TokenState {
    pub(crate) access: Option<Sensitive<String>>,
    pub(crate) refresh: Option<Sensitive<String>>,
    /// `exp` claim (Unix timestamp) decoded from the verified access token —
    /// never a hardcoded duration (RESEARCH.md Open Question #2).
    pub(crate) exp: Option<i64>,
    /// Resolved tenant UUID, cached after the first successful login/verify
    /// so gRPC (16-03) can reuse it for `x-tenant-id` metadata without
    /// re-decoding the token (RESEARCH.md Open Question #1).
    pub(crate) tenant_id: Option<uuid::Uuid>,
    /// This session's single-flight gate. A new session gets a new one, so
    /// nothing of an earlier session's refresh is waited for or shared.
    pub(crate) gate: Arc<SessionGate>,
    /// How many times a session was ended by `logout`, `close` or `clear`.
    ends: u64,
    /// Sign-ins started, and the start number of the last one adopted.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    started: u64,
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    adopted: u64,
}

/// One session's refresh: who holds the wire, and how the last call ended.
#[derive(Default)]
pub(crate) struct SessionGate {
    /// Held for as long as a refresh of this session is on the wire.
    pub(crate) wire: tokio::sync::Mutex<()>,
    outcome: Mutex<Outcome>,
}

#[derive(Default)]
struct Outcome {
    settled: u64,
    failure: Option<AxiamError>,
    /// Refresh requests of the REST client that were sent and have ended.
    wires: u64,
    /// The server answered one of them `401`.
    refused: bool,
}

impl TokenState {
    /// How many times a session was ended: a sign-in that started before an end
    /// must not sign anybody in after it (§9 rule 10).
    // Only the REST sign-in and logout paths use it.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn ends(&self) -> u64 {
        self.ends
    }

    /// The number of a sign-in that starts now.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn start_sign_in(&mut self) -> u64 {
        self.started += 1;
        self.started
    }

    /// Whether a sign-in started after number `start` has been adopted.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn superseded(&self, start: u64) -> bool {
        start < self.adopted
    }

    /// Mark sign-in number `start` as adopted, unless one started after it
    /// already was (§9 rule 10).
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn adopt_sign_in(&mut self, start: u64) -> bool {
        if start < self.adopted {
            return false;
        }
        self.adopted = start;
        true
    }
}

impl SessionGate {
    fn outcome(&self) -> MutexGuard<'_, Outcome> {
        self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many refresh calls of this session have settled.
    pub(crate) fn settled(&self) -> u64 {
        self.outcome().settled
    }

    /// Record how a refresh call ended.
    pub(crate) fn settle(&self, failure: Option<&AxiamError>) {
        let mut outcome = self.outcome();
        outcome.settled += 1;
        outcome.failure = failure.map(AxiamError::replicate);
    }

    /// Record the end of a refresh request that was sent. One that was never
    /// sent is not recorded: it says nothing about the session.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn wire_ended(&self, refused: bool) {
        let mut outcome = self.outcome();
        outcome.wires += 1;
        outcome.refused |= refused;
    }

    /// How many refresh requests have ended.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn wires(&self) -> u64 {
        self.outcome().wires
    }

    /// Whether the server refused to refresh this session, which ends it.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn refused(&self) -> bool {
        self.outcome().refused
    }

    /// The failure of a call that settled after the first `seen`, if the last
    /// one failed: what a caller that was waiting then is told (§9 rule 2).
    pub(crate) fn failure_since(&self, seen: u64) -> Option<AxiamError> {
        let outcome = self.outcome();
        (outcome.settled > seen)
            .then(|| outcome.failure.as_ref().map(AxiamError::replicate))
            .flatten()
    }
}

/// Holds the SDK's current token state.
pub struct TokenManager {
    state: Arc<Mutex<TokenState>>,
    /// Counts session changes. It moves only under the state lock, so that a
    /// check of it under that lock and what follows are one step.
    epoch: Arc<watch::Sender<u64>>,
}

/// A session that [`TokenManager::detach`] took out of service.
// Only the REST sign-in and logout paths use it.
#[cfg_attr(not(feature = "rest"), allow(dead_code))]
pub(crate) struct Detached {
    pub(crate) access: Option<Sensitive<String>>,
    pub(crate) gate: Arc<SessionGate>,
}

/// What a caller waiting on an abandoned refresh is told.
pub(crate) fn overtaken() -> AxiamError {
    AxiamError::auth(
        "the session was replaced or ended (login, logout or close) while the token was \
         being refreshed; the request was not replayed",
    )
}

impl Default for TokenManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenManager {
    /// Construct an empty (unauthenticated) token manager.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(TokenState::default())),
            epoch: Arc::new(watch::Sender::new(0)),
        }
    }

    /// A second handle on the same state, for a task that outlives its caller.
    pub(crate) fn handle(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            epoch: Arc::clone(&self.epoch),
        }
    }

    /// The state lock. Never held across an `await`.
    pub(crate) fn lock(&self) -> MutexGuard<'_, TokenState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of session changes so far.
    pub(crate) fn epoch(&self) -> u64 {
        *self.epoch.borrow()
    }

    /// A receiver that observes later session changes.
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.epoch.subscribe()
    }

    /// Replace the session held in `state` by an empty one, with its own gate.
    pub(crate) fn replace(&self, state: &mut TokenState) -> Detached {
        self.epoch.send_modify(|epoch| *epoch += 1);
        state.exp = None;
        state.refresh = None;
        Detached {
            access: state.access.take(),
            gate: std::mem::take(&mut state.gate),
        }
    }

    /// [`Self::replace`] as the end of a session: sign-ins started before it
    /// sign nobody in.
    pub(crate) fn detach(&self, state: &mut TokenState) -> Detached {
        state.ends += 1;
        self.replace(state)
    }

    /// Fast, non-blocking read of the currently cached access token.
    ///
    /// Safe to call from a synchronous context (e.g. a `tonic` interceptor);
    /// never waits for a refresh (RESEARCH.md Pitfall 3).
    pub fn cached_access_token(&self) -> Option<Sensitive<String>> {
        self.lock().access.as_ref().map(Sensitive::clone_inner)
    }

    /// Store the tokens of a new session, after login/verify_mfa.
    ///
    /// It replaces the earlier session whole: nothing of it is kept, not even
    /// where `refresh` or `exp` is `None`. A refresh in flight is not waited
    /// for; its waiters fail with [`AxiamError::Auth`] and its result is never
    /// stored.
    pub async fn set_tokens(
        &self,
        access: Sensitive<String>,
        refresh: Option<Sensitive<String>>,
        exp: Option<i64>,
        tenant_id: Option<uuid::Uuid>,
    ) {
        let mut state = self.lock();
        self.replace(&mut state);
        state.access = Some(access);
        state.refresh = refresh;
        state.exp = exp;
        state.tenant_id = tenant_id;
    }

    /// Clear all token state: the sign-out of the session held here.
    ///
    /// The state is gone at once. A refresh on the wire is then waited for (at
    /// most 30 seconds), so that when this returns the refresh call has kept
    /// whatever the server rotated and the application's sign-out can present
    /// it. Its callers get [`AxiamError::Auth`]. Called from inside a refresh
    /// call, this does not wait.
    pub async fn clear(&self) {
        let gate = {
            let mut state = self.lock();
            self.detach(&mut state).gate
        };
        if !inside_refresh() {
            // Past the deadline there is nothing more to wait for.
            let _ = within_deadline(async {
                let _ = gate.wire.lock().await;
                Ok(())
            })
            .await;
        }
    }

    /// The resolved tenant UUID, if known (populated after the first
    /// successful login/verify_mfa decodes the access token's `tenant_id`
    /// claim).
    pub async fn tenant_id(&self) -> Option<uuid::Uuid> {
        self.lock().tenant_id
    }

    /// The `exp` claim (Unix timestamp) of the current access token, if any.
    pub async fn exp(&self) -> Option<i64> {
        self.lock().exp
    }

    /// Whether a refresh token is currently held.
    ///
    /// CONTRACT 1.52 N4.5 (C-12): a §6.1 device (or client-credentials)
    /// credential is never refreshed, on either transport — it has no
    /// refresh token to spend. A gRPC caller checks this before entering the
    /// §9 guard, so an `UNAUTHENTICATED` on such a credential surfaces the
    /// server's own message rather than the guard's generic
    /// "no refresh token available" text.
    #[cfg(feature = "grpc")]
    pub(crate) fn has_refresh_token(&self) -> bool {
        self.lock().refresh.is_some()
    }
}
