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

use std::sync::{Arc, RwLock};

use tokio::sync::{Mutex, OwnedMutexGuard, watch};

use crate::AxiamError;

use crate::Sensitive;

/// The cookie name AXIAM sets for the access token (CONTRACT.md §4, D-05).
pub const COOKIE_ACCESS: &str = "axiam_access";
/// The cookie name AXIAM sets for the refresh token.
pub const COOKIE_REFRESH: &str = "axiam_refresh";
/// The cookie name AXIAM sets for the (non-`HttpOnly`) CSRF token (§3).
pub const COOKIE_CSRF: &str = "axiam_csrf";

/// In-memory token state guarded by the async single-flight refresh mutex.
///
/// The [`Mutex`] itself is the single-flight gate for
/// [`crate::token::refresh_guard::refresh_if_needed`] — see that module for
/// the double-check pattern.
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
}

/// Holds the SDK's current token state plus a fast, lock-free cached read
/// path for synchronous callers (e.g. the future gRPC interceptor in 16-03).
pub struct TokenManager {
    pub(crate) state: Arc<Mutex<TokenState>>,
    /// Non-blocking cached copy of the current access token, kept in sync
    /// with `state.access` under the same critical sections. Read via
    /// [`TokenManager::cached_access_token`] without ever touching the
    /// async mutex.
    fast_access_cache: Arc<RwLock<Option<Sensitive<String>>>>,
    /// Held by whoever is changing the session: a refresh for as long as its
    /// call is on the wire, a sign-in or sign-out from before its request
    /// until its result is stored (§9 rule 8).
    gate: Arc<Mutex<()>>,
    /// Counts session changes. A refresh that sees it move is abandoned.
    epoch: Arc<watch::Sender<u64>>,
}

/// Proof that its holder is changing the session and that no refresh is on the
/// wire; see [`TokenManager::begin_change`].
///
/// Dropping it counts a second change, so that a request sent while it was held
/// does not count as one of the new session's.
pub(crate) struct SessionChange {
    epoch: Arc<watch::Sender<u64>>,
    _gate: OwnedMutexGuard<()>,
}

impl Drop for SessionChange {
    fn drop(&mut self) {
        // Before the gate is released: fields are dropped after this.
        self.epoch.send_modify(|epoch| *epoch += 1);
    }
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
            state: Arc::new(Mutex::new(TokenState {
                access: None,
                refresh: None,
                exp: None,
                tenant_id: None,
            })),
            fast_access_cache: Arc::new(RwLock::new(None)),
            gate: Arc::new(Mutex::new(())),
            epoch: Arc::new(watch::Sender::new(0)),
        }
    }

    /// A second handle on the same state, for a task that outlives its caller.
    #[cfg(feature = "grpc")]
    pub(crate) fn handle(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            fast_access_cache: Arc::clone(&self.fast_access_cache),
            gate: Arc::clone(&self.gate),
            epoch: Arc::clone(&self.epoch),
        }
    }

    /// Start replacing or ending the session: every refresh in flight or
    /// waiting is abandoned (§9 rule 8), and the returned guard keeps new ones
    /// off the wire until it is dropped. The wait is for another sign-in or
    /// sign-out only, never for a refresh.
    pub(crate) async fn begin_change(&self) -> SessionChange {
        self.epoch.send_modify(|epoch| *epoch += 1);
        SessionChange {
            _gate: Arc::clone(&self.gate).lock_owned().await,
            epoch: Arc::clone(&self.epoch),
        }
    }

    /// The number of session changes so far.
    pub(crate) fn epoch(&self) -> u64 {
        *self.epoch.borrow()
    }

    /// A receiver that observes later session changes.
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.epoch.subscribe()
    }

    /// The gate a refresh holds while its call is on the wire.
    pub(crate) fn gate(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.gate)
    }

    /// Fast, non-blocking read of the currently cached access token.
    ///
    /// Safe to call from a synchronous context (e.g. a `tonic` interceptor);
    /// never blocks on the async refresh mutex (RESEARCH.md Pitfall 3).
    pub fn cached_access_token(&self) -> Option<Sensitive<String>> {
        self.fast_access_cache
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|s| s.clone_inner()))
    }

    /// Store a freshly-obtained access/refresh token pair plus derived
    /// expiry and tenant id, updating both the authoritative async state and
    /// the fast-read cache atomically with respect to concurrent readers of
    /// the async lock (callers already hold `state.lock().await`, or use
    /// [`TokenManager::set_tokens`] for a fresh top-level assignment such as
    /// after login/verify_mfa).
    ///
    /// This is a new session: a refresh in flight is abandoned, its waiters
    /// fail with [`AxiamError::Auth`] and its result is never stored.
    pub async fn set_tokens(
        &self,
        access: Sensitive<String>,
        refresh: Option<Sensitive<String>>,
        exp: Option<i64>,
        tenant_id: Option<uuid::Uuid>,
    ) {
        let change = self.begin_change().await;
        self.write_tokens(&change, access, refresh, exp, tenant_id)
            .await;
    }

    /// [`Self::set_tokens`] for a caller that already holds the change.
    pub(crate) async fn write_tokens(
        &self,
        _change: &SessionChange,
        access: Sensitive<String>,
        refresh: Option<Sensitive<String>>,
        exp: Option<i64>,
        tenant_id: Option<uuid::Uuid>,
    ) {
        let mut guard = self.state.lock().await;
        if let Ok(mut cache) = self.fast_access_cache.write() {
            *cache = Some(access.clone_inner());
        }
        guard.access = Some(access);
        if refresh.is_some() {
            guard.refresh = refresh;
        }
        if exp.is_some() {
            guard.exp = exp;
        }
        if tenant_id.is_some() {
            guard.tenant_id = tenant_id;
        }
    }

    /// Clear all token state (used by `logout`). A refresh in flight is
    /// abandoned, as for [`Self::set_tokens`].
    pub async fn clear(&self) {
        let change = self.begin_change().await;
        self.erase(&change).await;
    }

    /// [`Self::clear`] for a caller that already holds the change.
    pub(crate) async fn erase(&self, _change: &SessionChange) {
        let mut guard = self.state.lock().await;
        guard.access = None;
        guard.refresh = None;
        guard.exp = None;
        if let Ok(mut cache) = self.fast_access_cache.write() {
            *cache = None;
        }
    }

    /// The resolved tenant UUID, if known (populated after the first
    /// successful login/verify_mfa decodes the access token's `tenant_id`
    /// claim).
    pub async fn tenant_id(&self) -> Option<uuid::Uuid> {
        self.state.lock().await.tenant_id
    }

    /// The `exp` claim (Unix timestamp) of the current access token, if any.
    pub async fn exp(&self) -> Option<i64> {
        self.state.lock().await.exp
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
    pub(crate) async fn has_refresh_token(&self) -> bool {
        self.state.lock().await.refresh.is_some()
    }

    /// Access the shared state handle for the single-flight refresh guard.
    pub(crate) fn state_handle(&self) -> Arc<Mutex<TokenState>> {
        Arc::clone(&self.state)
    }

    /// Access the fast-cache handle for the single-flight refresh guard.
    pub(crate) fn fast_cache_handle(&self) -> Arc<RwLock<Option<Sensitive<String>>>> {
        Arc::clone(&self.fast_access_cache)
    }
}
