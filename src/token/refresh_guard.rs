//! Single-flight refresh guard (CONTRACT.md §9).
//!
//! Guarantees exactly one underlying `POST /api/v1/auth/refresh` HTTP call
//! even under concurrent callers, via a [`tokio::sync::Mutex`] per session as
//! the single-flight gate: the FIRST caller to acquire the lock performs the
//! refresh; every other caller blocks on the same lock and, upon acquiring
//! it, takes that call's outcome: the newer token, or its failure.
//!
//! A 401 on the refresh call itself is `AxiamError::Auth` with **no** retry
//! loop (§9.3) — the caller must re-authenticate from scratch.

use crate::AxiamError;
use crate::Sensitive;
use crate::token::manager::SessionGate;
use crate::token::manager::{TokenManager, overtaken};
use std::future::Future;
use std::time::Duration;

/// How long a refresh the application supplies may take: the SDK's default
/// request timeout.
#[cfg(not(target_arch = "wasm32"))]
const REFRESH_DEADLINE: Duration = Duration::from_secs(30);

tokio::task_local! {
    /// Set while a refresh call runs, so that one which ends its own session
    /// does not wait for itself.
    static REFRESHING: ();
}

/// Whether the current task is inside a refresh call.
pub(crate) fn inside_refresh() -> bool {
    REFRESHING.try_with(|()| ()).is_ok()
}

/// `call`, given up after 30 seconds. A browser build has no timer
/// here; `fetch` carries its own.
pub(crate) async fn within_deadline<T>(
    call: impl Future<Output = Result<T, AxiamError>>,
) -> Result<T, AxiamError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::timeout(REFRESH_DEADLINE, call)
            .await
            .unwrap_or_else(|_| {
                Err(AxiamError::network(
                    "the refresh did not finish within 30 seconds",
                ))
            })
    }
    #[cfg(target_arch = "wasm32")]
    {
        call.await
    }
}

/// The shape of a successful `POST /api/v1/auth/refresh` outcome, decoupled
/// from any particular transport response type so this module has no
/// `reqwest` dependency of its own beyond what the caller-supplied closure
/// requires.
pub struct RefreshedTokens {
    /// The new access token issued by the refresh call.
    pub access: Sensitive<String>,
    /// The rotated refresh token, if the server issued one. Refresh tokens
    /// are single-use with rotation, so a `None` here means the caller
    /// should keep using the refresh token it already has (not all refresh
    /// flows rotate on every call).
    pub refresh: Option<Sensitive<String>>,
    /// Access token expiry as a Unix timestamp (seconds), if known.
    pub exp: Option<i64>,
    /// Tenant the new access token is scoped to, if the refresh response
    /// carried one.
    pub tenant_id: Option<uuid::Uuid>,
}

impl TokenManager {
    /// Drive the single-flight refresh: `do_refresh` performs the actual
    /// network call and is invoked **at most once** across any number of
    /// concurrent callers observing the same expired `observed_access_token`.
    ///
    /// `do_refresh` receives the current refresh token (already unwrapped
    /// from `Sensitive`, since it must be sent as the request body/cookie)
    /// and must return the new token triple on success. Its failure is the
    /// failure of every caller that was waiting for it; a caller that comes
    /// afterwards makes a call of its own.
    ///
    /// A call that takes longer than 30 seconds fails with
    /// [`AxiamError::Network`] (a browser build sets no timer).
    ///
    /// The call runs inside the caller's future: dropping it releases the lock,
    /// abandons the request and lets the next caller make its own. A caller that
    /// can be cancelled should run this in a task of its own (§9 rule 8), as
    /// [`AxiamClient::refresh`](crate::client::AxiamClient::refresh) does.
    /// Refresh tokens are single use: a call abandoned after the server rotated
    /// one loses the new token, and the next call presents the spent one.
    ///
    /// [`Self::set_tokens`] or [`Self::clear`] made while the call is on the
    /// wire does not drop it: the server has rotated the refresh token, and
    /// `do_refresh` must get to keep the new one. Nothing it returns is stored
    /// and its callers get [`AxiamError::Auth`]; `clear` waits for it.
    pub fn refresh_if_needed<F, Fut>(
        &self,
        observed_access_token: &str,
        do_refresh: F,
    ) -> impl Future<Output = Result<Sensitive<String>, AxiamError>>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<RefreshedTokens, AxiamError>>,
    {
        let call = self.enter(self.epoch());
        let observed = observed_access_token.to_string();
        async move {
            call.run(observed, |token| within_deadline(do_refresh(token)))
                .await
        }
    }

    /// Join the refresh of the session numbered `epoch`. Taken when a caller
    /// starts to wait, before any `await`: a call that fails after this moment
    /// is its failure too.
    pub(crate) fn enter(&self, epoch: u64) -> RefreshCall {
        let gate = self.lock().gate.clone();
        RefreshCall {
            manager: self.handle(),
            epoch,
            seen: gate.settled(),
            gate,
        }
    }
}

/// One caller's place at a session's single-flight gate.
pub(crate) struct RefreshCall {
    manager: TokenManager,
    epoch: u64,
    seen: u64,
    gate: std::sync::Arc<SessionGate>,
}

impl RefreshCall {
    /// The gate of the session this caller joined.
    #[cfg_attr(not(feature = "rest"), allow(dead_code))]
    pub(crate) fn gate(&self) -> std::sync::Arc<SessionGate> {
        self.gate.clone()
    }

    /// Refresh for this caller, or take the outcome of the call it waited for.
    ///
    /// A call once made runs to its end, whatever happens to the session: the
    /// sign-out of that session needs what it rotated. A caller still waiting
    /// to make one stops when the session changes.
    pub(crate) async fn run<F, Fut>(
        self,
        observed_access_token: String,
        do_refresh: F,
    ) -> Result<Sensitive<String>, AxiamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<RefreshedTokens, AxiamError>>,
    {
        let Self {
            manager,
            epoch,
            seen,
            gate,
        } = self;
        let mut changes = manager.changes();
        let _on_the_wire = tokio::select! {
            biased;
            () = async { let _ = changes.wait_for(|now| *now != epoch).await; } => {
                return Err(overtaken());
            }
            held = gate.wire.lock() => held,
        };
        let refresh_token = {
            let state = manager.lock();
            if manager.epoch() != epoch {
                return Err(overtaken());
            }
            // Another caller refreshed while this one waited.
            if let Some(current) = &state.access
                && current.expose() != &observed_access_token
            {
                return Ok(current.clone_inner());
            }
            if let Some(failure) = gate.failure_since(seen) {
                return Err(failure);
            }
            match &state.refresh {
                Some(token) => token.expose().clone(),
                None => {
                    return Err(AxiamError::auth(
                        "no refresh token available; re-authentication required",
                    ));
                }
            }
        };

        // §9.3: a 401 on the refresh call itself is AuthError with NO retry
        // loop — `do_refresh`'s `Result` is propagated as-is.
        let outcome = REFRESHING.scope((), do_refresh(refresh_token)).await;
        gate.settle(outcome.as_ref().err());

        let mut state = manager.lock();
        if manager.epoch() != epoch {
            return Err(overtaken());
        }
        let new_tokens = outcome?;
        let access = new_tokens.access.clone_inner();
        state.access = Some(new_tokens.access);
        if new_tokens.refresh.is_some() {
            state.refresh = new_tokens.refresh;
        }
        if new_tokens.exp.is_some() {
            state.exp = new_tokens.exp;
        }
        if new_tokens.tenant_id.is_some() {
            state.tenant_id = new_tokens.tenant_id;
        }
        Ok(access)
    }
}
