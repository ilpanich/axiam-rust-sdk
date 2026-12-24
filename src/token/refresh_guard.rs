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
    /// The call runs inside the caller's future: dropping it releases the lock,
    /// abandons the request and lets the next caller make its own. A caller that
    /// can be cancelled should run this in a task of its own (§9 rule 8), as
    /// [`AxiamClient::refresh`](crate::client::AxiamClient::refresh) does.
    /// Refresh tokens are single use: a call abandoned after the server rotated
    /// one loses the new token, and the next call presents the spent one.
    ///
    /// [`Self::set_tokens`] or [`Self::clear`] called after this returned its
    /// future abandons the refresh: `do_refresh`'s future is dropped, nothing it
    /// returned is stored and every waiting caller gets [`AxiamError::Auth`].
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
        async move { call.run(observed, do_refresh, true).await }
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
    /// Refresh for this caller, or take the outcome of the call it waited for.
    ///
    /// With `drop_on_change` a session change drops `do_refresh`'s future; a
    /// caller that needs the call's effect on the old session passes `false`,
    /// and the call runs to its end.
    pub(crate) async fn run<F, Fut>(
        self,
        observed_access_token: String,
        do_refresh: F,
        drop_on_change: bool,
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
        let _on_the_wire = gate.wire.lock().await;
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
        let call = do_refresh(refresh_token);
        let outcome = if drop_on_change {
            tokio::select! {
                biased;
                () = async { let _ = changes.wait_for(|now| *now != epoch).await; } => {
                    return Err(overtaken());
                }
                outcome = call => outcome,
            }
        } else {
            call.await
        };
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
