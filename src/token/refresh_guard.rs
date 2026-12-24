//! Single-flight refresh guard (CONTRACT.md §9).
//!
//! Guarantees exactly one underlying `POST /api/v1/auth/refresh` HTTP call
//! even under concurrent callers, via the [`tokio::sync::Mutex`] itself as
//! the single-flight gate: the FIRST caller to acquire the lock performs the
//! refresh; every other caller blocks on the same lock and, upon acquiring
//! it, re-checks (double-check) whether a *newer* token already exists
//! before deciding whether to refresh again.
//!
//! A 401 on the refresh call itself is `AxiamError::Auth` with **no** retry
//! loop (§9.3) — the caller must re-authenticate from scratch.

use crate::AxiamError;
use crate::Sensitive;
use crate::token::manager::{TokenManager, overtaken};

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
    /// and must return the new token triple on success.
    ///
    /// The call runs inside the caller's future: dropping it releases the lock,
    /// abandons the request and lets the next caller make its own. A caller that
    /// can be cancelled should run this in a task of its own (§9 rule 8), as
    /// [`AxiamClient::refresh`](crate::client::AxiamClient::refresh) does.
    /// Refresh tokens are single use: a call abandoned after the server rotated
    /// one loses the new token, and the next call presents the spent one.
    ///
    /// [`Self::set_tokens`] or [`Self::clear`] called meanwhile abandons the
    /// refresh: `do_refresh`'s future is dropped, nothing it returned is stored
    /// and every waiting caller gets [`AxiamError::Auth`].
    pub async fn refresh_if_needed<F, Fut>(
        &self,
        observed_access_token: &str,
        do_refresh: F,
    ) -> Result<Sensitive<String>, AxiamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Result<RefreshedTokens, AxiamError>>,
    {
        self.refresh_in_epoch(self.epoch(), observed_access_token, do_refresh)
            .await
    }

    /// [`Self::refresh_if_needed`] for a caller that read the session's
    /// `epoch` before it sent the request that failed: a session changed since
    /// then is an error, not a token to replay that request with.
    pub(crate) async fn refresh_in_epoch<F, Fut>(
        &self,
        epoch: u64,
        observed_access_token: &str,
        do_refresh: F,
    ) -> Result<Sensitive<String>, AxiamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Result<RefreshedTokens, AxiamError>>,
    {
        let mut changes = self.changes();
        let gate = self.gate();
        let _on_the_wire = gate.lock().await;
        if self.epoch() != epoch {
            return Err(overtaken());
        }
        let state = self.state_handle();
        let fast_cache = self.fast_cache_handle();
        let mut guard = state.lock().await;

        // Double-check: if another concurrent caller already refreshed while
        // we waited for the lock, the current access token differs from what
        // this caller observed failing — just return the new one, no
        // refresh call needed.
        if let Some(current) = &guard.access
            && current.expose() != observed_access_token
        {
            return Ok(current.clone_inner());
        }

        // We are the single in-flight refresher.
        let refresh_token = guard
            .refresh
            .as_ref()
            .ok_or_else(|| AxiamError::Auth {
                message: "no refresh token available; re-authentication required".into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
            })?
            .expose()
            .clone();

        // §9.3: a 401 on the refresh call itself is AuthError with NO retry
        // loop — `do_refresh`'s `Result` is propagated as-is.
        // A session change drops the call, so that its response sets neither a
        // cookie nor a token after the newer operation has.
        let outcome = tokio::select! {
            biased;
            () = async { let _ = changes.wait_for(|now| *now != epoch).await; } => {
                return Err(overtaken());
            }
            outcome = do_refresh(refresh_token) => outcome,
        };
        if self.epoch() != epoch {
            return Err(overtaken());
        }
        let new_tokens = outcome?;

        guard.access = Some(new_tokens.access.clone_inner());
        if new_tokens.refresh.is_some() {
            guard.refresh = new_tokens.refresh;
        }
        if new_tokens.exp.is_some() {
            guard.exp = new_tokens.exp;
        }
        if new_tokens.tenant_id.is_some() {
            guard.tenant_id = new_tokens.tenant_id;
        }

        if let Ok(mut cache) = fast_cache.write() {
            *cache = Some(new_tokens.access.clone_inner());
        }

        Ok(new_tokens.access)
    }
}
