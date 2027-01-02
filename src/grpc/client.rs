//! gRPC `check_access`/`batch_check` client methods + the UNAUTHENTICATED
//! single-flight-retry wrapper (D-04, CONTRACT.md §1/§2/§9).
//!
//! **Feature-independence note:** unlike the REST transport's
//! `AxiamClient` (gated behind `feature = "rest"`, since it is built on
//! `reqwest`), this module depends only on [`crate::token::TokenManager`]
//! and [`crate::token::refresh_guard::RefreshedTokens`] (both always
//! compiled — see `src/token/manager.rs` / `src/token/refresh_guard.rs`), so
//! `cargo build --no-default-features --features grpc` builds a fully
//! working gRPC client with a fully working single-flight refresh
//! mechanism, with no REST transport pulled in at all. The actual
//! `POST /api/v1/auth/refresh` HTTP call is supplied by the caller as a
//! `do_refresh` closure at construction time (see [`AuthzGrpcClient::new`])
//! — exactly the same shared single-flight guard
//! ([`TokenManager::refresh_if_needed`]) that the REST transport's
//! `AxiamClient::refresh` (16-02) drives with its own `reqwest`-based
//! closure. A caller who has already constructed a `rest`-enabled
//! `AxiamClient` passes a closure that reuses it; a `grpc`-only consumer
//! supplies their own minimal HTTP call.
//!
//! The UNAUTHENTICATED-retry wrapper lives here, at the ASYNC call site —
//! never inside [`crate::grpc::interceptor::AuthInterceptor`], which is
//! synchronous (Pitfall 3).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tonic::Code;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;
use uuid::Uuid;

use crate::AxiamError;
use crate::grpc::r#gen::authorization_service_client::AuthorizationServiceClient;
use crate::grpc::r#gen::{
    BatchCheckAccessRequest as WireBatchCheckAccessRequest,
    CheckAccessRequest as WireCheckAccessRequest, CheckAccessResponse as WireCheckAccessResponse,
};
use crate::grpc::interceptor::AuthInterceptor;
use crate::token::TokenManager;
use crate::token::manager::overtaken;
use crate::token::refresh_guard::RefreshedTokens;
use crate::token::refresh_guard::within_deadline;

/// A single access check request (CONTRACT.md §1) — the gRPC-transport
/// equivalent of `crate::rest::authz::AccessCheckRequest`, matching the
/// `CheckAccessRequest` proto message shape
/// (`proto/axiam/v1/authorization.proto`).
///
/// `subject_id` is required here, unlike REST's `AccessCheckRequest` where it
/// is an `Option<Uuid>`.
///
/// As of contract 1.19 (SDK-Q10) the wire field is optional in the same sense
/// REST's is — an **empty** `subject_id` means "the subject carried by the
/// verified token", which proto3 spells as the empty string rather than as
/// absence. This type has not yet been relaxed to `Option<Uuid>` to match:
/// that is a breaking signature move and is tracked separately from the
/// artifact re-vendor that brought the proto in. Always passing the subject
/// explicitly remains valid and is what a service-mesh peer with no
/// request-scoped JWT must do; a non-empty value MUST equal the token's
/// subject, and a mismatch is refused (SEC-003).
#[derive(Debug, Clone)]
pub struct CheckAccessRequest {
    /// Tenant the authorization check is scoped to.
    pub tenant_id: Uuid,
    /// Subject to check access for. Unlike the REST transport, this is
    /// always required — see the struct doc comment for why.
    pub subject_id: Uuid,
    /// Permission action to check (CONTRACT.md §1 method vocabulary).
    pub action: String,
    /// Resource the action is checked against.
    pub resource_id: Uuid,
    /// Optional sub-resource scope narrowing the check. `None` means the
    /// check applies to the whole resource.
    pub scope: Option<String>,
}

/// The result of a single access check (mirrors `CheckAccessResponse`).
///
/// Field-for-field parallel to `crate::rest::authz::AccessDecision`
/// (`allowed: bool`, `reason: Option<String>`) — SDK-Q10/C2 aligned the two
/// deny-reason field names (this used to be `deny_reason` here vs. `reason`
/// on REST). They remain two distinct types rather than one shared
/// definition: this module is only compiled under `feature = "grpc"` and
/// `crate::rest::authz::AccessDecision` only under `feature = "rest"`, and
/// `src/lib.rs`'s module list is intentionally frozen post-16-01 (see its
/// doc comment) to avoid parallel-plan merge conflicts, so introducing a
/// new always-compiled shared module is deliberately out of scope here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDecision {
    /// Whether the checked action is permitted.
    ///
    /// **This field alone carries the outcome.** [`Self::reason_code`]
    /// explains it and never contradicts it.
    pub allowed: bool,
    /// Optional human-readable explanation for the decision.
    ///
    /// Sourced from the wire response's `reason` (field 4, contract 1.19),
    /// falling back to the deprecated `deny_reason` (field 2) only when
    /// `reason` is absent — see the [`From`] impl below for why the fallback
    /// is still required. `None` when neither field carries anything.
    pub reason: Option<String>,
    /// Machine-readable decision reason (CONTRACT.md §11 rule 9, B1
    /// deny-override): `"allowed"`, `"no_grant"`, or `"denied_by_rule"`.
    /// See [`crate::rest::authz::reason_code`] for the constants and for why
    /// this is a `String` rather than an enum.
    ///
    /// `None` when the server omits it — proto3 renders an unset `string` as
    /// `""`, and an older server that never sets field 3 is indistinguishable
    /// from one that set it empty. Both mean "no reason code", so both map to
    /// `None` rather than to `Some("")`, which would be a value callers could
    /// accidentally match on.
    pub reason_code: Option<String>,
}

impl From<WireCheckAccessResponse> for AccessDecision {
    fn from(wire: WireCheckAccessResponse) -> Self {
        // SDK-Q10 / CONTRACT.md §11.2 rule 9 (contract 1.19): read `reason`,
        // fall back to `deny_reason` only when `reason` is absent, and expose
        // exactly one reason accessor rather than two.
        //
        // The fallback is not vestigial: `reason` has explicit presence
        // precisely so a client can tell a pre-SDK-Q10 server (refuses with
        // `reason` absent and `deny_reason` set) from an allow (nothing to
        // say). Both fields carry the identical string on a current server;
        // `deny_reason` is removed at AXIAM 2.0, at which point this fallback
        // arm — and the `#[allow(deprecated)]` it needs — goes with it.
        let reason = {
            #[allow(deprecated)]
            let legacy = wire.deny_reason;
            wire.reason
                .or(Some(legacy))
                .filter(|reason| !reason.is_empty())
        };

        AccessDecision {
            allowed: wire.allowed,
            reason,
            reason_code: if wire.reason_code.is_empty() {
                None
            } else {
                Some(wire.reason_code)
            },
        }
    }
}

impl From<&CheckAccessRequest> for WireCheckAccessRequest {
    fn from(req: &CheckAccessRequest) -> Self {
        WireCheckAccessRequest {
            tenant_id: req.tenant_id.to_string(),
            subject_id: req.subject_id.to_string(),
            action: req.action.clone(),
            resource_id: req.resource_id.to_string(),
            scope: req.scope.clone(),
        }
    }
}

/// Who refreshes a gRPC client's session.
#[derive(Clone)]
pub(crate) enum Refresher {
    /// The application's closure, under the gRPC side's own single-flight call.
    Supplied(RefreshFn),
    /// The `AxiamClient` the gRPC client was built from.
    #[cfg(feature = "rest")]
    Shared(Box<crate::client::AxiamClient>),
}

type InnerClient = AuthorizationServiceClient<InterceptedService<Channel, AuthInterceptor>>;

/// Caller-supplied closure performing the actual `POST /api/v1/auth/refresh`
/// HTTP call. Receives the current refresh token (already unwrapped from
/// `Sensitive`, matching [`TokenManager::refresh_if_needed`]'s contract) and
/// returns the new token triple on success.
pub type RefreshFn = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<RefreshedTokens, AxiamError>> + Send>>
        + Send
        + Sync,
>;

/// gRPC transport client for `AuthorizationService` (`CheckAccess` /
/// `BatchCheckAccess`), reusing the single shared lazily-connected
/// [`Channel`] (Pitfall 5) and injecting auth + tenant metadata via
/// [`AuthInterceptor`] on every RPC.
#[derive(Clone)]
pub struct AuthzGrpcClient {
    inner: InnerClient,
    token_manager: Arc<TokenManager>,
    tenant_id: Uuid,
    refresher: Refresher,
}

impl AuthzGrpcClient {
    /// Wrap an already-constructed shared [`Channel`] (see
    /// [`crate::grpc::channel::build_channel`]) with the auth/tenant
    /// interceptor.
    ///
    /// This is for an application that holds the tokens itself, as a
    /// `grpc`-only build does: it stores them in `token_manager`, and
    /// `refresh_fn` performs the `POST /api/v1/auth/refresh` call driven on
    /// `UNAUTHENTICATED` (§9).
    ///
    /// This client's token manager is **not** the one of any `AxiamClient`:
    /// `AxiamClient::logout` does not clear it, so call
    /// [`TokenManager::clear`], and never give both the same refresh token,
    /// which is single use. To share the session of an `AxiamClient`, use
    /// `from_client` (with the `rest` feature) instead.
    pub fn new(
        channel: Channel,
        token_manager: Arc<TokenManager>,
        tenant_id: Uuid,
        refresh_fn: RefreshFn,
    ) -> Self {
        Self::build(
            channel,
            token_manager,
            tenant_id,
            Refresher::Supplied(refresh_fn),
        )
    }

    /// A gRPC client on the session of `client`: its token is sent, an
    /// `UNAUTHENTICATED` answer is refreshed by `client`'s own single-flight
    /// refresh (one call for REST and gRPC together, §9), and `client`'s
    /// sign-in, `logout` and `close` apply here too. `tenant_id` is sent as
    /// `x-tenant-id` and must be the token's tenant.
    #[cfg(feature = "rest")]
    pub fn from_client(
        channel: Channel,
        client: &crate::client::AxiamClient,
        tenant_id: Uuid,
    ) -> Self {
        let token_manager = Arc::new(client.token_manager().handle());
        let refresher = Refresher::Shared(Box::new(client.clone()));
        Self::build(channel, token_manager, tenant_id, refresher)
    }

    fn build(
        channel: Channel,
        token_manager: Arc<TokenManager>,
        tenant_id: Uuid,
        refresher: Refresher,
    ) -> Self {
        let interceptor = AuthInterceptor::new(Arc::clone(&token_manager), tenant_id);
        let inner = AuthorizationServiceClient::with_interceptor(channel, interceptor);
        Self {
            inner,
            token_manager,
            tenant_id,
            refresher,
        }
    }

    /// The tenant UUID this client was constructed with (never the slug
    /// form — see [`AuthInterceptor`] doc comment).
    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    /// `CheckAccess` — evaluate a single authorization check (CONTRACT.md
    /// §1). On `UNAUTHENTICATED`, drives the shared single-flight refresh
    /// (§9) and retries exactly once; never retries a second time (§9.3).
    pub async fn check_access(
        &self,
        request: CheckAccessRequest,
    ) -> Result<AccessDecision, AxiamError> {
        let wire_request = WireCheckAccessRequest::from(&request);

        let sent = sent(&self.token_manager);
        match self.try_check_access(wire_request.clone()).await {
            Ok(resp) => Ok(resp.into()),
            Err(status) if status.code() == Code::Unauthenticated => self
                .refresh_and_retry(sent, status, || self.try_check_access(wire_request.clone()))
                .await
                .map(Into::into),
            Err(status) => Err(status_to_axiam_error(status)),
        }
    }

    /// `BatchCheckAccess` — evaluate an ordered list of checks; results are
    /// returned in the same order as `requests` (CONTRACT.md §1). Shares the
    /// same UNAUTHENTICATED single-flight-retry behavior as
    /// [`Self::check_access`].
    ///
    /// A list of more than 100 is split into requests of at most 100, sent in
    /// order; when one fails, or the session is replaced in between, the whole
    /// call fails (§11.2 rule 15).
    pub async fn batch_check(
        &self,
        requests: Vec<CheckAccessRequest>,
    ) -> Result<Vec<AccessDecision>, AxiamError> {
        let mut decisions = Vec::with_capacity(requests.len());
        let session = self.token_manager.epoch();
        let mut chunks: Vec<_> = requests.chunks(crate::MAX_BATCH_CHECKS).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        for chunk in chunks {
            let wire_request = WireBatchCheckAccessRequest {
                requests: chunk.iter().map(WireCheckAccessRequest::from).collect(),
            };
            let sent = sent(&self.token_manager);
            let results = match self.try_batch_check(wire_request.clone()).await {
                Ok(results) => Ok(results),
                Err(status) if status.code() == Code::Unauthenticated => {
                    self.refresh_and_retry(sent, status, || {
                        self.try_batch_check(wire_request.clone())
                    })
                    .await
                }
                Err(status) => Err(status_to_axiam_error(status)),
            }?;
            if self.token_manager.epoch() != session {
                return Err(AxiamError::auth("the session changed during batch_check"));
            }
            decisions.extend(crate::batch_count(
                chunk.len(),
                results.into_iter().map(AccessDecision::from).collect(),
            )?);
        }
        Ok(decisions)
    }

    async fn try_check_access(
        &self,
        wire_request: WireCheckAccessRequest,
    ) -> Result<WireCheckAccessResponse, tonic::Status> {
        let mut client = self.inner.clone();
        client
            .check_access(wire_request)
            .await
            .map(|resp| resp.into_inner())
    }

    async fn try_batch_check(
        &self,
        wire_request: WireBatchCheckAccessRequest,
    ) -> Result<Vec<WireCheckAccessResponse>, tonic::Status> {
        let mut client = self.inner.clone();
        client
            .batch_check_access(wire_request)
            .await
            .map(|resp| resp.into_inner().results)
    }

    /// Drive the shared single-flight refresh (§9) then retry `attempt`
    /// exactly once; see [`refresh_and_retry`].
    async fn refresh_and_retry<T, F, Fut>(
        &self,
        sent: Sent,
        original: tonic::Status,
        attempt: F,
    ) -> Result<T, AxiamError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, tonic::Status>>,
    {
        refresh_and_retry(
            &self.token_manager,
            &self.refresher,
            sent,
            original,
            attempt,
        )
        .await
    }
}

/// What a request was sent with: the session's number and its access token.
pub(crate) type Sent = (u64, String);

/// Read [`Sent`] for a request about to be made.
pub(crate) fn sent(token_manager: &TokenManager) -> Sent {
    let epoch = token_manager.epoch();
    let observed = token_manager
        .cached_access_token()
        .map(|t| t.expose().clone())
        .unwrap_or_default();
    (epoch, observed)
}

/// Drive the shared single-flight refresh (§9) then retry `attempt` exactly
/// once. The interceptor itself never performs this — it is synchronous and
/// must not touch the async refresh mutex (Pitfall 3). Shared by
/// `AuthzGrpcClient` and [`crate::grpc::userinfo`].
///
/// [`Sent`] is read **before** the first attempt: a session replaced or ended
/// since then fails the call rather than replaying it under the new one (§9
/// rule 8), and a token refreshed since then is not refreshed again.
pub(crate) async fn refresh_and_retry<T, F, Fut>(
    token_manager: &TokenManager,
    refresher: &Refresher,
    (epoch, observed): Sent,
    original: tonic::Status,
    attempt: F,
) -> Result<T, AxiamError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, tonic::Status>>,
{
    // CONTRACT 1.52 N4.5 (C-12): a credential with no refresh token
    // (the §6.1 device shape) is never refreshed, on either transport.
    // With nothing to spend, surface the server's own UNAUTHENTICATED
    // message rather than entering the guard, which would return its
    // own generic "no refresh token available" text instead.
    if token_manager.epoch() != epoch {
        return Err(overtaken());
    }
    if !token_manager.has_refresh_token() {
        return Err(status_to_axiam_error(original));
    }

    match refresher {
        Refresher::Supplied(refresh_fn) => {
            let refresh_fn = Arc::clone(refresh_fn);
            let call = token_manager.enter(epoch);
            let mut changes = token_manager.changes();
            let refresh = crate::detached::run_detached(call.run(observed, move |refresh_token| {
                within_deadline(refresh_fn(refresh_token))
            }));
            // A caller whose session changed is told at once; the call runs on.
            tokio::select! {
                biased;
                () = async { let _ = changes.wait_for(|now| *now != epoch).await; } => {
                    return Err(overtaken());
                }
                outcome = refresh => outcome?,
            };
        }
        // Detached, and abandoned on a session change, by the client itself.
        #[cfg(feature = "rest")]
        Refresher::Shared(client) => {
            client
                .refresh_in(epoch, Some(crate::Sensitive::new(observed)))
                .await?;
        }
    }

    if token_manager.epoch() != epoch {
        return Err(overtaken());
    }
    attempt().await.map_err(status_to_axiam_error)
}

/// Map a terminal gRPC [`tonic::Status`] to an [`AxiamError`] per
/// CONTRACT.md §2's gRPC status table, via the shared `from_grpc_code`
/// helper (16-01). Shared with [`crate::grpc::userinfo`].
pub(crate) fn status_to_axiam_error(status: tonic::Status) -> AxiamError {
    AxiamError::from_grpc_code(status.code() as i32, status.message().to_string())
}
