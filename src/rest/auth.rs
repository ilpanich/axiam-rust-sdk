//! REST auth flow: `login`/`verify_mfa`/`refresh`/`logout` (CONTRACT.md §1).
//!
//! Mirrors `crates/axiam-api-rest/src/handlers/auth.rs` request/response
//! shapes exactly (mirror only, no server crate dependency). Tokens are
//! delivered exclusively via `Set-Cookie` — `LoginResult` deliberately has
//! **no** `access_token` field (D-05).

use crate::wire::NoUrl as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AxiamError;
use crate::Sensitive;
use crate::client::{AxiamClient, NewSession, OrgIdentifier, SignIn, TenantIdentifier};
use crate::cookies::CookieJar;
#[cfg(not(target_arch = "wasm32"))]
use crate::token::jwks::Claims;
use crate::token::manager::SessionGate;
use crate::token::refresh_guard::RefreshedTokens;

const LOGIN_PATH: &str = "/api/v1/auth/login";
const MFA_VERIFY_PATH: &str = "/api/v1/auth/mfa/verify";
pub(crate) const REFRESH_PATH: &str = "/api/v1/auth/refresh";
const LOGOUT_PATH: &str = "/api/v1/auth/logout";
#[cfg(target_arch = "wasm32")]
pub(crate) const ME_PATH: &str = "/api/v1/auth/me";
const DEVICE_PATH: &str = "/api/v1/auth/device";

// ---------------------------------------------------------------------------
// Request bodies (mirror crates/axiam-api-rest/src/handlers/auth.rs)
// ---------------------------------------------------------------------------

// X-4/SDK-13: `Debug` is NOT derived on the two request bodies that carry
// plaintext credentials (`password`, `totp_code`) / a bearer challenge token —
// a derived `Debug` would print those secrets verbatim into any log or panic
// message. Manual `Debug` impls below redact the secret fields.
#[derive(Serialize)]
struct LoginRequestBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    org_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    org_slug: Option<String>,
    username_or_email: String,
    password: String,
}

impl std::fmt::Debug for LoginRequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequestBody")
            .field("tenant_id", &self.tenant_id)
            .field("org_id", &self.org_id)
            .field("tenant_slug", &self.tenant_slug)
            .field("org_slug", &self.org_slug)
            .field("username_or_email", &self.username_or_email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct MfaVerifyRequestBody {
    challenge_token: String,
    totp_code: String,
}

impl std::fmt::Debug for MfaVerifyRequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Both fields are sensitive: `totp_code` is a live second factor and
        // `challenge_token` is a short-lived "logging in as this user" bearer.
        f.debug_struct("MfaVerifyRequestBody")
            .field("challenge_token", &"[REDACTED]")
            .field("totp_code", &"[REDACTED]")
            .finish()
    }
}

/// The `403` body of `POST /api/v1/auth/login` when the tenant requires MFA
/// and the account has none (CONTRACT.md §25.2).
#[derive(Deserialize)]
struct MfaSetupRequiredResponseWire {
    #[serde(default)]
    mfa_setup_required: bool,
    setup_token: String,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct RefreshRequestBody {
    tenant_id: Uuid,
    org_id: Uuid,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Serialize)]
struct LogoutRequestBody {
    session_id: Uuid,
}

// ---------------------------------------------------------------------------
// Response bodies (mirror server shapes; Deserialize only, no server dep)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct LoginUserInfoWire {
    #[allow(dead_code)]
    pub(crate) id: Uuid,
    #[allow(dead_code)]
    username: String,
    #[allow(dead_code)]
    email: String,
    /// CONTRACT.md §5.2. Absent on a server older than contract 1.31, and
    /// `false` is the safe reading of absent: the client then offers no
    /// cross-tenant action rather than offering one that would 403.
    #[serde(default)]
    organization_level: bool,
    /// CONTRACT.md §5.2.2 — the tenant being **acted on**.
    #[serde(default)]
    tenant_id: Option<Uuid>,
    /// CONTRACT.md §5.2.2 — the tenant this principal's record **lives in**.
    ///
    /// Equal to `tenant_id` for every ordinary principal; they diverge only
    /// once an organization-level principal selects another acting tenant.
    /// Absent on a server older than contract 1.34, where the two cannot
    /// diverge at all, so [`LoginResult::principal_tenant_id`] falls back to
    /// `tenant_id` rather than to `None`.
    #[serde(default)]
    principal_tenant_id: Option<Uuid>,
    /// CONTRACT.md §5.2.2 — slug of `principal_tenant_id` (`"organization"`
    /// for an organization-level principal).
    #[serde(default)]
    principal_tenant_slug: Option<String>,
    /// CONTRACT.md §5.2.2 — the caller's organization as a UUID, so a client
    /// holding only the slug does not have to reach `GET
    /// /api/v1/organizations` (`super-admin`-only, and a list of possibly
    /// several) to address the
    /// `/organizations/{org_id}/…` routes.
    #[serde(default)]
    org_id: Option<Uuid>,
    /// CONTRACT.md §5.2.3 — the tenants this caller's roles reach, when they
    /// are restricted to particular ones. Absent means unrestricted.
    #[serde(default)]
    reachable_tenant_ids: Option<Vec<Uuid>>,
}

impl LoginUserInfoWire {
    /// What this user object says about the principal's reach — the input to
    /// the §5.2 rule 1 gate on [`AxiamClient::acting_tenant`].
    pub(crate) fn principal_scope(&self) -> crate::client::PrincipalScope {
        crate::client::PrincipalScope {
            organization_level: self.organization_level,
            reachable_tenant_ids: self.reachable_tenant_ids.clone(),
        }
    }
}

/// `200 OK` body from `GET /api/v1/auth/me`.
#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
pub(crate) struct MeWire {
    pub(crate) user: LoginUserInfoWire,
}

/// `200 OK` body from `/api/v1/auth/login`, `/api/v1/auth/mfa/verify`, and
/// (fields overlap) `/api/v1/auth/refresh`.
#[derive(Debug, Deserialize)]
struct LoginSuccessResponseWire {
    user: LoginUserInfoWire,
    session_id: Uuid,
    expires_in: u64,
}

/// `202 Accepted` body from `/api/v1/auth/login` when MFA is required.
///
/// Not `Debug`: it holds the challenge token until it is wrapped (§7 rule 1).
#[derive(Deserialize)]
struct MfaRequiredResponseWire {
    challenge_token: String,
    available_methods: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Deserialize)]
struct RefreshSuccessResponseWire {
    expires_in: u64,
}

/// `200 OK` body from `/api/v1/auth/device` (server `DeviceAuthResponse`).
///
/// No `Debug`: it holds the raw token until [`DeviceToken`] wraps it.
#[derive(Deserialize)]
struct DeviceAuthResponseWire {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

/// The result of [`AxiamClient::authenticate_device`] — CONTRACT.md §6.1
/// rule 6.
///
/// The one place in this SDK a token is handed back in a value rather than
/// kept only in the cookie jar, because the device login delivers it in the
/// response body and sets no cookie. It is also adopted as the client's own
/// credential, so most callers never need to read it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DeviceToken {
    /// The access token. [`Sensitive`] (§7): redacted in every rendering.
    ///
    /// **Certificate-bound** when AXIAM itself terminated the TLS handshake
    /// (§6.1 rule 9): it carries `cnf: {"x5t#S256": …}` naming the certificate
    /// that obtained it, and is refused on any connection that does not present
    /// that certificate. Keep using it through *this* client, which presents
    /// the certificate on REST and gRPC alike; handing it to a second client
    /// without the certificate is the theft scenario the binding exists to
    /// close, and fails with `401`.
    pub access_token: Sensitive<String>,
    /// Always `"Bearer"`, bound or not — `token_type` does not say whether a
    /// token is bound (§1.1.1 rule 5). The `cnf` claim does.
    pub token_type: String,
    /// The access-token lifetime in seconds (the server's default is 900).
    ///
    /// There is **no refresh token** (§6.1 rule 6). Call
    /// [`AxiamClient::authenticate_device`] again before this runs out; it
    /// costs one TLS handshake.
    pub expires_in: u64,
}

// ---------------------------------------------------------------------------
// Public result type — CONTRACT.md §1, D-05 (no access_token field)
// ---------------------------------------------------------------------------

/// The outcome of [`AxiamClient::login`]/[`AxiamClient::verify_mfa`].
///
/// **No `access_token` field exists here or anywhere else in this SDK's
/// public API** — AXIAM delivers tokens exclusively via `Set-Cookie`
/// (D-05). After a successful (non-MFA) call, the access token is already
/// present in the client's cookie jar and its claims have been decoded into
/// the internal [`crate::token::TokenManager`].
#[derive(Debug)]
pub struct LoginResult {
    /// `true` if the server responded with an MFA challenge instead of a
    /// completed session; call [`AxiamClient::verify_mfa`] next.
    pub mfa_required: bool,
    /// Set when `mfa_required` is `true` — the opaque challenge token to
    /// pass to [`AxiamClient::verify_mfa`]. Treated as sensitive (short-lived
    /// bearer of "logging in as this user") even though it is not a full
    /// session token.
    pub challenge_token: Option<Sensitive<String>>,
    /// Authentication methods available to satisfy the MFA challenge (only
    /// populated when `mfa_required` is `true`).
    pub available_methods: Vec<String>,
    /// The server-issued session id (only populated on a completed,
    /// non-MFA-pending login/verify_mfa).
    pub session_id: Option<Uuid>,
    /// Access token lifetime in seconds, as reported by the server (only
    /// populated on a completed login/verify_mfa).
    pub expires_in: Option<u64>,
    /// `true` when the tenant requires MFA and this account has none —
    /// CONTRACT.md §25.2 rule 1.
    ///
    /// An **outcome**, not an error. The server answers `403` here with the
    /// token to finish, and mapping that through §2 to
    /// [`AxiamError::Authz`] told the caller they lacked permission to log in,
    /// when what the server said was recoverable and came with the means to
    /// recover. Pass `setup_token` to [`AxiamClient::mfa_setup_enroll`], show
    /// the user the URI, then [`AxiamClient::mfa_setup_confirm`], which
    /// completes this login.
    ///
    /// Additive here rather than a new type, because this result has always
    /// been one struct with flags rather than a discriminated union — so
    /// nothing that reads `mfa_required` today has to change.
    pub mfa_setup_required: bool,
    /// Authorizes the `mfa_setup_enroll`/`mfa_setup_confirm` pair; populated
    /// only when `mfa_setup_required` is `true`.
    pub setup_token: Option<Sensitive<String>>,
    /// Whether the account that just signed in is an **organization-level**
    /// principal — CONTRACT.md §5.2.
    ///
    /// Such a principal's record lives in its organization's reserved tenant,
    /// so its global grants apply in every tenant of that organization, and it
    /// can act on a different one by sending a different `X-Axiam-Tenant` on
    /// the next request — no re-login, because it already is a principal of
    /// every tenant there.
    ///
    /// Since contract 1.35 that reach can be narrowed per assignment, so this
    /// flag alone no longer decides what to offer: consult
    /// [`Self::reachable_tenant_ids`] as well (§5.2.3 rule 3).
    ///
    /// An ordinary tenant principal is a principal of exactly one tenant.
    /// Changing the header for one of those produces a `403`, so this flag is
    /// what an application checks *before* offering a tenant switch, rather
    /// than discovering the answer from a failed request.
    ///
    /// `false` on a completed login against a server older than contract 1.31,
    /// and `false` on the two pending outcomes, where no principal has been
    /// established yet.
    pub organization_level: bool,
    /// The tenant this login is **acting on** — CONTRACT.md §5.2.2.
    ///
    /// `None` on the two pending outcomes and against a server older than
    /// contract 1.34.
    pub tenant_id: Option<Uuid>,
    /// The tenant this principal's record **lives in** — CONTRACT.md §5.2.2.
    ///
    /// This is the tenant the account's own credentials belong to, and it is
    /// what a §23 registration record for *this* account must be sealed
    /// against — see [`AxiamClient::opaque_enrollment_for_self`].
    ///
    /// Defaults to [`Self::tenant_id`] when the server does not send it, which
    /// is exactly right there: a server older than contract 1.34 cannot switch
    /// the acting tenant, so the two cannot differ.
    ///
    /// [`AxiamClient::opaque_enrollment_for_self`]: crate::client::AxiamClient::opaque_enrollment_for_self
    pub principal_tenant_id: Option<Uuid>,
    /// Slug of [`Self::principal_tenant_id`] — `"organization"` for an
    /// organization-level principal. `None` when the server omits it.
    pub principal_tenant_slug: Option<String>,
    /// The caller's organization as a UUID — CONTRACT.md §5.2.2 rule 3.
    ///
    /// Read this rather than resolving a slug through `GET
    /// /api/v1/organizations`, which is `super-admin`-only and, for a
    /// deployment operator, lists every organization (§27.18 (a)): never take
    /// the first item for the caller's own.
    pub org_id: Option<Uuid>,
    /// The tenants this caller's roles reach, when restricted — CONTRACT.md
    /// §5.2.3.
    ///
    /// `None` means **unrestricted**, which is both the common case and the
    /// only thing a server older than contract 1.35 can mean. `Some(list)` is
    /// a deliberately narrowed organization-level account: an application
    /// offering a tenant switch MUST confine its choices to `list`, because
    /// naming anything outside it is refused at the header (§5.2.3 rule 4).
    ///
    /// Note the pairing with [`Self::organization_level`]: a narrowed account
    /// still reports `organization_level: true`, so gating on that flag alone
    /// offers tenants the server will refuse.
    pub reachable_tenant_ids: Option<Vec<Uuid>>,
}

impl LoginResult {
    pub(crate) fn mfa_required(challenge_token: String, available_methods: Vec<String>) -> Self {
        Self {
            mfa_required: true,
            challenge_token: Some(Sensitive::new(challenge_token)),
            available_methods,
            session_id: None,
            expires_in: None,
            mfa_setup_required: false,
            setup_token: None,
            // No principal is established until the login completes, so there
            // is nothing yet for this to be true of, nor any principal whose
            // tenant, organization or reach these could describe.
            organization_level: false,
            tenant_id: None,
            principal_tenant_id: None,
            principal_tenant_slug: None,
            org_id: None,
            reachable_tenant_ids: None,
        }
    }

    /// CONTRACT.md §25.2 rule 1 — the tenant requires MFA and this account has
    /// none.
    pub(crate) fn mfa_setup_required(setup_token: String) -> Self {
        Self {
            mfa_required: false,
            challenge_token: None,
            available_methods: Vec::new(),
            session_id: None,
            expires_in: None,
            mfa_setup_required: true,
            setup_token: Some(Sensitive::new(setup_token)),
            organization_level: false,
            tenant_id: None,
            principal_tenant_id: None,
            principal_tenant_slug: None,
            org_id: None,
            reachable_tenant_ids: None,
        }
    }

    /// A completed login for an ordinary tenant principal.
    ///
    /// Kept alongside [`Self::success_with_user`] so the call sites that
    /// complete a login without reading a user object — OPAQUE and the forced
    /// MFA setup path — do not have to assert a scope they were not told.
    pub(crate) fn success(session_id: Uuid, expires_in: u64) -> Self {
        Self {
            mfa_required: false,
            challenge_token: None,
            available_methods: Vec::new(),
            session_id: Some(session_id),
            expires_in: Some(expires_in),
            mfa_setup_required: false,
            setup_token: None,
            organization_level: false,
            tenant_id: None,
            principal_tenant_id: None,
            principal_tenant_slug: None,
            org_id: None,
            reachable_tenant_ids: None,
        }
    }

    /// A completed login, carrying the §5.2/§5.2.2/§5.2.3 scope the server
    /// reported about the principal.
    ///
    /// Takes the whole user object rather than the fields one at a time
    /// because they are read together and a server that omits one usually
    /// omits its neighbours: passing them individually invites a call site
    /// that forwards three of five and silently defaults the rest.
    pub(crate) fn success_with_user(
        session_id: Uuid,
        expires_in: u64,
        user: &LoginUserInfoWire,
    ) -> Self {
        Self {
            mfa_required: false,
            challenge_token: None,
            available_methods: Vec::new(),
            session_id: Some(session_id),
            expires_in: Some(expires_in),
            mfa_setup_required: false,
            setup_token: None,
            organization_level: user.organization_level,
            tenant_id: user.tenant_id,
            // §5.2.2 rule 1: absent means equal. A server older than contract
            // 1.34 omits this and cannot switch the acting tenant either, so
            // falling back to `tenant_id` is not a guess -- it is the only
            // value the field could have had there.
            principal_tenant_id: user.principal_tenant_id.or(user.tenant_id),
            principal_tenant_slug: user.principal_tenant_slug.clone(),
            org_id: user.org_id,
            reachable_tenant_ids: user.reachable_tenant_ids.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared post-success handling: extract cookies, verify, cache state
// ---------------------------------------------------------------------------

/// After any 200 response that sets `axiam_access`/`axiam_refresh`/
/// `axiam_csrf`, read them out of the jar (RESEARCH.md Pattern 1), decode
/// the access token's claims via the JWKS verifier to populate `exp` and
/// resolve `tenant_id`/`org_id`, and cache the CSRF token for §3 forwarding.
///
/// `pub(crate)` because CONTRACT.md §12.1's `sso_complete` establishes a
/// session the same way (addendum judgment call 16) and must run the identical
/// sync rather than a partial copy of it — see
/// [`AxiamClient::sso_complete`](crate::client::AxiamClient::sso_complete).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn absorb_session_cookies(
    client: &AxiamClient,
    sign_in: SignIn,
    user: Option<&LoginUserInfoWire>,
) -> Result<(), AxiamError> {
    // §9 rule 9: an overtaken sign-in does not fetch the keys any more.
    client.ensure_wanted(&sign_in)?;
    let access = sign_in
        .jar
        .access_token(client.base_url())
        .ok_or_else(|| AxiamError::Auth {
            message: "server response did not set the axiam_access cookie".into(),
            oauth: None,
            reason: None,
            set_reason: None,
            retry_after: None,
            refusal: None,
        })?;

    let claims = client
        .jwks_verifier()
        .verify_session_token(access.expose())
        .await?;

    let tenant_id = Uuid::parse_str(&claims.tenant_id).ok();
    let org_id = claims
        .org_id
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok());

    client.adopt(
        sign_in,
        NewSession {
            access,
            exp: Some(claims.exp),
            tenant_id,
            org_id,
            principal_tenant_id: user.and_then(|u| u.principal_tenant_id.or(u.tenant_id)),
            principal_scope: user.map(LoginUserInfoWire::principal_scope),
            bearer: false,
        },
    )
}

/// The browser form: page code cannot read the token, so who signed in is what
/// the server says, in the sign-in's answer or at `GET /api/v1/auth/me`.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn absorb_session_cookies(
    client: &AxiamClient,
    sign_in: SignIn,
    user: Option<&LoginUserInfoWire>,
) -> Result<(), AxiamError> {
    client.ensure_wanted(&sign_in)?;
    let asked;
    let user = match user {
        Some(user) => user,
        None => {
            asked = client.ask_who(&sign_in.jar).await?;
            &asked
        }
    };
    let access = sign_in
        .jar
        .access_token(client.base_url())
        .ok_or_else(|| AxiamError::auth("the browser holds no session"))?;
    // A refresh names the tenant the principal belongs to, not the one it acts on.
    let home = user.principal_tenant_id.or(user.tenant_id);
    let jar = sign_in.jar.clone();
    client.adopt(
        sign_in,
        NewSession {
            access,
            exp: None,
            tenant_id: home,
            org_id: user.org_id,
            principal_tenant_id: home,
            principal_scope: Some(user.principal_scope()),
            bearer: false,
        },
    )?;
    jar.set_user(Some(user.id));
    Ok(())
}

// ---------------------------------------------------------------------------
// Public REST auth methods
// ---------------------------------------------------------------------------

impl AxiamClient {
    /// The `200` leg shared by [`Self::login`] and [`Self::verify_mfa`]: parse
    /// the success body, absorb the session cookies, cache the principal
    /// tenant and scope, and build the [`LoginResult`].
    async fn complete_login_success(
        &self,
        response: crate::wire::Response,
        sign_in: SignIn,
    ) -> Result<LoginResult, AxiamError> {
        let wire: LoginSuccessResponseWire = response.json().await.no_url().map_err(deser_err)?;
        absorb_session_cookies(self, sign_in, Some(&wire.user)).await?;
        Ok(LoginResult::success_with_user(
            wire.session_id,
            wire.expires_in,
            &wire.user,
        ))
    }
}

impl AxiamClient {
    /// `POST /api/v1/auth/login` (CONTRACT.md §1).
    ///
    /// On success (no MFA), the access token is read from the cookie jar,
    /// verified, and cached — `LoginResult` itself never carries it (D-05).
    /// When the server signals MFA is required, returns
    /// `LoginResult { mfa_required: true, .. }` carrying the challenge
    /// token; call [`Self::verify_mfa`] next.
    pub async fn login(&self, email: &str, password: &str) -> Result<LoginResult, AxiamError> {
        // §18.1 rule 4: use-after-close is an error, not a reconnect.
        self.ensure_open()?;
        // §17.1 rule 9: entries are keyed by subject, not session, so any
        // credential change must drop them — otherwise a re-authentication as
        // a different principal inherits the previous one's decisions.
        self.decision_memo().clear();
        let sign_in = self.sign_in()?;
        self.login_as(sign_in, email, password).await
    }

    /// The password request of a sign-in that has its place already.
    pub(super) async fn login_as(
        &self,
        sign_in: SignIn,
        email: &str,
        password: &str,
    ) -> Result<LoginResult, AxiamError> {
        let body = self.build_login_body(email, password);
        let request = self
            .http()
            .post(self.url(LOGIN_PATH))
            // CONTRACT 1.52 N-§5-rule-2 (C-12): unconditional on every
            // outgoing request, including this pre-session call — the server
            // reads no acting tenant here, so §5.2 rule 1's header is
            // optional and harmless, but `tenant_headers_of` sends both
            // together and matches every other request builder in the crate.
            .tenant_headers_of(self)
            .json(&body);
        let response =
            self.send_sign_in(&sign_in, request)
                .await
                .map_err(|e| AxiamError::Network {
                    message: format!("login request failed: {e}"),
                    source: Some(Box::new(e)),
                })?;

        match response.status().as_u16() {
            200 => self.complete_login_success(response, sign_in).await,
            202 => {
                let wire: MfaRequiredResponseWire =
                    response.json().await.no_url().map_err(deser_err)?;
                self.challenge(&sign_in, Sensitive::new(wire.challenge_token.clone()))?;
                Ok(LoginResult::mfa_required(
                    wire.challenge_token,
                    wire.available_methods,
                ))
            }
            403 => self.mfa_setup_outcome(&sign_in, response).await,
            status => Err(map_error_response(status, response).await),
        }
    }

    /// A sign-in's `403`. CONTRACT.md §25.2 rule 1: one carrying
    /// `mfa_setup_required` is an OUTCOME, not a refusal.
    ///
    /// Matched on the body's own discriminant rather than the status alone: a
    /// genuine authorization refusal is also a `403`, and only one of the two
    /// carries a `setup_token`. The body is read as text first so a
    /// non-matching `403` still reaches the taxonomy mapper with its message
    /// intact.
    pub(super) async fn mfa_setup_outcome(
        &self,
        sign_in: &crate::client::SignIn,
        response: crate::wire::Response,
    ) -> Result<LoginResult, AxiamError> {
        let body = response.text().await.no_url().unwrap_or_default();
        if let Ok(wire) = serde_json::from_str::<MfaSetupRequiredResponseWire>(&body)
            && wire.mfa_setup_required
            && !wire.setup_token.is_empty()
        {
            self.ensure_wanted(sign_in)?;
            return Ok(LoginResult::mfa_setup_required(wire.setup_token));
        }
        Err(AxiamError::from_http_status(403, body))
    }

    /// `POST /api/v1/auth/mfa/verify` (CONTRACT.md §1).
    ///
    /// Completes the two-phase flow started by [`Self::login`] when
    /// `mfa_required` was `true`, using the challenge token captured
    /// internally from that prior `login()` call.
    pub async fn verify_mfa(&self, code: &str) -> Result<LoginResult, AxiamError> {
        // §18.1 rule 4: use-after-close is an error, not a reconnect.
        self.ensure_open()?;
        // §17.1 rule 9: entries are keyed by subject, not session, so any
        // credential change must drop them — otherwise a re-authentication as
        // a different principal inherits the previous one's decisions.
        self.decision_memo().clear();
        let sign_in = self.sign_in()?;
        let challenge = self
            .take_pending_mfa_challenge()
            .ok_or_else(|| AxiamError::Auth {
                message: "verify_mfa called with no pending MFA challenge — call login() first"
                    .into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
                refusal: None,
            })?;

        let body = MfaVerifyRequestBody {
            challenge_token: challenge.expose().clone(),
            totp_code: code.to_string(),
        };

        let request = self
            .http()
            .post(self.url(MFA_VERIFY_PATH))
            // CONTRACT 1.52 N-§5-rule-2 (C-12): see `login()`.
            .tenant_headers_of(self)
            .json(&body);
        let response =
            self.send_sign_in(&sign_in, request)
                .await
                .map_err(|e| AxiamError::Network {
                    message: format!("verify_mfa request failed: {e}"),
                    source: Some(Box::new(e)),
                })?;

        match response.status().as_u16() {
            200 => self.complete_login_success(response, sign_in).await,
            status => Err(map_error_response(status, response).await),
        }
    }

    /// `POST /api/v1/auth/refresh` (CONTRACT.md §1).
    ///
    /// Delegates to the single-flight guard
    /// ([`crate::token::TokenManager::refresh_if_needed`]) — this method
    /// contains no refresh HTTP logic of its own beyond driving that guard
    /// with the actual `reqwest` call as its closure.
    ///
    /// A sign-in that succeeds, `logout` or `close` made while this is in
    /// flight discards it (§9 rule 8): nothing of its result reaches the client
    /// and every caller waiting on it gets [`AxiamError::Auth`] at once. The
    /// request itself runs to its end, apart from the new session, so that a
    /// `logout` can present what it rotated.
    pub async fn refresh(&self) -> Result<(), AxiamError> {
        let manager = self.token_manager();
        let epoch = manager.epoch();
        let observed = manager.cached_access_token();
        self.refresh_in(epoch, observed).await
    }

    /// Refresh the session numbered `epoch`, whose token `observed` was found
    /// spent: a session changed since then is an error, and a token changed
    /// since then needs no second call (§9 rules 6(d) and 8).
    pub(crate) async fn refresh_in(
        &self,
        epoch: u64,
        observed: Option<Sensitive<String>>,
    ) -> Result<(), AxiamError> {
        // Overtaken first: a call of an ended session is told so (§9 rule 8).
        let jar = self.cookies_of(epoch)?;
        self.ensure_open()?;
        self.decision_memo().clear();
        let observed = observed.ok_or_else(|| AxiamError::Auth {
            message: "no access token to refresh — call login() first".into(),
            oauth: None,
            reason: None,
            set_reason: None,
            retry_after: None,
            refusal: None,
        })?;
        let observed_value = observed.expose().clone();
        // Checked at the send: these ids go out under session `epoch` only.
        let tenant_id = self.token_manager().tenant_id().await;
        let ids = self.refresh_ids(tenant_id)?;

        let call = self.token_manager().enter(epoch);
        let mut changes = self.token_manager().changes();
        let client = self.clone();
        let gate = call.gate();
        let refresh = call.run(observed_value, move |_refresh_token_unused| async move {
            #[cfg(test)]
            before_send::wait().await;
            #[cfg(target_arch = "wasm32")]
            let _turn = crate::client::cookie_turn().await;
            // The last step before the request leaves (§9 rule 10).
            client.cookies_of(epoch)?;
            client.refresh_wire(&jar, ids, &gate).await
        });
        let manager = self.token_manager().handle();
        let client = self.clone();
        let refresh = async move {
            refresh.await?;
            // Under the lock, so that nothing of an ended session is stored.
            let _state = manager.lock();
            if manager.epoch() == epoch {
                client.capture_csrf_from_jar();
                client.decision_memo().clear();
            }
            Ok(())
        };
        let refresh = crate::detached::run_detached(refresh);
        // A caller whose session changed is told at once.
        tokio::select! {
            biased;
            () = async { let _ = changes.wait_for(|now| *now != epoch).await; } => {
                Err(crate::token::manager::overtaken())
            }
            outcome = refresh => outcome,
        }
    }

    /// The ids a refresh names; `of_session` is the tenant of the session.
    fn refresh_ids(&self, of_session: Option<Uuid>) -> Result<RefreshRequestBody, AxiamError> {
        let tenant_id = of_session
            .or(match &self.inner.tenant {
                TenantIdentifier::Id(id) => Some(*id),
                TenantIdentifier::Slug(_) => None,
            })
            .ok_or_else(|| AxiamError::Auth {
                message: "tenant_id could not be resolved; login() must succeed before refresh()"
                    .into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
                refusal: None,
            })?;
        let org_id = self.resolved_org_id();
        // After a page reload the configuration may be all there is.
        #[cfg(target_arch = "wasm32")]
        let org_id = org_id.or(match self.org_identifier() {
            Some(OrgIdentifier::Id(id)) => Some(*id),
            _ => None,
        });
        let org_id = org_id.ok_or_else(|| AxiamError::Auth {
            message: "org_id could not be resolved; login() must succeed before refresh()".into(),
            oauth: None,
            reason: None,
            set_reason: None,
            retry_after: None,
            refusal: None,
        })?;
        Ok(RefreshRequestBody { tenant_id, org_id })
    }

    /// The one refresh request, on the cookies of one session. `gate` is told
    /// that it ended, and whether the server refused it.
    async fn refresh_wire(
        &self,
        jar: &CookieJar,
        body: RefreshRequestBody,
        gate: &SessionGate,
    ) -> Result<RefreshedTokens, AxiamError> {
        let mut request = self
            .http()
            .post(self.url(REFRESH_PATH))
            .tenant_headers_of(self)
            .json(&body);
        if let Some(csrf) = jar.csrf_token(self.base_url()) {
            request = request.header("X-CSRF-Token", csrf);
        } else {
            request = request.maybe_csrf_header(self);
        }
        let sent = AxiamClient::send_on(jar, request).await;
        gate.wire_ended();
        let response = sent.map_err(|e| AxiamError::Network {
            message: format!("refresh request failed: {e}"),
            source: Some(Box::new(e)),
        })?;

        match response.status().as_u16() {
            // The browser has taken the new cookies; nothing in the body matters.
            #[cfg(target_arch = "wasm32")]
            200 => Ok(RefreshedTokens {
                access: jar
                    .access_token(self.base_url())
                    .ok_or_else(|| AxiamError::auth("the browser holds no session"))?,
                refresh: jar.refresh_token(&self.url(REFRESH_PATH)),
                exp: None,
                tenant_id: None,
            }),
            #[cfg(not(target_arch = "wasm32"))]
            200 => {
                let wire: RefreshSuccessResponseWire =
                    response.json().await.no_url().map_err(deser_err)?;
                let access = jar
                    .access_token(self.base_url())
                    .ok_or_else(|| AxiamError::Auth {
                        message: "refresh response did not set axiam_access".into(),
                        oauth: None,
                        reason: None,
                        set_reason: None,
                        retry_after: None,
                        refusal: None,
                    })?;
                let claims = self
                    .jwks_verifier()
                    .verify_session_token(access.expose())
                    .await?;
                let _ = wire.expires_in; // exp is authoritative from claims, not this field
                Ok(RefreshedTokens {
                    access,
                    refresh: jar.refresh_token(&self.url(REFRESH_PATH)),
                    exp: Some(claims.exp),
                    tenant_id: Uuid::parse_str(&claims.tenant_id).ok(),
                })
            }
            status => Err(map_error_response(status, response).await),
        }
    }

    /// `POST /api/v1/auth/logout` (CONTRACT.md §1).
    ///
    /// With the credential of [`Self::authenticate_device`] there is no session
    /// to end: it is discarded, nothing is sent and the call succeeds.
    ///
    /// The session is this client's no longer from the moment this is called:
    /// its token state, cookies and CSRF value are taken away before anything
    /// is sent, and until the next sign-in an authenticated call fails with
    /// [`AxiamError::Auth`] without a request (§9 rule 9). A refresh already on
    /// the wire is waited for, so that the sign-out presents what it rotated.
    /// With the access token expired, or the sign-out answered `401`, the
    /// session is refreshed once, for the sign-out alone. When a refresh that
    /// was already on the wire fails, a `401` included, the sign-out is still
    /// tried once with the access token held. Only a `204` of the sign-out is
    /// success. Any refusal (a `401` of the sign-out's own refresh too, which
    /// does not prove that the session is over), a timeout or a transport
    /// failure is returned: the server may then still hold the session, so do
    /// not tell the person that they are signed out. A caller that stops waiting (a timeout,
    /// a dropped future) does not stop the sign-out.
    ///
    /// In the browser build the sign-out is sent even when this client knows of
    /// no session: the browser may hold one, from before a page reload or from a
    /// sign-in that was reported as failed. It takes its turn after a sign-in or
    /// a refresh already on the wire, and before a sign-in started after it.
    pub async fn logout(&self) -> Result<(), AxiamError> {
        // §18.1 rule 4: use-after-close is an error, not a reconnect.
        self.ensure_open()?;
        #[cfg(test)]
        after_ids::run();
        let ending = {
            let manager = self.token_manager();
            let mut state = manager.lock();
            // In one step with taking the session: the ids are that session's.
            let ids = self.refresh_ids(state.tenant_id).ok();
            let bearer = self.holds_bearer_credential();
            let seen = state.gate.settled();
            let wires = state.gate.wires();
            let csrf = self.csrf_token();
            let (detached, jar) = self.end_session(&mut state);
            #[cfg(target_arch = "wasm32")]
            let access = detached
                .access
                .or_else(|| jar.access_token(self.base_url()));
            #[cfg(not(target_arch = "wasm32"))]
            let access = detached.access;
            let Some(access) = access else {
                return Err(AxiamError::Auth {
                    message: "no active session to log out".into(),
                    oauth: None,
                    reason: None,
                    set_reason: None,
                    retry_after: None,
                    refusal: None,
                });
            };
            // A client that held no session keeps whatever else it
            // authenticates with.
            self.set_logged_out(true);
            // §6.1 rule 11: a device token names no session, and the server
            // refuses it here. Discarding it is all there is to do.
            if bearer {
                return Ok(());
            }
            Ending {
                access,
                jar,
                csrf,
                gate: detached.gate,
                seen,
                wires,
                ids,
            }
        };
        let client = self.clone();
        #[cfg(not(target_arch = "wasm32"))]
        let turn = std::future::ready(());
        // Polled once here, so that this logout is in the queue before anything
        // that is called after it.
        #[cfg(target_arch = "wasm32")]
        let turn = {
            let mut turn = Box::pin(crate::client::cookie_turn());
            let first = std::future::poll_fn(|cx| std::task::Poll::Ready(turn.as_mut().poll(cx)));
            match first.await {
                std::task::Poll::Ready(held) => {
                    Box::pin(std::future::ready(held)) as std::pin::Pin<Box<dyn Future<Output = _>>>
                }
                std::task::Poll::Pending => turn,
            }
        };
        crate::detached::run_detached(async move {
            let _turn = turn.await;
            client.end_server_session(ending).await
        })
        .await
    }

    /// The wire half of [`Self::logout`], on what it took away.
    async fn end_server_session(&self, ending: Ending) -> Result<(), AxiamError> {
        // A refresh of this session on the wire rotates its cookies.
        let _wire = ending.gate.wire.lock().await;
        let mut refreshed = ending.gate.wires() > ending.wires;
        if refreshed {
            // It failed: the server may still hold the session, so the
            // sign-out is tried once with the access token held.
            if let Some(failure) = ending.gate.failure_since(ending.seen) {
                return match self.send_logout(&ending).await {
                    Ok(response) if response.status().as_u16() == 204 => Ok(()),
                    _ => Err(failure),
                };
            }
        }
        if ending.jar.access_token(self.base_url()).is_none()
            && ending.jar.refresh_token(&self.url(REFRESH_PATH)).is_some()
            && let Some(ids) = ending.ids
        {
            refreshed = true;
            self.refresh_wire(&ending.jar, ids, &ending.gate).await?;
        }

        let mut response = self.send_logout(&ending).await?;
        if response.status().as_u16() == 401
            && !refreshed
            && ending.jar.refresh_token(&self.url(REFRESH_PATH)).is_some()
            && let Some(ids) = ending.ids
        {
            self.refresh_wire(&ending.jar, ids, &ending.gate).await?;
            response = self.send_logout(&ending).await?;
        }

        if response.status().as_u16() != 204 {
            return Err(map_error_response(response.status().as_u16(), response).await);
        }
        #[cfg(target_arch = "wasm32")]
        ending.jar.clear();
        Ok(())
    }

    async fn send_logout(&self, ending: &Ending) -> Result<crate::wire::Response, AxiamError> {
        // Without a session id the server ends the session of the token it gets.
        #[cfg(target_arch = "wasm32")]
        let body = serde_json::json!({});
        #[cfg(not(target_arch = "wasm32"))]
        let body = self.logout_body(ending)?;

        let mut request = self
            .http()
            .post(self.url(LOGOUT_PATH))
            .tenant_headers_of(self)
            .json(&body);
        if let Some(csrf) = ending
            .jar
            .csrf_token(self.base_url())
            .or_else(|| ending.csrf.clone())
        {
            request = request.header("X-CSRF-Token", csrf);
        }
        AxiamClient::send_on(&ending.jar, request)
            .await
            .map_err(|e| AxiamError::Network {
                message: format!("logout request failed: {e}"),
                source: Some(Box::new(e)),
            })
    }

    /// The server keys logout off the session id embedded in the caller's
    /// own JWT (`jti`), cross-validated server-side against the
    /// authenticated user. Read without verifying it: it is this client's
    /// own token going back, and it may have expired.
    #[cfg(not(target_arch = "wasm32"))]
    fn logout_body(&self, ending: &Ending) -> Result<LogoutRequestBody, AxiamError> {
        let access = ending
            .jar
            .access_token(self.base_url())
            .unwrap_or_else(|| ending.access.clone_inner());
        let session_id = jsonwebtoken::dangerous::insecure_decode::<Claims>(access.expose())
            .ok()
            .and_then(|token| token.claims.jti)
            .and_then(|jti| Uuid::parse_str(&jti).ok())
            .ok_or_else(|| AxiamError::Auth {
                message: "access token has no session id (jti) to log out".into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
                refusal: None,
            })?;

        Ok(LogoutRequestBody { session_id })
    }

    /// Take up the session the browser holds, after a page reload: ask
    /// `GET /api/v1/auth/me` who is signed in. Browser build only.
    ///
    /// `None` when nobody is. The answer also brings the CSRF token, so the
    /// session is whole on another origin than the API's too.
    ///
    /// With the access token expired, the session is refreshed first; that needs
    /// the organization's and the tenant's UUIDs (a client built from slugs
    /// learns them from a sign-in, so not after a reload) and the CSRF token,
    /// which after a reload is readable only on the origin of the API. Without
    /// them an expired session is `None` too.
    ///
    /// Call it as well when the page gets the focus back: another tab may have
    /// signed in as somebody else.
    #[cfg(target_arch = "wasm32")]
    pub async fn restore_session(&self) -> Result<Option<SessionUser>, AxiamError> {
        let sign_in = self.sign_in()?;
        let turn = crate::client::cookie_turn().await;
        sign_in.turn.replace(Some(turn));
        let mut answer = self.ask_who(&sign_in.jar).await;
        if matches!(answer, Err(AxiamError::Auth { .. }))
            && let Ok(ids) = self.refresh_ids(self.token_manager().tenant_id().await)
            && sign_in.jar.csrf_token(self.base_url()).is_some()
        {
            answer = match self
                .refresh_wire(&sign_in.jar, ids, &SessionGate::default())
                .await
            {
                // Refused, another tab may have renewed the session instead.
                Ok(_) | Err(AxiamError::Auth { .. }) => self.ask_who(&sign_in.jar).await,
                Err(other) => Err(other),
            };
        }
        let user = match answer {
            Ok(user) => user,
            Err(AxiamError::Auth { .. }) => return Ok(None),
            Err(other) => return Err(other),
        };
        self.decision_memo().clear();
        absorb_session_cookies(self, sign_in, Some(&user)).await?;
        Ok(Some(SessionUser {
            user_id: user.id,
            username: user.username,
            email: user.email,
            tenant_id: user.principal_tenant_id.or(user.tenant_id),
            org_id: user.org_id,
        }))
    }

    /// `GET /api/v1/auth/me` on the browser's cookies: whose session it holds.
    #[cfg(target_arch = "wasm32")]
    async fn ask_who(&self, jar: &CookieJar) -> Result<LoginUserInfoWire, AxiamError> {
        let request = self
            .http_read()
            .get(self.url(ME_PATH))
            .header("X-Tenant-ID", self.tenant_header_value());
        let response =
            AxiamClient::send_on(jar, request)
                .await
                .map_err(|e| AxiamError::Network {
                    message: format!("session request failed: {e}"),
                    source: Some(Box::new(e)),
                })?;
        match response.status().as_u16() {
            200 => Ok(response
                .json::<MeWire>()
                .await
                .no_url()
                .map_err(deser_err)?
                .user),
            status => Err(map_error_response(status, response).await),
        }
    }

    /// `POST /api/v1/auth/device` — log in as the service account bound to
    /// this client's certificate (CONTRACT.md §6.1 rules 6–10, contract 1.51).
    ///
    /// The certificate is the credential: the request has no body, and the
    /// server identifies the caller from the client certificate it verified
    /// during the TLS handshake. Configure it with
    /// [`AxiamClientBuilder::with_client_cert`].
    ///
    /// On success the token is **adopted** as this client's credential, as a
    /// `login` result is: management calls and `check_access` that follow send
    /// it as `Authorization: Bearer`. It is also returned, as a
    /// [`DeviceToken`].
    ///
    /// ```no_run
    /// # use axiam_sdk::client::AxiamClient;
    /// # async fn demo(cert_pem: &[u8], key_pem: &[u8]) -> Result<(), axiam_sdk::AxiamError> {
    /// let device = AxiamClient::builder()
    ///     .base_url("https://iam.example.com")?
    ///     .tenant_id(uuid::Uuid::nil())
    ///     .with_client_cert(cert_pem, key_pem)?
    ///     .build()?;
    /// let token = device.authenticate_device().await?;
    /// println!("valid for {} s", token.expires_in);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # What the token is, and is not
    ///
    /// * A **service-account** token (`aud` = `axiam:m2m`, §6.1 rule 10). It is
    ///   accepted by `check_access` / `batch_check` and by the §27 operations
    ///   the account's roles authorize (§27.13 S-9); any other route answers
    ///   `401` for an audience mismatch.
    /// * **Certificate-bound** when AXIAM terminated TLS (§6.1 rule 9), so it
    ///   works only on connections that present the same certificate. This
    ///   client presents it on every REST request and on any gRPC channel built
    ///   from [`AxiamClient::grpc_channel_config`]. A gRPC listener that does
    ///   not request client certificates — the server's default,
    ///   `AXIAM__GRPC_TLS_CLIENT_AUTH=off` — refuses a bound token on every call.
    /// * **Not refreshable** (§6.1 rule 6). A later `401` on it is returned as
    ///   [`AxiamError::Auth`] without any refresh attempt; recover by calling
    ///   this method again.
    ///
    /// # Errors
    ///
    /// * [`AxiamError::Auth`], **with no wire call**, when this client was built
    ///   without [`AxiamClientBuilder::with_client_cert`] (§6.1 rule 7). Without
    ///   a certificate the server can only answer `401`, so going to the wire
    ///   would turn a configuration mistake into an authentication failure.
    /// * [`AxiamError::Auth`] on the server's `401`, with its message verbatim:
    ///   an unknown, untrusted, expired, revoked or unbound certificate, and a
    ///   `Server`-type certificate, are all refused that way (§6.1 rule 8). This
    ///   *is* the login, so it never enters the §9 refresh guard.
    /// * [`AxiamError::Network`] on a `429` — the route is rate-limited per
    ///   client IP (default 60 per minute), and that is not an authentication
    ///   failure — and on any other non-2xx or transport failure. Like every
    ///   login, it is made **exactly once** (§16).
    ///
    /// [`AxiamClientBuilder::with_client_cert`]: crate::client::AxiamClientBuilder::with_client_cert
    pub async fn authenticate_device(&self) -> Result<DeviceToken, AxiamError> {
        self.ensure_open()?;
        // §6.1 rule 7: unreachable without a certificate, and refused before
        // the network rather than by it.
        if !self.has_client_certificate() {
            return Err(AxiamError::auth(
                "authenticate_device: this client has no client certificate — configure one \
                 with AxiamClientBuilder::with_client_cert (CONTRACT.md §6.1 rule 7)",
            ));
        }
        // §17.1 rule 9: a credential change drops every memoised decision.
        self.decision_memo().clear();
        let sign_in = self.sign_in()?;

        let request = self
            .http()
            .post(self.url(DEVICE_PATH))
            .header("X-Tenant-ID", self.tenant_header_value())
            // The certificate is the credential. Withhold the jar so a cookie
            // session this client may still hold does not ride along with it.
            .header(reqwest::header::COOKIE, "");
        let response =
            self.send_sign_in(&sign_in, request)
                .await
                .map_err(|e| AxiamError::Network {
                    message: format!("authenticate_device request failed: {e}"),
                    source: Some(Box::new(e)),
                })?;

        let status = response.status().as_u16();
        if status != 200 {
            // §6.1 rule 8: `401` → `Auth`, verbatim; `429` and the rest follow
            // the ordinary §2 mapping. Neither reaches the refresh guard.
            return Err(map_error_response(status, response).await);
        }
        let wire: DeviceAuthResponseWire = response.json().await.no_url().map_err(deser_err)?;
        let access = Sensitive::new(wire.access_token);

        // Adopt it (§6.1 rule 6), as `absorb_session_cookies` adopts a login:
        // decode the claims for `exp` and the tenant, then replace whatever
        // credential this client held. The sign-in's own jar holds no session
        // cookie, so an earlier cookie session is gone with its refresh token.
        self.ensure_wanted(&sign_in)?;
        let claims = self
            .jwks_verifier()
            .verify_session_token(access.expose())
            .await?;
        self.adopt(
            sign_in,
            NewSession {
                access: access.clone_inner(),
                exp: Some(claims.exp),
                tenant_id: Uuid::parse_str(&claims.tenant_id).ok(),
                org_id: claims
                    .org_id
                    .as_deref()
                    .and_then(|s| Uuid::parse_str(s).ok()),
                principal_tenant_id: None,
                // A device holds no login result: nothing gates `acting_tenant`
                // now, and the server's answer decides (§5.2 rule 1).
                principal_scope: None,
                bearer: true,
            },
        )?;

        Ok(DeviceToken {
            access_token: access,
            token_type: wire.token_type,
            expires_in: wire.expires_in,
        })
    }

    fn build_login_body(&self, email: &str, password: &str) -> LoginRequestBody {
        let (tenant_id, tenant_slug) = match &self.inner.tenant {
            TenantIdentifier::Id(id) => (Some(*id), None),
            TenantIdentifier::Slug(slug) => (None, Some(slug.clone())),
        };
        let (org_id, org_slug) = match self.org_identifier() {
            Some(OrgIdentifier::Id(id)) => (Some(*id), None),
            Some(OrgIdentifier::Slug(slug)) => (None, Some(slug.clone())),
            None => (None, None),
        };
        LoginRequestBody {
            tenant_id,
            org_id,
            tenant_slug,
            org_slug,
            username_or_email: email.to_string(),
            password: password.to_string(),
        }
    }

    pub(crate) fn url(&self, path: &str) -> url::Url {
        self.inner
            .base_url
            .join(path)
            .expect("path is a well-formed relative URL literal")
    }
}

/// What [`AxiamClient::logout`] took away from the client, to end it at the
/// server.
struct Ending {
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    access: Sensitive<String>,
    jar: CookieJar,
    csrf: Option<String>,
    gate: std::sync::Arc<SessionGate>,
    /// Refresh calls settled before the logout.
    seen: u64,
    /// Refresh requests that had ended before the logout.
    wires: u64,
    ids: Option<RefreshRequestBody>,
}

/// Who the browser's session belongs to; see [`AxiamClient::restore_session`].
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SessionUser {
    /// The user's id.
    pub user_id: Uuid,
    /// The user's name.
    pub username: String,
    /// The user's address.
    pub email: String,
    /// The tenant the user belongs to.
    pub tenant_id: Option<Uuid>,
    /// The organization of that tenant.
    pub org_id: Option<Uuid>,
}

/// Map a non-2xx REST response to an [`AxiamError`] per CONTRACT.md §2,
/// pulling a human-readable message out of the body if present (never a
/// raw token — these responses never carry one).
pub(crate) async fn map_error_response(
    status: u16,
    response: impl Into<crate::wire::Response>,
) -> AxiamError {
    let message = response
        .into()
        .text()
        .await
        .no_url()
        .unwrap_or_else(|_| "no response body".to_string());
    AxiamError::from_http_status(status, message)
}

pub(crate) fn deser_err(e: impl Into<crate::wire::Error>) -> AxiamError {
    decode_err("failed to parse response body", e)
}

/// An answer that could not be read. The error chain of a decoder quotes the
/// value it stopped at, which can be a secret, so none is kept as the source;
/// the URL, which can hold one too, is left out.
pub(crate) fn decode_err(context: &str, e: impl Into<crate::wire::Error>) -> AxiamError {
    let e = e.into().without_url();
    AxiamError::network(format!("{context}: {e}"))
}

/// Small extension trait so state-changing request builders can forward the
/// captured `X-CSRF-Token` (§3) in one line without repeating the
/// `if-let`/`header` boilerplate everywhere. `pub(crate)` so sibling REST
/// modules (e.g. `rest::authz`) reuse the exact same forwarding logic instead
/// of duplicating it (SDK-Q04).
/// Extension so a request builder chain can take the §5 / §5.2 tenant headers
/// in one call, in the same fluent position as [`CsrfHeaderExt`].
pub(crate) trait TenantHeadersExt {
    /// `X-Tenant-ID`, plus `X-Axiam-Tenant` when the handle acts on a tenant —
    /// see [`AxiamClient::tenant_headers`].
    fn tenant_headers_of(self, client: &AxiamClient) -> Self;
    /// The held credential when it is a bearer token — see
    /// [`AxiamClient::session_credential`].
    fn session_credential_of(self, client: &AxiamClient) -> Self;
}

impl TenantHeadersExt for reqwest::RequestBuilder {
    fn tenant_headers_of(self, client: &AxiamClient) -> Self {
        client.tenant_headers(self)
    }

    fn session_credential_of(self, client: &AxiamClient) -> Self {
        client.session_credential(self)
    }
}

pub(crate) trait CsrfHeaderExt {
    fn maybe_csrf_header(self, client: &AxiamClient) -> Self;
}

impl CsrfHeaderExt for reqwest::RequestBuilder {
    fn maybe_csrf_header(self, client: &AxiamClient) -> Self {
        match client.csrf_token() {
            Some(token) => self.header("X-CSRF-Token", token),
            None => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // X-4/SDK-13: the plaintext credential must never appear in a Debug render.
    #[test]
    fn login_body_debug_redacts_password() {
        let body = LoginRequestBody {
            tenant_id: None,
            org_id: None,
            tenant_slug: Some("acme".into()),
            org_slug: None,
            username_or_email: "user@example.com".into(),
            password: "hunter2-super-secret".into(),
        };
        let rendered = format!("{body:?}");
        assert!(
            !rendered.contains("hunter2-super-secret"),
            "password must never appear in Debug output: {rendered}"
        );
        assert!(rendered.contains("[REDACTED]"));
        // Non-secret fields remain visible for diagnostics.
        assert!(rendered.contains("user@example.com"));
        assert!(rendered.contains("acme"));
    }

    #[test]
    fn mfa_verify_body_debug_redacts_totp_and_challenge() {
        let body = MfaVerifyRequestBody {
            challenge_token: "challenge-abc-123".into(),
            totp_code: "654321".into(),
        };
        let rendered = format!("{body:?}");
        assert!(
            !rendered.contains("654321"),
            "totp_code must never appear in Debug output: {rendered}"
        );
        assert!(
            !rendered.contains("challenge-abc-123"),
            "challenge_token must never appear in Debug output: {rendered}"
        );
        assert!(rendered.contains("[REDACTED]"));
    }
}

/// CONTRACT.md §7 rule 1: these wire structs hold the plaintext of a value
/// the public type wraps in `Sensitive`, so none of them may be `Debug`.
#[cfg(test)]
mod wire_redaction_tests {
    #[test]
    fn no_wire_struct_holding_a_secret_is_debug() {
        assert!(
            !crate::sensitive::implements_debug!(super::MfaRequiredResponseWire),
            "MfaRequiredResponseWire is Debug"
        );
    }
}

/// Runs something on this thread once: where the own enrolment has read its
/// tenant and not sent yet, and where a sign-out takes the session.
#[cfg(test)]
pub(super) mod after_ids {
    use std::cell::RefCell;

    type Step = Box<dyn FnOnce()>;

    thread_local! {
        static STEP: RefCell<Option<Step>> = const { RefCell::new(None) };
    }

    pub(super) fn arm(step: impl FnOnce() + 'static) {
        STEP.with(|held| *held.borrow_mut() = Some(Box::new(step)));
    }

    pub(in crate::rest) fn run() {
        if let Some(step) = STEP.with(|held| held.borrow_mut().take()) {
            step();
        }
    }
}

/// Holds a refresh of this thread just before its request is checked and sent.
#[cfg(test)]
mod before_send {
    use std::cell::RefCell;
    use tokio::sync::oneshot::{Receiver, Sender};

    thread_local! {
        static HOLD: RefCell<Option<(Sender<()>, Receiver<()>)>> = const { RefCell::new(None) };
    }

    /// The next refresh reports on `.0` that it is here and waits for `.1`.
    pub(super) fn arm(reached: Sender<()>, go: Receiver<()>) {
        HOLD.with(|hold| *hold.borrow_mut() = Some((reached, go)));
    }

    pub(super) async fn wait() {
        if let Some((reached, go)) = HOLD.with(|hold| hold.borrow_mut().take()) {
            let _ = reached.send(());
            let _ = go.await;
        }
    }
}

#[cfg(test)]
mod never_sent_tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A signed-in client, its session placed directly: logout verifies nothing.
    fn signed_in(client: &AxiamClient) {
        adopt(client, Uuid::nil(), true);
    }

    /// As [`signed_in`], for the account of `tenant`; without `cookie`, its
    /// access cookie has expired and only the refresh cookie is left.
    fn adopt(client: &AxiamClient, tenant: Uuid, cookie: bool) {
        let claims = serde_json::json!({
            "sub": tenant, "tenant_id": tenant, "iss": "t",
            "exp": 9_999_999_999i64, "jti": Uuid::new_v4(),
        });
        let access = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sign_in = client.sign_in().expect("open");
        let mut headers = reqwest::header::HeaderMap::new();
        for cookie in [
            format!("axiam_refresh={tenant}; Path={REFRESH_PATH}"),
            format!("axiam_access={access}; Path=/"),
        ]
        .into_iter()
        .take(if cookie { 2 } else { 1 })
        {
            headers.append(reqwest::header::SET_COOKIE, cookie.parse().expect("header"));
        }
        sign_in.jar.store(&headers, &client.url(LOGIN_PATH));
        client
            .adopt(
                sign_in,
                NewSession {
                    access: Sensitive::new(access),
                    exp: Some(9_999_999_999),
                    tenant_id: Some(tenant),
                    org_id: Some(tenant),
                    principal_tenant_id: Some(tenant),
                    principal_scope: None,
                    bearer: false,
                },
            )
            .expect("adopted");
    }

    #[tokio::test]
    async fn a_refresh_that_was_never_sent_does_not_end_the_session_for_logout() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(LOGOUT_PATH))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let client = AxiamClient::builder()
            .base_url(server.uri())
            .expect("url")
            .tenant_id(Uuid::nil())
            .org_id(Uuid::nil())
            .build()
            .expect("client");
        signed_in(&client);

        let (reached, at_send) = tokio::sync::oneshot::channel();
        let (go, held) = tokio::sync::oneshot::channel();
        before_send::arm(reached, held);
        let refreshing = client.clone();
        let refresh = tokio::spawn(async move { refreshing.refresh().await });
        at_send.await.expect("the refresh is about to send");

        let epoch = client.current_session();
        let leaving = client.clone();
        let logout = tokio::spawn(async move { leaving.logout().await });
        while client.current_session() == epoch {
            tokio::task::yield_now().await;
        }
        go.send(()).expect("the refresh is waiting");

        logout.await.expect("join").expect("logout");
        assert!(refresh.await.expect("join").is_err());
    }

    const A: Uuid = Uuid::from_u128(0xa);
    const B: Uuid = Uuid::from_u128(0xb);

    fn slug_client(server: &MockServer) -> AxiamClient {
        AxiamClient::builder()
            .base_url(server.uri())
            .expect("url")
            .tenant_slug("acme")
            .org_slug("acme")
            .build()
            .expect("client")
    }

    /// What the server received on `at`: the cookies, and the tenant in the body.
    async fn received(server: &MockServer, at: &str) -> Vec<(String, String)> {
        let all = server.received_requests().await.expect("recorded");
        all.iter()
            .filter(|r| r.url.path() == at)
            .map(|r| {
                let cookie = r.headers.get("cookie").and_then(|c| c.to_str().ok());
                let body: serde_json::Value = r.body_json().expect("json");
                let tenant = body["tenant_id"].as_str().unwrap_or_default().to_owned();
                (cookie.unwrap_or_default().to_owned(), tenant)
            })
            .collect()
    }

    /// CONTRACT.md §27.4 rule 3, for the one request outside a sign-in and a
    /// refresh whose body names a tenant of the session: it goes out only under
    /// the credentials of that session.
    #[cfg(feature = "opaque")]
    #[tokio::test]
    async fn the_own_enrollment_names_the_tenant_of_its_session_only() {
        const ENROLL: &str = "/api/v1/auth/opaque/register/start";
        let server = MockServer::start().await;
        let client = slug_client(&server);
        let sign_in_b = client.clone();
        let logout = client.clone();
        let logout_then_b = client.clone();
        let changes: [Box<dyn FnOnce()>; 3] = [
            Box::new(move || adopt(&sign_in_b, B, true)),
            Box::new(move || {
                logout.end_session(&mut logout.token_manager().lock());
            }),
            Box::new(move || {
                logout_then_b.end_session(&mut logout_then_b.token_manager().lock());
                adopt(&logout_then_b, B, true);
            }),
        ];
        for (number, change) in changes.into_iter().enumerate() {
            adopt(&client, A, true);
            after_ids::arm(change);
            let refused = client
                .opaque_enrollment_for_self(&Uuid::new_v4().to_string())
                .await;
            assert!(
                matches!(refused, Err(AxiamError::Auth { .. })),
                "change {number}: {:?}",
                refused.err()
            );
            assert_eq!(received(&server, ENROLL).await, [], "change {number}");
        }

        // Ended before the call: the tenant of that session is no longer known.
        adopt(&client, A, true);
        client.end_session(&mut client.token_manager().lock());
        let refused = client
            .opaque_enrollment_for_self(&Uuid::new_v4().to_string())
            .await;
        assert!(refused.is_err());
        assert_eq!(received(&server, ENROLL).await, []);
    }

    /// A refresh of the same session in between is no change.
    #[cfg(feature = "opaque")]
    #[tokio::test]
    async fn the_own_enrollment_is_sent_after_a_refresh_of_its_session() {
        const ENROLL: &str = "/api/v1/auth/opaque/register/start";
        let server = MockServer::start().await;
        let client = slug_client(&server);
        adopt(&client, A, true);
        let refreshed = client.clone();
        after_ids::arm(move || {
            // what a refresh stores, in the same session
            let mut state = refreshed.token_manager().lock();
            state.access = Some(Sensitive::new("rotated".into()));
            let mut headers = reqwest::header::HeaderMap::new();
            headers.append(
                reqwest::header::SET_COOKIE,
                "axiam_access=rotated; Path=/".parse().expect("header"),
            );
            refreshed
                .cookies()
                .store(&headers, &refreshed.url(REFRESH_PATH));
        });
        // The server answers 404: this tenant has no OPAQUE.
        let _ = client
            .opaque_enrollment_for_self(&Uuid::new_v4().to_string())
            .await;
        let sent = received(&server, ENROLL).await;
        assert_eq!(sent.len(), 1);
        assert!(sent[0].0.contains("axiam_access=rotated"), "{sent:?}");
        assert_eq!(sent[0].1, A.to_string());
    }

    /// The refresh made for a sign-out names the ids of the session it ends.
    #[tokio::test]
    async fn the_refresh_of_a_sign_out_names_the_session_it_ends() {
        let server = MockServer::start().await;
        Mock::given(path(REFRESH_PATH))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client = slug_client(&server);
        adopt(&client, A, true);
        let other = client.clone();
        after_ids::arm(move || adopt(&other, B, false));
        assert!(client.logout().await.is_err());
        let sent = received(&server, REFRESH_PATH).await;
        assert_eq!(sent, [(format!("axiam_refresh={B}"), B.to_string())]);
    }
}
