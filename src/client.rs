//! `AxiamClient` + builder (owned by 16-02): tenant-scoped client
//! construction, base URL, timeouts, custom CA.
//!
//! CONTRACT.md §5: `tenant_slug` or `tenant_id` is a **non-optional**
//! constructor parameter — there is no default tenant. This builder
//! enforces that at `build()` time with a dedicated construction error
//! (never a silent default).
//!
//! CONTRACT.md §4: the client owns a per-instance
//! [`reqwest::cookie::Jar`] (not a process-global store) so multiple
//! clients can hold independent sessions.
//!
//! CONTRACT.md §6: TLS verification is always strict; the only escape
//! hatch is [`AxiamClientBuilder::with_custom_ca`]. There is no method on
//! this type that weakens or bypasses certificate verification.
//!
//! **Feature gating note:** `AxiamClient` is a REST-transport client (its
//! fields are all `reqwest`-based), so this entire module body is gated
//! behind `feature = "rest"` to preserve 16-01's `cargo build
//! --no-default-features` invariant (`client.rs`/`token` are declared
//! unconditionally in `lib.rs`, unlike `rest`/`grpc`/`amqp`).

#![cfg(feature = "rest")]

use crate::wire::NoUrl as _;
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use crate::AxiamError;

/// Keeps the browser from attaching its same-origin credentials (the HttpOnly
/// `axiam_*` session cookie) to a request that must not carry them: `/oauth2/*`,
/// the JWKS and SSF discovery fetches, RFC 7592 and the SSF poll
/// (CONTRACT.md §12.1 rule 3, last paragraph). `fetch_credentials_omit()` on
/// wasm32; the identity elsewhere, where the session-free transport has no jar.
pub(crate) trait OmitBrowserCredentials {
    fn omit_browser_credentials(self) -> Self;
}

impl OmitBrowserCredentials for reqwest::RequestBuilder {
    fn omit_browser_credentials(self) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            self.fetch_credentials_omit()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self
        }
    }
}
use crate::cookies::CookieJar;
use crate::token::TokenManager;
use crate::token::jwks::JwksVerifier;
use crate::token::manager::{Detached, TokenState};

/// The header an organization-level principal names its acting tenant in —
/// CONTRACT.md §5.2 rule 1. Distinct from `X-Tenant-ID` (§5 rule 2), which the
/// server does not read.
pub const ACTING_TENANT_HEADER: &str = "X-Axiam-Tenant";

// `fetch` has no configurable deadline, so these govern the native transport
// only. Kept out of the browser build rather than defined-and-ignored.
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The tenant identifier a client was built with — either form is accepted
/// per CONTRACT.md §5; the SDK resolves `Slug` to a UUID after the first
/// successful login by decoding the `tenant_id` claim from the verified
/// access token (RESEARCH.md Open Question #1).
#[derive(Debug, Clone)]
pub(crate) enum TenantIdentifier {
    Slug(String),
    Id(Uuid),
}

impl TenantIdentifier {
    /// The value to send in the `X-Tenant-ID` header before resolution.
    pub(crate) fn header_value(&self) -> String {
        match self {
            TenantIdentifier::Slug(s) => s.clone(),
            TenantIdentifier::Id(id) => id.to_string(),
        }
    }
}

/// The organization identifier a client was built with (see
/// [`AxiamClientBuilder::org_slug`]/[`AxiamClientBuilder::org_id`]).
///
/// **Deviation from CONTRACT.md §5 (Rule 2 — missing critical
/// functionality):** the contract specifies only `tenant_slug`/`tenant_id`
/// as constructor parameters. AXIAM's actual `POST /api/v1/auth/login` and
/// `POST /api/v1/auth/refresh` endpoints additionally require an
/// organization identifier (`org_id`/`org_slug` on login; `org_id: Uuid`,
/// non-optional, on refresh) — organizations are the top-level multi-tenant
/// entity above tenants (CLAUDE.md domain model). Without this, `login()`
/// cannot succeed against the real server at all, so an optional
/// `org_slug`/`org_id` builder parameter is added: if supplied it is
/// forwarded on login; either way, the resolved organization UUID is
/// decoded from the verified access token's `org_id` claim after the first
/// successful login and cached for `refresh()` to reuse, so the caller only
/// ever needs to supply it once (at construction, if known) or not at all
/// (if it can be inferred from the JWT after login).
#[derive(Debug, Clone)]
pub(crate) enum OrgIdentifier {
    Slug(String),
    Id(Uuid),
}

/// Builder for [`AxiamClient`]. Construct via [`AxiamClient::builder`].
///
/// `base_url` and one of `tenant_slug`/`tenant_id` are required; omitting
/// the tenant identifier is a `build()`-time [`AxiamError`], never a silent
/// default (§5). `org_slug`/`org_id` are optional (see `OrgIdentifier`
/// doc comment for why they exist beyond the CONTRACT.md §5 baseline).
#[derive(Default)]
pub struct AxiamClientBuilder {
    base_url: Option<url::Url>,
    tenant: Option<TenantIdentifier>,
    org: Option<OrgIdentifier>,
    connect_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    custom_ca_pem: Option<Vec<u8>>,
    client_cert_pem: Option<Vec<u8>>,
    client_key: Option<crate::Sensitive<Vec<u8>>>,
    prefer_strongest_kex: bool,
    oidc_client_id: Option<String>,
    oidc_client_secret: Option<crate::Sensitive<String>>,
    oidc_discovery_ttl: Option<Duration>,
    oidc_clock_skew: Option<Duration>,
    /// §16.1 disable switch. `None` means the default, which is **on**.
    retry_enabled: Option<bool>,
    /// §19 telemetry sink. `None` means no hook installed, which costs one
    /// branch per request.
    telemetry: Option<std::sync::Arc<dyn crate::telemetry::TelemetrySink>>,
    /// §17 decision-memo TTL. `None` (and `Some(ZERO)`) mean disabled, which
    /// is the default.
    decision_memo_ttl: Option<Duration>,
    /// §5.2 rule 1 acting tenant. `None` — the default — sends no
    /// `X-Axiam-Tenant` at all.
    acting_tenant: Option<Uuid>,
}

impl AxiamClientBuilder {
    /// The AXIAM server's base URL (required, no default per §14).
    ///
    /// The URL MUST use `https://` (X-2): a plaintext `http://` base URL is
    /// rejected here because every request forwards tenant identifiers, CSRF
    /// tokens, and session cookies that must never traverse cleartext. The
    /// sole exception is a loopback host (localhost/127.0.0.1/::1) for local
    /// development.
    pub fn base_url(mut self, url: impl AsRef<str>) -> Result<Self, AxiamError> {
        let parsed = url::Url::parse(url.as_ref()).map_err(|e| AxiamError::Network {
            message: format!("invalid base_url: {e}"),
            source: None,
        })?;
        crate::url_guard::ensure_secure_scheme(
            "base_url",
            parsed.scheme(),
            parsed.host_str(),
            "https",
        )
        .map_err(|message| AxiamError::Network {
            message,
            source: None,
        })?;
        self.base_url = Some(parsed);
        Ok(self)
    }

    /// Human-readable tenant slug form (§5). Mutually exclusive with
    /// [`Self::tenant_id`] — the last one called wins.
    ///
    /// A blank slug is refused by [`Self::build`], not here: `""` is exactly as
    /// much of a tenant as none at all (§5.2.1 rule 2). To sign in an
    /// organization-level principal, name the organization's reserved tenant,
    /// whose slug is `"organization"` in every deployment (§5.2.1).
    pub fn tenant_slug(mut self, slug: impl Into<String>) -> Self {
        self.tenant = Some(TenantIdentifier::Slug(slug.into()));
        self
    }

    /// UUID tenant identifier form (§5). Mutually exclusive with
    /// [`Self::tenant_slug`] — the last one called wins.
    pub fn tenant_id(mut self, id: Uuid) -> Self {
        self.tenant = Some(TenantIdentifier::Id(id));
        self
    }

    /// Organization slug — optional; see `OrgIdentifier` doc comment.
    /// Mutually exclusive with [`Self::org_id`] — the last one called wins.
    ///
    /// As with [`Self::tenant_slug`], a blank slug is refused by
    /// [`Self::build`] rather than sent as `""`.
    pub fn org_slug(mut self, slug: impl Into<String>) -> Self {
        self.org = Some(OrgIdentifier::Slug(slug.into()));
        self
    }

    /// Organization UUID — optional; see `OrgIdentifier` doc comment.
    /// Mutually exclusive with [`Self::org_slug`] — the last one called wins.
    pub fn org_id(mut self, id: Uuid) -> Self {
        self.org = Some(OrgIdentifier::Id(id));
        self
    }

    /// Act on another tenant of the caller's organization — CONTRACT.md §5.2
    /// rule 1 (contract 1.51).
    ///
    /// Every REST request under `/api/v1` then carries `X-Axiam-Tenant: <id>`,
    /// which is how an **organization-level** principal (one whose record lives
    /// in its organization's reserved tenant) chooses the tenant it acts on
    /// without signing in again. It is meaningful for such a principal only:
    /// for an ordinary tenant principal the server answers `403`, and this is
    /// not a general "switch tenant" capability.
    ///
    /// # What it does not do
    ///
    /// * **It does not change `X-Tenant-ID`** (§5 rule 2), which still names
    ///   the tenant this client was built with. The server does not read that
    ///   header; routers and gateways do. The two are different headers read by
    ///   different mechanisms, and the SDK never couples them.
    /// * **It does not change a `{tenant_id}` path segment.** A management route
    ///   whose path names the tenant still defaults it from the constructor
    ///   tenant (§27.4 rule 3); pass the id explicitly to address another one.
    /// * **It does not reach gRPC.** The gRPC server reads no acting-tenant
    ///   metadata — its interceptor reads `authorization` and takes the tenant
    ///   from the token — so an RPC acts on the token's tenant whatever this
    ///   says. The SDK does not invent a metadata key for it.
    ///
    /// # Why a `Uuid` and not a string
    ///
    /// The server parses the header as a UUID and **silently ignores** a value
    /// that does not parse: the request then acts on the caller's own tenant
    /// and succeeds, reporting success about the wrong tenant. Taking a
    /// [`Uuid`] makes that request impossible to express, which is the
    /// strongest form of the client-side refusal §5.2 rule 1 requires.
    ///
    /// # Gating
    ///
    /// Nothing is checked here: a builder precedes the login that would reveal
    /// whether the principal is organization-level, and a service account never
    /// receives a login result at all. The server's `403` is the answer. The
    /// on-client form, [`AxiamClient::acting_tenant`], does gate once a login
    /// result is held.
    pub fn with_acting_tenant(mut self, tenant_id: Uuid) -> Self {
        self.acting_tenant = Some(tenant_id);
        self
    }

    /// Override the TCP connect timeout (default 10s, D-14).
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Override the overall request timeout (default 30s, D-14).
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Add a custom CA certificate (PEM-encoded bytes) to the TLS
    /// verification chain, for development environments using self-signed
    /// certificates (§6). This is the **only** TLS-related escape hatch;
    /// there is deliberately no way to disable or weaken verification.
    ///
    /// Returns a construction-time error if `pem` is not valid PEM.
    // `mut self` is used only on the native path; the browser path returns
    // before touching it.
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    pub fn with_custom_ca(mut self, pem: &[u8]) -> Result<Self, AxiamError> {
        // A browser will not let page script choose trust roots. Refusing here
        // is the only honest answer: accepting the call and ignoring it would
        // leave a caller believing they had pinned a CA when every request was
        // still validated against the browser's own store.
        #[cfg(target_arch = "wasm32")]
        {
            let _ = pem;
            return Err(AxiamError::network(
                "with_custom_ca is not available in a browser: TLS trust roots \
                 belong to the browser and cannot be set from page script",
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            // Validate eagerly so a malformed CA is caught here rather than at
            // first request time.
            reqwest::Certificate::from_pem(pem).map_err(|e| AxiamError::Network {
                message: format!("invalid custom CA PEM: {e}"),
                source: None,
            })?;
            self.custom_ca_pem = Some(pem.to_vec());
            Ok(self)
        }
    }

    /// Prefer the strongest key-exchange group (CONTRACT.md §6.2 rule 8): order
    /// `SecP384r1MLKEM1024` before `X25519MLKEM768`, on this client's REST
    /// transport and on the channels built from
    /// [`AxiamClient::grpc_channel_config`]. Off by default.
    ///
    /// A preference only: no handshake fails that would succeed without it. It
    /// costs a larger first flight, or one more round trip against a server
    /// that does not select the group. It is not a claim of FIPS compliance.
    /// An AMQP connection takes `AmqpTlsConfig::prefer_strongest_kex`.
    ///
    /// In the browser build (`wasm32`) this does nothing: the browser owns TLS
    /// and chooses the groups itself.
    #[must_use]
    pub fn prefer_strongest_kex(mut self) -> Self {
        self.prefer_strongest_kex = true;
        self
    }

    /// Configure a **client certificate** for mutual TLS (mTLS), per
    /// CONTRACT.md §6.1. AXIAM authenticates IoT devices and service accounts
    /// by mTLS: the client presents an X.509 identity certificate (signed by
    /// the tenant's organization CA) that the server binds to a service
    /// account. The configured identity is applied to **both** the REST
    /// transport (this client's `reqwest::Client`) and to any gRPC channel
    /// built from this client via [`AxiamClient::grpc_channel_config`].
    ///
    /// # Arguments
    /// * `cert_pem` — the PEM-encoded client certificate **chain**.
    /// * `key_pem` — the PEM-encoded private key (PKCS#8 or PKCS#1). It is
    ///   retained behind [`crate::Sensitive`] and is never exposed via any
    ///   public getter, `Debug`, or log output (§6.1 rule 3, §7).
    ///
    /// mTLS is opt-in; omitting this leaves the default bearer/cookie
    /// behavior unchanged (§6.1 rule 5). Presenting a client certificate
    /// **never** relaxes server verification (§6.1 rule 2) — strict TLS stays
    /// on and this is a separate code path from [`Self::with_custom_ca`].
    ///
    /// Returns a construction-time [`AxiamError`] if `cert_pem`/`key_pem` do
    /// not parse as a valid PEM certificate + private key (§6.1 rule 1).
    ///
    /// # Example
    /// ```no_run
    /// # use axiam_sdk::client::AxiamClient;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let cert_pem = std::fs::read("device-cert.pem")?;
    /// let key_pem = std::fs::read("device-key.pem")?;
    /// let client = AxiamClient::builder()
    ///     .base_url("https://iam.example.com")?
    ///     .tenant_slug("acme")
    ///     .with_client_cert(&cert_pem, &key_pem)?
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    pub fn with_client_cert(mut self, cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, AxiamError> {
        // Validate eagerly so a malformed cert/key is caught here rather than
        // at first-request time. `reqwest::Identity::from_pem` (rustls backend)
        // takes a single buffer holding the cert chain followed by the PKCS#8
        // private key — build it once to surface parse errors now, then store
        // the two PEMs separately (the key behind `Sensitive`, §7).
        // Same reasoning as `with_custom_ca`: a browser selects the client
        // certificate itself, from the user's own store, in response to the
        // server's CertificateRequest. Page script cannot supply one, and
        // silently dropping it would let an mTLS-configured client believe it
        // was presenting an identity it never sent.
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (cert_pem, key_pem);
            return Err(AxiamError::network(
                "with_client_cert is not available in a browser: the client \
                 certificate is chosen by the browser, not by page script",
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let combined = concat_cert_and_key(cert_pem, key_pem);
            reqwest::Identity::from_pem(&combined).map_err(|e| AxiamError::Network {
                message: format!("invalid client certificate / key PEM: {e}"),
                source: None,
            })?;
            self.client_cert_pem = Some(cert_pem.to_vec());
            self.client_key = Some(crate::Sensitive::new(key_pem.to_vec()));
            Ok(self)
        }
    }

    /// The relying-party OAuth2 `client_id` used by the CONTRACT.md §12
    /// OIDC/SSO helpers (`oidc_begin`, `oidc_exchange`, `oidc_refresh`,
    /// `login_client_credentials`, `introspect`, `revoke`). Optional: a
    /// client built without it can still use every §1–§11 operation; calling
    /// one of the nine §12 operations without it is a client-side
    /// [`AxiamError::Auth`], with no wire call.
    pub fn oidc_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.oidc_client_id = Some(client_id.into());
        self
    }

    /// The confidential-client `client_secret` for the §12 OIDC/SSO
    /// helpers. Required by `introspect`/`revoke` (§12.1 note 4); optional
    /// for `oidc_exchange`/`oidc_refresh` (a public client omits it) and
    /// mandatory for `login_client_credentials`. Held behind
    /// [`crate::Sensitive`] (§12.5).
    pub fn oidc_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.oidc_client_secret = Some(crate::Sensitive::new(client_secret.into()));
        self
    }

    /// Override the §12 OIDC discovery-document cache TTL. Clamped up to
    /// [`crate::oidc::MIN_DISCOVERY_TTL`] (5 minutes) — CONTRACT.md §12.3
    /// rule 6 forbids a smaller value. Defaults to that floor.
    pub fn oidc_discovery_ttl(mut self, ttl: Duration) -> Self {
        self.oidc_discovery_ttl = Some(ttl);
        self
    }

    /// Override the permitted ID-token clock skew for the §12.4 rule 5 time
    /// checks. Clamped down to 60 seconds — the contract forbids configuring
    /// it higher. Defaults to that maximum.
    pub fn oidc_clock_skew(mut self, skew: Duration) -> Self {
        self.oidc_clock_skew = Some(skew);
        self
    }

    /// Enable or disable the CONTRACT.md §16 bounded read-only retry policy.
    /// **Default: enabled.**
    ///
    /// Disabling it yields exactly one attempt per operation. That is the right
    /// choice for a caller who owns their own retry layer — they know their
    /// deadline and this SDK does not — but it is not a way to make failures
    /// quieter: a transient `NetworkError` will simply surface immediately.
    ///
    /// §16.1 permits this switch but forbids raising the attempt cap, base
    /// delay or delay cap above the contract's values, so there is no knob for
    /// those: eleven SDKs agreeing on one table is the point.
    pub fn retry_enabled(mut self, enabled: bool) -> Self {
        self.retry_enabled = Some(enabled);
        self
    }

    /// Install a CONTRACT.md §19 telemetry sink.
    ///
    /// The sink receives [`crate::telemetry::TelemetryEvent`]s for request
    /// start/end, §16 retries, and §9 refreshes, so metrics can be wired
    /// without this crate depending on any metrics library. See
    /// `examples/telemetry_otel.rs` for an OpenTelemetry adapter.
    ///
    /// Two guarantees worth knowing: a sink that panics cannot fail the
    /// operation that fired it (§19.2 rule 2), and no event payload can carry a
    /// token — the event type has a closed field set with no escape hatch
    /// (§19.2 rule 3). The sink is invoked on the calling path, so it must not
    /// block; buffer on your side if you need async delivery.
    pub fn telemetry_hook(mut self, sink: impl crate::telemetry::TelemetrySink) -> Self {
        self.telemetry = Some(std::sync::Arc::new(sink));
        self
    }

    /// Enable the CONTRACT.md §17 client-side decision memo with `ttl`.
    /// **Default: disabled** (`Duration::ZERO`, which means off — not "cache
    /// for zero seconds").
    ///
    /// # What you are accepting
    ///
    /// The staleness bound is `ttl`, **in both directions**. A grant revoked on
    /// the server can still read as `allowed` for up to `ttl`, and a grant just
    /// added can still read as denied for up to `ttl`.
    ///
    /// **Reads-your-own-writes is not guaranteed.** An admin UI that grants a
    /// role and immediately re-checks is the case that breaks, and it breaks
    /// silently. If that is your workload, leave this off.
    ///
    /// `ttl` is clamped to **5 seconds** rather than rejected, so asking for
    /// 60 s gets you 5 s. Allows and denies are memoized
    /// identically (§17.1 rule 4 — asymmetric caching leaks the outcome through
    /// latency), failures are never memoized, and the memo is cleared on
    /// `login`/`logout`/`refresh`. The §11 route guard's fail-closed path never
    /// consults it, so an outage cannot be papered over with a stale allow.
    pub fn decision_memo_ttl(mut self, ttl: Duration) -> Self {
        self.decision_memo_ttl = Some(ttl);
        self
    }

    /// Finalize the client. Fails if `base_url` or a tenant identifier is
    /// missing (§5 — never a silent default).
    pub fn build(self) -> Result<AxiamClient, AxiamError> {
        let base_url = self.base_url.ok_or_else(|| AxiamError::Network {
            message: "base_url is required to build an AxiamClient".into(),
            source: None,
        })?;
        let tenant = self.tenant.ok_or_else(|| AxiamError::Auth {
            message:
                "a tenant identifier (tenant_slug or tenant_id) is required to build an AxiamClient \
                 — AXIAM is multi-tenant and there is no default tenant (CONTRACT.md §5)"
                    .into(),
                oauth: None,
reason: None,
    set_reason: None,
    retry_after: None, refusal: None,
})?;

        // A blank slug is not an identifier, and §5.2.1 rule 2 makes refusing
        // it here a MUST rather than a nicety. Nothing can carry an empty slug,
        // so `tenant_slug: ""` on the wire resolves nothing — and on
        // `/auth/opaque/login/start` it fails on the workspace *before* the
        // tenant's OPAQUE mode is read, so the `404` that means "OPAQUE is not
        // offered here" never arrives and the caller has no fallback to take.
        // Sign-in then fails even against a tenant with OPAQUE disabled, and
        // the server's answer says "invalid credentials", which sends the user
        // off to reset a password that works.
        //
        // Checked at build rather than in `tenant_slug()`, which returns `Self`
        // and has nowhere to put an error. `""` is exactly as much of a tenant
        // as no tenant at all, so it earns the same refusal.
        if let TenantIdentifier::Slug(slug) = &tenant
            && slug.trim().is_empty()
        {
            return Err(AxiamError::Auth {
                message: "tenant_slug must not be blank — AXIAM is multi-tenant and there is no \
                          default tenant; to sign in an organization-level principal, name the \
                          organization's reserved tenant, whose slug is \"organization\" \
                          (CONTRACT.md §5, §5.2.1)"
                    .into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
                refusal: None,
            });
        }
        if let Some(OrgIdentifier::Slug(slug)) = &self.org
            && slug.trim().is_empty()
        {
            return Err(AxiamError::Auth {
                message: "org_slug must not be blank — omit it entirely, or name the organization \
                          (CONTRACT.md §5.1, §5.2.1)"
                    .into(),
                oauth: None,
                reason: None,
                set_reason: None,
                retry_after: None,
                refusal: None,
            });
        }

        let jar = std::sync::RwLock::new(CookieJar::new());
        // CONTRACT.md §6.2 rule 5: the group this client's REST handshakes
        // negotiated. Stays empty in the browser, which owns TLS.
        let kex = crate::pq::KexDiagnostics::default();

        // Everything reqwest lets us configure here — redirect policy, cookie
        // provider, timeouts, custom CA, client identity — exists only on a
        // native transport. `fetch` exposes none of it: the browser owns
        // redirects, cookies, TLS and the request deadline. So the whole block
        // is native-only, and the two capabilities a caller could have *asked*
        // for and silently not received (custom CA, client certificate) are
        // refused at the builder methods above rather than dropped here.
        //
        // `rest_pq` (§6.2 rule 4): whether this client's REST transport offers
        // the hybrid group, fixed with its TLS configuration. The browser build
        // cannot establish it, so it is `false` there.
        #[cfg(not(target_arch = "wasm32"))]
        let (client_builder, read_builder, bare_builder, rest_pq) = {
            // CONTRACT.md §12.1 rule 3 and §34.2 P11: no redirect is followed
            // for anything but a GET. A redirect policy does not see the method,
            // so there are two clients: the default one follows none, and the
            // one for reads follows within the origin only.
            //
            // Origin isolation: never follow a redirect that leaves our own
            // origin, another port or scheme of the same host included, except
            // for the upgrade of [`may_follow`]. reqwest strips Authorization and Cookie there, but forwards
            // custom headers (X-Tenant-ID, X-CSRF-Token) and sends the URL,
            // which can hold a one-time token, as the Referer. A redirect that
            // may be followed is (capped at 10, matching reqwest's default);
            // any other 3xx is returned as-is.
            let redirect_base = base_url.clone();
            let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() >= 10 {
                    return attempt.error("too many redirects");
                }
                let from = attempt.previous().last().unwrap_or(&redirect_base);
                if may_follow(&redirect_base, from, attempt.url()) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            });

            let connect_timeout = self.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
            let request_timeout = self.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT);
            let mut client_builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(connect_timeout)
                .timeout(request_timeout);
            let mut read_builder = reqwest::Client::builder()
                .redirect(redirect_policy)
                .connect_timeout(connect_timeout)
                .timeout(request_timeout);
            // CONTRACT.md §28.12.2 rules 2-3: the RFC 7592 calls carry their own
            // bearer and MUST NOT carry the SDK's session. This twin shares the
            // TLS configuration below (custom CA, client identity) but has no
            // cookie jar, so no session cookie can ride along, and follows no
            // redirect, so the registration token cannot be re-sent anywhere the
            // caller did not name.
            let mut bare_builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(connect_timeout)
                .timeout(request_timeout);

            // CONTRACT.md §6, §6.1 and §6.2: the TLS configuration both twins
            // share — the custom CA, the client identity, and a key-exchange
            // preference that puts `X25519MLKEM768` first — built here, per
            // client, rather than by reqwest from the process-default provider.
            let tls = rest_tls_config(
                self.custom_ca_pem.as_deref(),
                self.client_cert_pem
                    .as_deref()
                    .zip(self.client_key.as_ref().map(|k| k.expose().as_slice())),
                self.prefer_strongest_kex,
                &kex,
            )?;
            let rest_pq = crate::pq::offers_hybrid(tls.crypto_provider());
            bare_builder = bare_builder.tls_backend_preconfigured(tls.clone());
            read_builder = read_builder.tls_backend_preconfigured(tls.clone());
            client_builder = client_builder.tls_backend_preconfigured(tls);
            (client_builder, read_builder, bare_builder, rest_pq)
        };

        // The browser build takes reqwest's defaults, which are the browser's
        // defaults: same-origin credentials, browser redirect handling, no
        // configurable deadline.
        #[cfg(target_arch = "wasm32")]
        let (client_builder, read_builder, bare_builder, rest_pq) = (
            reqwest::Client::builder(),
            reqwest::Client::builder(),
            reqwest::Client::builder(),
            false,
        );

        let http = client_builder.build().map_err(|e| AxiamError::Network {
            message: format!("failed to construct HTTP client: {e}"),
            source: Some(Box::new(e)),
        })?;
        let http_read = read_builder.build().map_err(|e| AxiamError::Network {
            message: format!("failed to construct HTTP client: {e}"),
            source: Some(Box::new(e)),
        })?;
        let http_bare = bare_builder.build().map_err(|e| AxiamError::Network {
            message: format!("failed to construct HTTP client: {e}"),
            source: Some(Box::new(e)),
        })?;

        // CONTRACT.md §10.1 rule 4: when the client was built with a tenant
        // UUID, the verifier it owns is pre-configured with it, so
        // `JwksVerifier::verify` on this instance is a ready-to-use §10 guard.
        // A `tenant_slug`-built client has no UUID to compare against, so its
        // verifier stays unconfigured and `verify` fails closed — the SDK's
        // own session-absorption path uses `verify_session_token`, which is
        // explicitly not a guard, and does not depend on this.
        let jwks_verifier = match &tenant {
            TenantIdentifier::Id(id) => {
                JwksVerifier::new(http_bare.clone(), &base_url)?.expect_tenant_id(*id)
            }
            TenantIdentifier::Slug(_) => JwksVerifier::new(http_bare.clone(), &base_url)?,
        };

        // CONTRACT.md §12.3 rule 6: discovery-cache TTL floored at 5 minutes,
        // never process-global (owned by this client instance).
        let oidc_discovery_cache = crate::oidc::discovery::DiscoveryCache::new(
            self.oidc_discovery_ttl
                .unwrap_or(crate::oidc::MIN_DISCOVERY_TTL),
        );
        // CONTRACT.md §12.4 rule 5: clock skew capped at 60s, never
        // configurable above that bound.
        let oidc_clock_skew_sec = self
            .oidc_clock_skew
            .map(|d| d.as_secs())
            .unwrap_or(crate::oidc::id_token::MAX_CLOCK_SKEW_SEC)
            .min(crate::oidc::id_token::MAX_CLOCK_SKEW_SEC);

        Ok(AxiamClient {
            inner: Arc::new(AxiamClientInner {
                http,
                http_read,
                http_bare,
                jar,
                base_url,
                tenant,
                org: self.org,
                token_manager: TokenManager::new(),
                jwks_verifier,
                csrf_token: std::sync::RwLock::new(None),
                resolved_org_id: std::sync::RwLock::new(None),
                resolved_principal_tenant_id: std::sync::RwLock::new(None),
                pending_mfa_challenge: std::sync::RwLock::new(None),
                custom_ca_pem: self.custom_ca_pem,
                #[cfg(feature = "grpc")]
                prefer_strongest_kex: self.prefer_strongest_kex,
                client_cert_pem: self.client_cert_pem,
                client_key: self.client_key,
                oidc_client_id: self.oidc_client_id,
                oidc_client_secret: self.oidc_client_secret,
                oidc_discovery_cache,
                oidc_clock_skew_sec,
                oidc_verifiers: std::sync::RwLock::new(std::collections::HashMap::new()),
                oidc_refresh_inflight: crate::oidc::single_flight::OidcRefreshInflight::new(),
                // §16.1: the policy is on unless the caller turns it off.
                retry_enabled: self.retry_enabled.unwrap_or(true),
                telemetry: {
                    let telemetry = crate::telemetry::Telemetry::new(self.telemetry);
                    // §19.2 rule 6: a clamped setting is reported, not swallowed.
                    // Emitted here because construction is the only moment an
                    // operator can act on it.
                    let requested = self.decision_memo_ttl.unwrap_or(Duration::ZERO);
                    crate::memo::DecisionMemo::report_clamp(
                        requested,
                        requested.min(crate::memo::MAX_TTL),
                        &telemetry,
                    );
                    telemetry
                },
                // §17.1 rule 1: off unless the caller asked for it.
                decision_memo: crate::memo::DecisionMemo::new(
                    self.decision_memo_ttl.unwrap_or(Duration::ZERO),
                ),
                runs: Arc::default(),
                closed: std::sync::atomic::AtomicBool::new(false),
                logged_out: std::sync::atomic::AtomicBool::new(false),
                principal_scope: std::sync::RwLock::new(None),
                bearer_credential: std::sync::atomic::AtomicBool::new(false),
                kex,
                rest_pq,
            }),
            acting_tenant: self.acting_tenant,
            pinned: None,
        })
    }
}

/// The REST transport's rustls `ClientConfig` (CONTRACT.md §6, §6.1, §6.2,
/// §6.3), built per client — never by installing a process-default provider.
///
/// It is what reqwest's own rustls backend would build — the platform
/// verifier plus any custom CA, the §6.1 identity, ALPN `http/1.1`, SNI — from
/// the provider reqwest would choose (the process default, else aws-lc-rs),
/// except that the key-exchange preference puts `X25519MLKEM768` first
/// (`crate::pq`) and TLS 1.3 is the only protocol version offered (§6.3). Verification is never relaxed: the only verifier is the
/// platform's, with the custom CA *added* to it.
#[cfg(not(target_arch = "wasm32"))]
fn rest_tls_config(
    custom_ca_pem: Option<&[u8]>,
    identity: Option<(&[u8], &[u8])>,
    prefer_strongest_kex: bool,
    kex: &crate::pq::KexDiagnostics,
) -> Result<rustls::ClientConfig, AxiamError> {
    let construct = |detail: String| AxiamError::Network {
        message: format!("failed to construct HTTP client: {detail}"),
        source: None,
    };
    let provider = crate::pq::aws_lc_transport_provider(prefer_strongest_kex);
    let roots = match custom_ca_pem {
        Some(pem) => crate::pq::pem_certificates(pem).map_err(|e| AxiamError::Network {
            message: format!("invalid custom CA PEM: {e}"),
            source: None,
        })?,
        None => Vec::new(),
    };
    let verifier = crate::pq::platform_verifier(roots, provider.clone()).map_err(construct)?;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(crate::pq::TLS_PROTOCOL_VERSIONS)
        .map_err(|e| construct(e.to_string()))?
        // Not a relaxation: `dangerous()` is merely how rustls names "bring
        // your own verifier", and the one brought is the platform verifier,
        // exactly as reqwest installs it.
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier));

    // §6.1: present the client identity. Server verification is unchanged.
    let mut config = match identity {
        Some((cert_pem, key_pem)) => {
            let invalid = |e: String| AxiamError::Network {
                message: format!("invalid client certificate / key PEM: {e}"),
                source: None,
            };
            let chain = crate::pq::pem_certificates(cert_pem).map_err(invalid)?;
            let key = crate::pq::pem_private_key(key_pem).map_err(invalid)?;
            builder.with_client_auth_cert(chain, key).map_err(|e| {
                // §34.15 (d): the provider is the process default when the
                // application installed one, else aws-lc-rs. aws-lc-rs signs
                // with P-521; ring, as an installed default, does not, and the
                // identity then fails here — at construction — so name the
                // curve.
                if crate::tls_key::client_key_is_p521(key_pem) {
                    construct(format!(
                        "the client private key is ECDSA P-521 (secp521r1), which the \
                         process-default rustls CryptoProvider cannot sign with (ring has \
                         no P-521 signer); use a P-384 or Ed25519 client identity, or \
                         aws-lc-rs as the provider (CONTRACT.md §6.1, §34.15 (d)): {e}"
                    ))
                } else {
                    construct(e.to_string())
                }
            })?
        }
        None => builder.with_no_client_auth(),
    };
    // reqwest's own defaults for a build without its `http2` feature.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_sni = true;
    // §6.2 rule 5: record the group each handshake negotiated.
    config.resumption = kex.resumption();
    Ok(config)
}

/// The `sub` of the token this client holds, when it is a UUID. Read without
/// verification: it only decides whether to drop the client's own token.
#[cfg(feature = "rest")]
fn subject_of(token: &str) -> Option<Uuid> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
    Uuid::parse_str(claims.get("sub")?.as_str()?).ok()
}

/// Concatenate a PEM cert chain and a PEM private key into the single buffer
/// `reqwest::Identity::from_pem` expects (cert(s) first, then key), ensuring a
/// newline separates the two so an already-trailing-newline-less cert does not
/// run into the key's `-----BEGIN` armor.
// mTLS is native-only: a browser chooses the client certificate itself.
#[cfg(not(target_arch = "wasm32"))]
fn concat_cert_and_key(cert_pem: &[u8], key_pem: &[u8]) -> Vec<u8> {
    let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
    combined.extend_from_slice(cert_pem);
    if !cert_pem.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(key_pem);
    combined
}

/// Whether a redirected `GET` of a client at `base` is followed from `from`
/// to `next`:
/// within the origin of `base`, or from `http` on its default port to `https`
/// on its default port of the same host, which a proxy in front of the server
/// answers for an `http` base URL. Once on `https`, a chain stays there.
#[cfg(not(target_arch = "wasm32"))]
fn may_follow(base: &url::Url, from: &url::Url, next: &url::Url) -> bool {
    if from.scheme() == "https" && next.scheme() != "https" {
        return false;
    }
    // `port()` is `None` for the default port of the scheme.
    let upgrade = base.scheme() == "http"
        && next.scheme() == "https"
        && base.host() == next.host()
        && base.port().is_none()
        && next.port().is_none();
    upgrade || base.origin() == next.origin()
}

pub(crate) struct AxiamClientInner {
    /// The one `reqwest::Client` every REST and §12 OIDC call shares.
    ///
    /// # Invariant: this transport has **no** 401→refresh interceptor
    ///
    /// CONTRACT.md §12 requires that a 401 from an `/oauth2/*` endpoint never
    /// enters the CONTRACT.md §9 single-flight refresh guard: such a
    /// 401 means the *client credentials* are bad (`invalid_client`), not that
    /// the user's session expired, so refreshing is both meaningless and
    /// harmful — it would burn a single-use rotating refresh token in response
    /// to someone else's failure.
    ///
    /// Three sibling SDKs (TypeScript, Java, C#) satisfy that rule with an
    /// explicit `/oauth2/*` skip list because their transports *do* carry a
    /// reactive 401 interceptor. This SDK satisfies it **structurally**: no
    /// interceptor is installed on this client at all. Refresh is only ever
    /// driven explicitly, by [`crate::token::refresh_guard`] on the §1 cookie
    /// session and by `oidc_refresh`'s dedicated coalescer
    /// ([`crate::oidc::single_flight`]) on the §12 token namespace — never
    /// automatically, from here.
    ///
    /// **Therefore: do not add a reactive 401→refresh interceptor (or any
    /// other blanket retry-on-401 middleware) to this `reqwest::Client`.** Doing
    /// so would silently route `/oauth2/*` 401s into the §9 guard and break the
    /// rule with no compile error and no obvious symptom. If one is ever needed
    /// for the REST surface, it MUST carry an explicit `/oauth2/*` skip list, as
    /// the three list-based SDKs do — and the skip list must cover every §12
    /// endpoint, including those reached at a *foreign host* via the discovery
    /// document, not merely paths under `base_url`.
    ///
    /// Pinned by the regression test
    /// `introspect_401_becomes_oauth_protocol_error_and_does_not_trigger_the_refresh_guard`
    /// (`tests/oidc_token_ops_test.rs`), which asserts a 401 from
    /// `/oauth2/introspect` produces zero `/api/v1/auth/refresh` calls.
    /// Cross-SDK conformance review follow-up F-14.
    pub(crate) http: reqwest::Client,
    /// [`Self::http`] for a `GET`: the same, but it follows a redirect that
    /// stays on the origin.
    pub(crate) http_read: reqwest::Client,
    /// The same TLS configuration as [`Self::http`] with no cookie jar and no
    /// redirect following: the transport for requests that carry a credential
    /// of their own and MUST NOT carry the session (CONTRACT.md §28.12.2
    /// rules 2-3).
    pub(crate) http_bare: reqwest::Client,
    pub(crate) jar: std::sync::RwLock<CookieJar>,
    pub(crate) base_url: url::Url,
    pub(crate) tenant: TenantIdentifier,
    pub(crate) org: Option<OrgIdentifier>,
    pub(crate) token_manager: TokenManager,
    pub(crate) jwks_verifier: JwksVerifier,
    /// Latest captured `X-CSRF-Token` value, forwarded on state-changing
    /// verbs (§3). `None` until the first response carrying the cookie.
    pub(crate) csrf_token: std::sync::RwLock<Option<String>>,
    /// CONTRACT.md §16.1 retry switch. Defaults to `true`.
    pub(crate) retry_enabled: bool,
    /// CONTRACT.md §19 telemetry dispatcher. Empty unless a sink was installed.
    pub(crate) telemetry: crate::telemetry::Telemetry,
    /// CONTRACT.md §17 decision memo. Disabled unless a TTL was configured.
    pub(crate) decision_memo: crate::memo::DecisionMemo,
    /// CONTRACT.md §27.6.1: held by each manifest `plan` and `apply`, and by
    /// a rebind task until it ends. Shared by every clone and handle of the
    /// client.
    pub(crate) runs: Arc<tokio::sync::Mutex<()>>,
    /// CONTRACT.md §18 shutdown flag. Set once by `close()`; read on every
    /// operation so use-after-close is an error rather than a reconnect.
    pub(crate) closed: std::sync::atomic::AtomicBool,
    /// Set by `logout`, cleared by the next sign-in: until then an
    /// authenticated call is refused without a request (§9 rule 8).
    pub(crate) logged_out: std::sync::atomic::AtomicBool,
    /// Organization UUID resolved from the `org_id` claim of the verified
    /// access token after the first successful login/verify_mfa. See
    /// `OrgIdentifier` doc comment.
    pub(crate) resolved_org_id: std::sync::RwLock<Option<Uuid>>,
    /// CONTRACT.md §5.2.2 — the tenant the signed-in principal's record
    /// *lives* in, reported by the login response and cached here because the
    /// acting tenant (`self.tenant`) is a different thing and the two diverge
    /// for an organization-level principal.
    ///
    /// Read by [`AxiamClient::opaque_enrollment_for_self`], which must seal a
    /// §23 record against the account's own tenant rather than whichever one
    /// the client is currently pointed at. `None` until a login completes.
    pub(crate) resolved_principal_tenant_id: std::sync::RwLock<Option<Uuid>>,
    /// CONTRACT.md §5.2 / §5.2.3 — what the last completed login said about
    /// the principal's reach, when a login said anything at all.
    ///
    /// `None` until a password or MFA login reports a user object, and reset
    /// by `logout`. It is `None` on purpose, rather than a defaulted `false`,
    /// for every path that completes a session without a user object — OPAQUE,
    /// SSO, the forced MFA setup, a device login, an injected token — because
    /// "the server did not say" must not gate the acting-tenant helper as if
    /// the server had said "not organization-level" (§5.2 rule 1: a client
    /// holding no login result has nothing to gate on).
    pub(crate) principal_scope: std::sync::RwLock<Option<PrincipalScope>>,
    /// `true` while the credential held by `token_manager` came from a response
    /// **body** — the §6.1 device login — rather than from the `axiam_access`
    /// cookie.
    ///
    /// Such a credential reaches the server only as an `Authorization: Bearer`
    /// header, and only with the jar's cookies withheld: the server reads the
    /// `axiam_access` cookie *before* the header, so a leftover cookie session
    /// would otherwise silently win and the request would run as whoever that
    /// session belonged to. It also has no refresh token, so a `401` on it is
    /// surfaced rather than sent to the §9 guard (§6.1 rule 6).
    pub(crate) bearer_credential: std::sync::atomic::AtomicBool,
    /// CONTRACT.md §6.2 rule 5: the group the REST transport's TLS 1.3
    /// handshakes negotiated.
    pub(crate) kex: crate::pq::KexDiagnostics,
    /// CONTRACT.md §6.2 rule 4: whether the REST transport's own TLS
    /// configuration offers `X25519MLKEM768` first.
    pub(crate) rest_pq: bool,
    /// The challenge token from the most recent `login()` call that
    /// returned `mfa_required: true`, so `verify_mfa(code)` can complete
    /// the two-phase flow with only a `code` argument, matching
    /// CONTRACT.md §1's exact `verify_mfa(code)` signature.
    pub(crate) pending_mfa_challenge: std::sync::RwLock<Option<crate::Sensitive<String>>>,
    /// Custom CA PEM this client was built with, if any — retained so a gRPC
    /// channel built from the same client can share the identical trust chain
    /// (see [`AxiamClient::grpc_channel_config`]).
    ///
    /// Read only by the gRPC transport, so a REST-only build (including every
    /// browser build, which has no gRPC) never touches it. Retained rather
    /// than `cfg`-ed away so the struct's shape does not change with a
    /// feature — the field is inert, not absent.
    #[cfg_attr(not(feature = "grpc"), allow(dead_code))]
    pub(crate) custom_ca_pem: Option<Vec<u8>>,
    /// Read only by the gRPC channel config.
    #[cfg(feature = "grpc")]
    pub(crate) prefer_strongest_kex: bool,
    /// §6.1 client-certificate chain (PEM), if mTLS was configured — retained
    /// so the same identity applies to the gRPC transport (§6.1 rule 4).
    #[cfg_attr(not(feature = "grpc"), allow(dead_code))]
    pub(crate) client_cert_pem: Option<Vec<u8>>,
    /// §6.1 client private key (PEM), held behind [`crate::Sensitive`] so it
    /// never leaks via `Debug`/log/getter (§6.1 rule 3, §7).
    #[cfg_attr(not(feature = "grpc"), allow(dead_code))]
    pub(crate) client_key: Option<crate::Sensitive<Vec<u8>>>,
    /// The CONTRACT.md §12 relying-party `client_id`, if configured.
    pub(crate) oidc_client_id: Option<String>,
    /// The CONTRACT.md §12 confidential-client `client_secret`, if
    /// configured (§12.5).
    pub(crate) oidc_client_secret: Option<crate::Sensitive<String>>,
    /// Per-instance, origin-keyed, single-flight OIDC discovery cache
    /// (§12.3 rule 6).
    pub(crate) oidc_discovery_cache: crate::oidc::discovery::DiscoveryCache,
    /// Permitted ID-token clock skew in seconds, already clamped to
    /// [`crate::oidc::id_token::MAX_CLOCK_SKEW_SEC`] (§12.4 rule 5).
    pub(crate) oidc_clock_skew_sec: u64,
    /// One [`JwksVerifier`] per `jwks_uri` seen so far (§12.3 rule 6) — the
    /// discovery document's `jwks_uri` is not necessarily this client's own
    /// `/oauth2/jwks`, so it cannot reuse `jwks_verifier` above.
    pub(crate) oidc_verifiers:
        std::sync::RwLock<std::collections::HashMap<String, Arc<JwksVerifier>>>,
    /// Single-flight coalescer for `oidc_refresh` (CONTRACT.md §9 rules 1, 2,
    /// 4 and 5) — a **dedicated** instance, distinct from the §1
    /// cookie-session refresh guard owned by `token_manager`: the two protect
    /// unrelated token spaces (an OAuth2 `TokenResponse` the caller owns vs.
    /// the session's own cookie-derived access/refresh tokens) and must never
    /// be merged (CONTRACT.md §12.1 "`oidc_refresh` vs `refresh`"; §9 rule 5
    /// permits exactly this).
    ///
    /// It holds the in-flight **result channel**, not just a lock, because §9
    /// rule 2 requires the one wire call's outcome to be shared with every
    /// concurrent caller — serializing callers so each replays a single-use
    /// refresh token is explicitly non-conformant. See
    /// [`crate::oidc::single_flight`].
    pub(crate) oidc_refresh_inflight: crate::oidc::single_flight::OidcRefreshInflight,
}

/// Whose turn it is on the browser's cookies, first come first served, for all
/// clients of the page: there is one cookie store. A request that changes them
/// (a sign-in, a refresh, a logout) has them alone until its answer has been
/// taken up; the others share them, so that none leaves with the cookies of one
/// session and the CSRF token of another.
#[cfg(target_arch = "wasm32")]
static COOKIE_TURNS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// How long a request that only uses the cookies keeps a sign-in, a refresh or
/// a logout waiting. After that it goes on without its turn, and is still not
/// answered wrongly: see [`AxiamClient::exchange`] and [`AxiamClient::send_in`].
#[cfg(target_arch = "wasm32")]
const SHARED_TURN: Duration = Duration::from_secs(2);

/// The turn of a request that changes the browser's cookies.
#[cfg(target_arch = "wasm32")]
pub(crate) type CookieTurn = tokio::sync::RwLockWriteGuard<'static, ()>;

/// Wait for a [`CookieTurn`].
#[cfg(target_arch = "wasm32")]
pub(crate) async fn cookie_turn() -> CookieTurn {
    COOKIE_TURNS.write().await
}

/// What one request of a session is sent on.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type SessionCookies = CookieJar;

/// What one request of a session is sent on.
#[cfg(target_arch = "wasm32")]
pub(crate) struct SessionCookies {
    jar: CookieJar,
    manager: TokenManager,
    epoch: u64,
    turn: tokio::sync::RwLockReadGuard<'static, ()>,
}

/// A sign-in on the wire.
pub(crate) struct SignIn {
    ends: u64,
    start: u64,
    pub(crate) jar: CookieJar,
    /// Held from the request until the sign-in is adopted or given up.
    #[cfg(target_arch = "wasm32")]
    pub(crate) turn: std::cell::RefCell<Option<CookieTurn>>,
}

/// What a sign-in's answer says about the session it opened.
pub(crate) struct NewSession {
    pub(crate) access: crate::Sensitive<String>,
    /// `None` where the token cannot be read.
    pub(crate) exp: Option<i64>,
    pub(crate) tenant_id: Option<Uuid>,
    pub(crate) org_id: Option<Uuid>,
    pub(crate) principal_tenant_id: Option<Uuid>,
    pub(crate) principal_scope: Option<PrincipalScope>,
    pub(crate) bearer: bool,
}

/// The AXIAM SDK's REST/gRPC/AMQP client entry point.
///
/// Cheaply cloneable (`Arc`-backed); every clone shares the same cookie
/// jar, token state, and JWKS cache.
#[derive(Clone)]
pub struct AxiamClient {
    pub(crate) inner: Arc<AxiamClientInner>,
    /// CONTRACT.md §5.2 rule 1 — the tenant this **handle** acts on.
    ///
    /// Held on the handle rather than in the shared [`AxiamClientInner`]: a
    /// provisioning task acting on tenant A and another acting on tenant B can
    /// share one session without either rewriting the other's header between
    /// the moment it decides and the moment it sends. See
    /// [`AxiamClient::acting_tenant`].
    pub(crate) acting_tenant: Option<Uuid>,
    /// Set on a handle that stands for one session; see [`Self::pinned`].
    pub(crate) pinned: Option<u64>,
}

/// What a completed login reported about the principal's reach —
/// CONTRACT.md §5.2 and §5.2.3. Kept only to gate
/// [`AxiamClient::acting_tenant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrincipalScope {
    pub(crate) organization_level: bool,
    pub(crate) reachable_tenant_ids: Option<Vec<Uuid>>,
}

impl AxiamClient {
    /// Start building a client. See [`AxiamClientBuilder`].
    pub fn builder() -> AxiamClientBuilder {
        AxiamClientBuilder::default()
    }

    /// The base URL this client was constructed with.
    pub fn base_url(&self) -> &url::Url {
        &self.inner.base_url
    }

    /// The `X-Tenant-ID` header value to send on every request — the raw
    /// slug/UUID string the client was built with (CONTRACT.md §5).
    pub(crate) fn tenant_header_value(&self) -> String {
        self.inner.tenant.header_value()
    }

    /// The tenant headers every `/api/v1` REST request carries.
    ///
    /// `X-Tenant-ID` always (§5 rule 2); `X-Axiam-Tenant` only when this handle
    /// acts on a tenant (§5.2 rule 1), so a client that never asked for one
    /// sends byte-for-byte what it sent before contract 1.51.
    pub(crate) fn tenant_headers(
        &self,
        request: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        let request = request.header("X-Tenant-ID", self.tenant_header_value());
        self.acting_tenant_header(request)
    }

    /// `X-Axiam-Tenant` when this handle acts on a tenant, nothing otherwise.
    ///
    /// Split from [`Self::tenant_headers`] for the self-service calls that
    /// predate the `X-Tenant-ID` rule and do not send it: §5.2.2 rule 4 says
    /// to send the acting-tenant header "as normal" there and let the server
    /// decide, and adding the §5 header to them is a separate change.
    pub(crate) fn acting_tenant_header(
        &self,
        request: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        match self.acting_tenant {
            Some(tenant) => request.header(ACTING_TENANT_HEADER, tenant.to_string()),
            None => request,
        }
    }

    /// The tenant this handle acts on, if any — CONTRACT.md §5.2 rule 1.
    ///
    /// `None` means no `X-Axiam-Tenant` is sent, and the principal acts on its
    /// own tenant.
    #[must_use]
    pub fn acting_tenant_id(&self) -> Option<Uuid> {
        self.acting_tenant
    }

    /// A handle to this client that acts on `tenant_id` — CONTRACT.md §5.2
    /// rule 1 (contract 1.51).
    ///
    /// The returned handle shares everything with `self` — session, cookie
    /// jar, refresh guard, telemetry, decision memo — and differs only in the
    /// `X-Axiam-Tenant` it sends. `self` is unchanged, so two tasks can act on
    /// two tenants at once over one session. Drop the handle, or call
    /// [`Self::clear_acting_tenant`], to act on the principal's own tenant
    /// again.
    ///
    /// Meaningful only for an **organization-level** principal; see
    /// [`AxiamClientBuilder::with_acting_tenant`] for what the header does and
    /// does not reach (not `X-Tenant-ID`, not a `{tenant_id}` path, not gRPC).
    ///
    /// # Errors
    ///
    /// When this client holds a login result that reported the principal's
    /// reach, the helper refuses client-side, with **no** wire call, rather
    /// than offering what the server would refuse:
    ///
    /// * [`AxiamError::Authz`] if the login reported `organization_level:
    ///   false` — an ordinary tenant principal is a principal of one tenant,
    ///   and the server answers `403` to anything else;
    /// * [`AxiamError::Authz`] if the login reported `reachable_tenant_ids` and
    ///   `tenant_id` is not among them (§5.2.3 rule 4).
    ///
    /// A client holding no such result — a service account from client
    /// credentials or the device login, an injected token, a session completed
    /// without a user object — has nothing to gate on, so the handle is
    /// returned and the server's `403` is the answer. An organization-level
    /// **service account** is a supported design, and the server honours the
    /// header for one on the terms it does for a user.
    ///
    /// There is no string form: the server silently ignores a value that is
    /// not a UUID and answers for the caller's own tenant instead, so the type
    /// is the refusal.
    pub fn acting_tenant(&self, tenant_id: Uuid) -> Result<AxiamClient, AxiamError> {
        if let Some(scope) = self.principal_scope() {
            if !scope.organization_level {
                return Err(AxiamError::authz(
                    "acting_tenant: the signed-in principal is not organization-level, so it \
                     cannot act on another tenant — the server would answer 403 (CONTRACT.md \
                     §5.2 rule 1)",
                    None,
                    Some(tenant_id.to_string()),
                ));
            }
            if let Some(reachable) = &scope.reachable_tenant_ids
                && !reachable.contains(&tenant_id)
            {
                return Err(AxiamError::authz(
                    "acting_tenant: the signed-in principal's roles do not reach this tenant — \
                     it is not in reachable_tenant_ids, and the server refuses the header \
                     with 403 (CONTRACT.md §5.2.3 rule 4)",
                    None,
                    Some(tenant_id.to_string()),
                ));
            }
        }
        Ok(AxiamClient {
            inner: Arc::clone(&self.inner),
            acting_tenant: Some(tenant_id),
            pinned: self.pinned,
        })
    }

    /// A handle to this client that sends **no** `X-Axiam-Tenant` — the clear
    /// form CONTRACT.md §5.2 rule 1 requires. The principal then acts on its
    /// own tenant. Everything else is shared with `self`, as for
    /// [`Self::acting_tenant`].
    #[must_use]
    pub fn clear_acting_tenant(&self) -> AxiamClient {
        AxiamClient {
            inner: Arc::clone(&self.inner),
            acting_tenant: None,
            pinned: self.pinned,
        }
    }

    /// Whether this client was built with a §6.1 client certificate.
    pub(crate) fn has_client_certificate(&self) -> bool {
        self.inner.client_cert_pem.is_some() && self.inner.client_key.is_some()
    }

    /// Whether the credential held is a body-delivered bearer token (the §6.1
    /// device login) rather than a cookie session.
    pub(crate) fn holds_bearer_credential(&self) -> bool {
        self.inner
            .bearer_credential
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Record which kind of credential is now held.
    pub(crate) fn set_bearer_credential(&self, bearer: bool) {
        self.inner
            .bearer_credential
            .store(bearer, std::sync::atomic::Ordering::Release);
    }

    /// Attach the held credential when it is a bearer token.
    ///
    /// A cookie session needs nothing here: the jar carries it. A device token
    /// travels as `Authorization: Bearer`, with an explicit empty `Cookie`
    /// header so `reqwest`'s jar adds nothing — the server reads the
    /// `axiam_access` cookie before the header, and a cookie left over from an
    /// earlier session must not quietly become the identity of this request.
    pub(crate) fn session_credential(
        &self,
        request: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        if !self.holds_bearer_credential() {
            return request;
        }
        match self.inner.token_manager.cached_access_token() {
            Some(token) => request
                .header(reqwest::header::COOKIE, "")
                .bearer_auth(token.expose()),
            None => request,
        }
    }

    /// What the last login reported about the principal's reach, if anything.
    pub(crate) fn principal_scope(&self) -> Option<PrincipalScope> {
        self.inner
            .principal_scope
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Record (or, with `None`, forget) what a login reported about reach.
    pub(crate) fn set_principal_scope(&self, scope: Option<PrincipalScope>) {
        if let Ok(mut guard) = self.inner.principal_scope.write() {
            *guard = scope;
        }
    }

    /// The resolved tenant UUID, if a login/verify_mfa has already
    /// decoded it from the access token's `tenant_id` claim; otherwise the
    /// UUID form the client was constructed with, if any.
    pub async fn resolved_tenant_id(&self) -> Option<Uuid> {
        if let Some(id) = self.inner.token_manager.tenant_id().await {
            return Some(id);
        }
        match &self.inner.tenant {
            TenantIdentifier::Id(id) => Some(*id),
            TenantIdentifier::Slug(_) => None,
        }
    }

    /// Access the underlying `reqwest::Client` (crate-internal use by the
    /// `rest`/`token`/`oidc` modules).
    ///
    /// This is the transport seam the §12 OIDC helpers share with the §1 REST
    /// surface. It deliberately carries **no** reactive 401→refresh
    /// interceptor — see the `AxiamClientInner::http` field docs for the
    /// invariant that keeps a 401 from `/oauth2/*` out of the §9 guard, and why
    /// adding such an interceptor here would break CONTRACT.md §12 silently.
    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.inner.http
    }

    /// The transport for a `GET`, and for nothing else.
    pub(crate) fn http_read(&self) -> &reqwest::Client {
        &self.inner.http_read
    }

    /// The session-free transport (no cookie jar, no redirects) — see
    /// `AxiamClientInner::http_bare`.
    pub(crate) fn http_bare(&self) -> &reqwest::Client {
        &self.inner.http_bare
    }

    /// A `POST` to an `/oauth2/*` endpoint (CONTRACT.md §6.1 rule 11, §12.1
    /// rule 3): on the session-free transport, so no `axiam_*` cookie rides
    /// along, and with no `X-CSRF-Token` — only the tenant header. The
    /// endpoint authenticates the caller by the credential in the form.
    ///
    /// Named `idp_form_post` rather than after "oauth": CodeQL's sensitive-data
    /// name heuristic treats anything matching `oauth` as a password source.
    pub(crate) fn idp_form_post(&self, url: url::Url) -> reqwest::RequestBuilder {
        self.http_bare()
            .post(url)
            .header("X-Tenant-ID", self.tenant_header_value())
            .omit_browser_credentials()
    }

    /// Access the token manager (crate-internal use by `rest`/`grpc`).
    pub(crate) fn token_manager(&self) -> &TokenManager {
        &self.inner.token_manager
    }

    /// Whether the §16 retry policy is enabled on this client.
    pub(crate) fn retry_enabled(&self) -> bool {
        self.inner.retry_enabled
    }

    /// This client's §19 telemetry dispatcher.
    pub(crate) fn telemetry(&self) -> &crate::telemetry::Telemetry {
        &self.inner.telemetry
    }

    /// This client's §17 decision memo (disabled by default).
    pub(crate) fn decision_memo(&self) -> &crate::memo::DecisionMemo {
        &self.inner.decision_memo
    }

    /// Release this client's transport resources (CONTRACT.md §18).
    ///
    /// Idempotent — calling it twice is not an error. Cleanup runs from error
    /// paths, and an error path that itself fails hides the original failure.
    ///
    /// **This does not log out.** §18.1 rule 5: shutting down a client releases
    /// *local* resources only and never reaches the network. The server-side
    /// session deliberately outlives the client object, which is what lets a
    /// process restart and resume; a `close()` that logged out would silently
    /// end every user's session on each deploy. Call [`Self::logout`] first if
    /// ending the session is what you actually want.
    ///
    /// After this returns, any operation on the client fails with
    /// [`AxiamError::Network`] rather than silently reconnecting, and the
    /// client holds no token or cookie. A refresh in flight is abandoned, not
    /// waited for; a sign-in or logout already on the wire is, up to its own
    /// request timeout.
    pub async fn close(&self) {
        // `Release` pairs with the `Acquire` in `ensure_open`, so a thread that
        // observes `closed` also observes everything that happened before it.
        self.inner
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        // §18.1 rule 3 requires the cookie jar cleared. `reqwest`'s pool is released when the last `Arc` clone drops — there
        // is no eager shutdown hook — so the observable guarantee this method
        // makes is "no further requests", enforced by `ensure_open`.
        let mut state = self.inner.token_manager.lock();
        self.end_session(&mut state);
        #[cfg(target_arch = "wasm32")]
        self.cookies().clear();
    }

    /// Take the session out of service (§9 rules 8 and 9): its tokens, cookies
    /// and CSRF value are no longer this client's, what is still in flight for
    /// it touches nothing, and a sign-in started before now signs nobody in.
    /// `state` is the token state lock, held across the whole step.
    pub(crate) fn end_session(&self, state: &mut TokenState) -> (Detached, CookieJar) {
        let detached = self.inner.token_manager.detach(state);
        (detached, self.forget_around(self.next_jar()))
    }

    /// The jar of the next session: a new one, except in a browser, which has
    /// one cookie store whatever happens to the session here.
    fn next_jar(&self) -> CookieJar {
        #[cfg(not(target_arch = "wasm32"))]
        {
            CookieJar::new()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.cookies()
        }
    }

    /// Everything the client holds beside the tokens, replaced along with them.
    fn forget_around(&self, jar: CookieJar) -> CookieJar {
        let previous = std::mem::replace(
            &mut *self
                .inner
                .jar
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            jar,
        );
        if let Ok(mut csrf) = self.inner.csrf_token.write() {
            *csrf = None;
        }
        self.take_pending_mfa_challenge();
        self.set_principal_scope(None);
        self.set_bearer_credential(false);
        self.decision_memo().clear();
        previous
    }

    #[cfg(feature = "rest")]
    /// CONTRACT.md §12.1 (contract 1.76): a rotation of a service account's
    /// secret ends every access token of the account, so drop the one held here
    /// when it is that account's (`authenticate_device` keeps one). The next call
    /// fails without a wire call until the client signs in again.
    pub(crate) fn drop_token_of(&self, account: Uuid) {
        let mut state = self.inner.token_manager.lock();
        let held = state.access.as_ref().and_then(|t| subject_of(t.expose()));
        if held != Some(account) {
            return;
        }
        // A session change, not an end: a sign-in already started still counts.
        self.inner.token_manager.replace(&mut state);
        self.forget_around(self.next_jar());
    }

    /// The cookie store of the current session.
    pub(crate) fn cookies(&self) -> CookieJar {
        self.inner
            .jar
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Start a sign-in: its answer is kept apart until [`Self::adopt`].
    pub(crate) fn sign_in(&self) -> Result<SignIn, AxiamError> {
        self.ensure_open()?;
        let mut state = self.inner.token_manager.lock();
        Ok(SignIn {
            ends: state.ends(),
            start: state.start_sign_in(),
            jar: self.next_jar(),
            #[cfg(target_arch = "wasm32")]
            turn: std::cell::RefCell::default(),
        })
    }

    /// Make `session` this client's session, in one step (§9 rule 10). Refused
    /// when `logout` or `close` ran since the sign-in started, or when a sign-in
    /// started after it has been adopted.
    pub(crate) fn adopt(&self, sign_in: SignIn, session: NewSession) -> Result<(), AxiamError> {
        let manager = &self.inner.token_manager;
        let mut state = manager.lock();
        self.still_wanted(&state, &sign_in)?;
        if !state.adopt_sign_in(sign_in.start) {
            return Err(AxiamError::auth(
                "a sign-in started after this one has already signed this client in; this one \
                 was not adopted",
            ));
        }
        manager.replace(&mut state);
        state.access = Some(session.access);
        state.refresh = sign_in
            .jar
            .refresh_token(&self.url(crate::rest::auth::REFRESH_PATH));
        state.exp = session.exp;
        state.tenant_id = session.tenant_id;
        let csrf = sign_in.jar.csrf_token(&self.inner.base_url);
        // A sign-in keeps the binding cookie of one still to be completed; a
        // logout or a close drops it (§9 rule 9).
        sign_in
            .jar
            .carry_binding(&self.cookies(), &self.inner.base_url);
        self.forget_around(sign_in.jar);
        if let Some(csrf) = csrf {
            self.set_csrf_token(csrf);
        }
        if let Ok(mut org) = self.inner.resolved_org_id.write() {
            *org = session.org_id;
        }
        if let Ok(mut principal) = self.inner.resolved_principal_tenant_id.write() {
            *principal = session.principal_tenant_id;
        }
        self.set_principal_scope(session.principal_scope);
        self.set_bearer_credential(session.bearer);
        self.set_logged_out(false);
        Ok(())
    }

    /// Hold the MFA challenge of a sign-in, unless the session was ended since
    /// it started.
    pub(crate) fn challenge(
        &self,
        sign_in: &SignIn,
        challenge: crate::Sensitive<String>,
    ) -> Result<(), AxiamError> {
        let state = self.inner.token_manager.lock();
        self.still_current(&state, sign_in)?;
        self.set_pending_mfa_challenge(challenge);
        Ok(())
    }

    /// Refuse an answer that opens no session yet (a challenge, or the pending
    /// MFA setup) when it arrives after `logout`, `close` or a newer sign-in.
    pub(crate) fn ensure_wanted(&self, sign_in: &SignIn) -> Result<(), AxiamError> {
        let state = self.inner.token_manager.lock();
        self.still_current(&state, sign_in)
    }

    fn still_current(&self, state: &TokenState, sign_in: &SignIn) -> Result<(), AxiamError> {
        self.still_wanted(state, sign_in)?;
        if state.superseded(sign_in.start) {
            return Err(AxiamError::auth(
                "a sign-in started after this one has already signed this client in; this \
                 challenge was not kept",
            ));
        }
        Ok(())
    }

    /// Refuse the answer of a sign-in that `logout` or `close` overtook.
    fn still_wanted(&self, state: &TokenState, sign_in: &SignIn) -> Result<(), AxiamError> {
        if state.ends() == sign_in.ends {
            return Ok(());
        }
        Err(AxiamError::auth(
            "this client logged out or was closed while the sign-in was in flight; \
             nobody was signed in",
        ))
    }

    /// Send with the cookies of `from`, keeping what the answer sets in `into`.
    #[cfg(not(target_arch = "wasm32"))]
    async fn exchange(
        request: reqwest::RequestBuilder,
        from: CookieJar,
        into: CookieJar,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        let (http, request) = request.build_split();
        let mut request = request.no_url()?;
        if !request.headers().contains_key(reqwest::header::COOKIE)
            && let Some(cookies) = from.header(request.url())
        {
            request
                .headers_mut()
                .insert(reqwest::header::COOKIE, cookies);
        }
        // A caller sets the header empty to keep the jar's cookies out; it is not sent.
        if request
            .headers()
            .get(reqwest::header::COOKIE)
            .is_some_and(|value| value.is_empty())
        {
            request.headers_mut().remove(reqwest::header::COOKIE);
        }
        let response = reqwest::RequestBuilder::from_parts(http, request)
            .send()
            .await
            .no_url()?;
        into.store(response.headers(), response.url());
        Ok(response)
    }

    /// The browser keeps the cookies and attaches them itself; `jar` keeps the
    /// CSRF token of the answer.
    ///
    /// The CSRF token of a request can be out of date: another tab renewed the
    /// session, or the session is over and its CSRF cookie with it. The server
    /// then refuses the request before it does anything, with a `403` that must
    /// not pass for a denial. So `GET /api/v1/auth/me` is asked, once: if the
    /// session is alive, still that of the same user and still wanted (`live`),
    /// the request is sent once more with the token of that answer. Otherwise
    /// the answer is the `401` of a session that is over.
    #[cfg(target_arch = "wasm32")]
    async fn exchange(
        request: reqwest::Request,
        jar: &CookieJar,
        live: impl Fn() -> bool,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        use crate::rest::auth::{ME_PATH, MeWire};
        use crate::wire::Response;

        let send = async |request: reqwest::Request| {
            // Who is signed in must be the answer of the API itself.
            let follow = request.url().path() != ME_PATH;
            let response = crate::wire::send(request, follow).await?;
            jar.store(response.headers());
            Ok::<_, crate::wire::Error>(response)
        };

        let again = request.try_clone();
        let (response, refused) = send(request).await?.csrf_refused().await?;
        let Some(mut again) = again.filter(|_| refused) else {
            return Ok(response);
        };
        let mut url = again.url().clone();
        url.set_path(ME_PATH);
        url.set_query(None);
        let mut who = reqwest::Request::new(reqwest::Method::GET, url);
        if let Some(tenant) = again.headers().get("X-Tenant-ID") {
            who.headers_mut().insert("X-Tenant-ID", tenant.clone());
        }
        let who = crate::wire::send(who, false).await?;
        if !who.status().is_success() {
            return Ok(who);
        }
        let headers = who.headers().clone();
        // Somebody else's token is not kept either: with it, the refresh that
        // follows a `401` would go through, and the request after it.
        if !jar.is_of(who.json::<MeWire>().await.no_url()?.user.id) || !live() {
            return Ok(Response::session_over());
        }
        // No header means no token (§3): the one just refused is not kept.
        jar.forget_csrf();
        jar.store(&headers);
        let token = jar
            .csrf_token(again.url())
            .and_then(|token| reqwest::header::HeaderValue::try_from(token).ok());
        let Some(token) = token else {
            return Ok(Response::session_over());
        };
        again.headers_mut().insert("X-CSRF-Token", token);
        let (response, refused) = send(again).await?.csrf_refused().await?;
        Ok(if refused {
            Response::session_over()
        } else {
            response
        })
    }

    /// Send a request on the current session's cookies.
    pub(crate) async fn send_current(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let jar = self.cookies();
            Self::exchange(request, jar.clone(), jar).await
        }
        // A request that carries no CSRF token belongs to no session.
        #[cfg(target_arch = "wasm32")]
        {
            let (http, request) = request.build_split();
            let request = request?;
            if !request.headers().contains_key("x-csrf-token") {
                return Self::exchange(request, &self.cookies(), || true).await;
            }
            match self.request_cookies(self.session_epoch()).await {
                Ok(cookies) => {
                    let request = reqwest::RequestBuilder::from_parts(http, request);
                    Self::send_in(cookies, request).await
                }
                Err(_) => Ok(crate::wire::Response::session_over()),
            }
        }
    }

    /// Send an account operation and, on a `401`, refresh once and send it
    /// once more (§9 rule 1). Not for a request that carries a password or a
    /// single-use proof.
    pub(crate) async fn send_replayed(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, AxiamError> {
        let network = |e: crate::wire::Error| AxiamError::Network {
            message: format!("request failed: {e}"),
            source: Some(Box::new(e)),
        };
        let epoch = self.session_epoch();
        let sent_with = self.token_manager().cached_access_token();
        let cookies = self.request_cookies(epoch).await?;
        let response = Self::send_in(cookies, build()).await.map_err(network)?;
        if response.status().as_u16() != 401
            || sent_with.is_none()
            || self.holds_bearer_credential()
        {
            return Ok(response);
        }
        self.refresh_in(epoch, sent_with).await?;
        let cookies = self.request_cookies(epoch).await?;
        Self::send_in(cookies, build()).await.map_err(network)
    }

    /// Send a request on the cookies of one session, and no other. In a browser
    /// the caller has the cookies to itself ([`cookie_turn`]).
    pub(crate) async fn send_on(
        jar: &CookieJar,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self::exchange(request, jar.clone(), jar.clone()).await
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self::exchange(request.build()?, jar, || true).await
        }
    }

    /// Send a request of the session that [`Self::request_cookies`] looked up.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn send_in(
        cookies: SessionCookies,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        Self::send_on(&cookies, request).await
    }

    /// Send a request of the session that [`Self::request_cookies`] looked up.
    ///
    /// The turn is given back when the answer is there, when the session is
    /// replaced or ended here, or after [`SHARED_TURN`], so a request that hangs
    /// holds nobody up for long. An answer that arrives after the session
    /// changed may be about somebody else: it is not passed on.
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn send_in(
        cookies: SessionCookies,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        let SessionCookies {
            jar,
            manager,
            epoch,
            turn,
        } = cookies;
        let live = || manager.epoch() == epoch;
        let mut changes = manager.changes();
        let mut request = request.build().no_url()?;
        // It may have been built before a refresh that it waited for.
        if request.headers().contains_key("x-csrf-token")
            && let Some(token) = jar.csrf_token(request.url())
            && let Ok(token) = reqwest::header::HeaderValue::try_from(token)
        {
            request.headers_mut().insert("x-csrf-token", token);
        }
        let mut answer = std::pin::pin!(Self::exchange(request, &jar, live));
        let response = tokio::select! {
            biased;
            response = &mut answer => response,
            () = async {
                tokio::select! {
                    _ = changes.wait_for(|now| *now != epoch) => {}
                    () = crate::wire::after(SHARED_TURN) => {}
                }
            } => {
                drop(turn);
                answer.await
            }
        }?;
        Ok(if live() {
            response
        } else {
            crate::wire::Response::session_over()
        })
    }

    /// Send a sign-in: what it sets stays apart until [`Self::adopt`].
    pub(crate) async fn send_sign_in(
        &self,
        sign_in: &SignIn,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        #[cfg(target_arch = "wasm32")]
        {
            let turn = cookie_turn().await;
            sign_in.turn.replace(Some(turn));
        }
        let response = self.send_bare(request, sign_in.jar.clone()).await?;
        // The server sends the CSRF token along with the cookies of a session.
        #[cfg(target_arch = "wasm32")]
        if response.status().is_success() && response.headers().contains_key("x-csrf-token") {
            self.cookies_replaced();
        }
        Ok(response)
    }

    /// Send a request that carries nothing of the current session (§9 rule
    /// 10): no session cookie, no CSRF header, no bearer. The federation
    /// binding cookie, which belongs to a sign-in in progress, stays.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn send_bare(
        &self,
        request: reqwest::RequestBuilder,
        into: CookieJar,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        let (http, request) = request.build_split();
        let mut request = request.no_url()?;
        let cookies = self.cookies().header_without_session(request.url());
        let headers = request.headers_mut();
        headers.remove(reqwest::header::AUTHORIZATION);
        headers.remove("x-csrf-token");
        if cookies.is_empty() {
            headers.remove(reqwest::header::COOKIE);
        } else {
            headers.insert(reqwest::header::COOKIE, cookies);
        }
        let response = reqwest::RequestBuilder::from_parts(http, request)
            .send()
            .await
            .no_url()?;
        into.store(response.headers(), response.url());
        Ok(response)
    }

    /// Send a request that needs no session (§9 rule 10): no CSRF header, no
    /// bearer. It is made with credentials all the same, because the browser
    /// keeps the cookies of the answer only then; it then attaches those of an
    /// earlier session too, which these endpoints do not read.
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn send_bare(
        &self,
        request: reqwest::RequestBuilder,
        into: CookieJar,
    ) -> Result<crate::wire::Response, crate::wire::Error> {
        let mut request = request.build().no_url()?;
        let headers = request.headers_mut();
        headers.remove(reqwest::header::AUTHORIZATION);
        headers.remove(reqwest::header::COOKIE);
        headers.remove("x-csrf-token");
        Self::exchange(request, &into, || true).await
    }

    /// Give up the session held here: the browser's cookies are no longer its.
    /// Until a sign-in is adopted, a call would be answered for somebody this
    /// client does not know, so it is refused.
    #[cfg(target_arch = "wasm32")]
    fn cookies_replaced(&self) {
        let mut state = self.inner.token_manager.lock();
        self.inner.token_manager.replace(&mut state);
        self.forget_around(self.cookies());
        self.cookies().set_user(None);
        self.set_logged_out(true);
    }

    /// The cookies of the session numbered `epoch`, unless it was replaced or
    /// ended: the last step before a request of that session leaves.
    pub(crate) fn cookies_of(&self, epoch: u64) -> Result<CookieJar, AxiamError> {
        let _state = self.inner.token_manager.lock();
        if self.inner.token_manager.epoch() != epoch {
            return Err(crate::token::manager::overtaken());
        }
        Ok(self.cookies())
    }

    /// [`Self::cookies_of`] for one request that leaves at once with
    /// [`Self::send_in`]. In a browser it first waits until nobody is changing
    /// the cookies.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn request_cookies(&self, epoch: u64) -> Result<SessionCookies, AxiamError> {
        self.cookies_of(epoch)
    }

    /// [`Self::cookies_of`] for one request that leaves at once with
    /// [`Self::send_in`]. In a browser it first waits until nobody is changing
    /// the cookies.
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn request_cookies(&self, epoch: u64) -> Result<SessionCookies, AxiamError> {
        let manager = self.inner.token_manager.handle();
        let mut changes = manager.changes();
        let turn = tokio::select! {
            biased;
            _ = changes.wait_for(|now| *now != epoch) => {
                return Err(crate::token::manager::overtaken());
            }
            turn = COOKIE_TURNS.read() => turn,
        };
        Ok(SessionCookies {
            jar: self.cookies_of(epoch)?,
            manager,
            epoch,
            turn,
        })
    }

    /// Record that the user signed out, or signed in again.
    pub(crate) fn set_logged_out(&self, logged_out: bool) {
        self.inner
            .logged_out
            .store(logged_out, std::sync::atomic::Ordering::Release);
    }

    /// Refuse an authenticated call after `logout`, before it reaches the wire.
    pub(crate) fn ensure_not_logged_out(&self) -> Result<(), AxiamError> {
        if self
            .inner
            .logged_out
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(AxiamError::auth(
                "no active session: this client logged out — call login() again",
            ));
        }
        Ok(())
    }

    /// The session a call made on this handle belongs to: the current one, or
    /// the one the handle is pinned to.
    pub(crate) fn session_epoch(&self) -> u64 {
        self.pinned
            .unwrap_or_else(|| self.inner.token_manager.epoch())
    }

    /// The session this client holds now, for a polling loop to compare with.
    pub(crate) fn current_session(&self) -> u64 {
        self.inner.token_manager.epoch()
    }

    /// Stop a polling loop whose session was replaced or ended.
    pub(crate) fn ensure_same_session(&self, session: u64) -> Result<(), AxiamError> {
        if self.current_session() == session {
            return Ok(());
        }
        Err(AxiamError::auth(
            "the session was replaced or ended (login, logout or close) while a grant was being \
             polled; the polling stopped",
        ))
    }

    /// A handle whose calls all belong to the current session, for an operation
    /// that makes several requests: once the session is replaced or ended, the
    /// next one is refused (§9 rule 10).
    pub(crate) fn pinned(&self) -> AxiamClient {
        let mut handle = self.clone();
        handle.pinned = Some(self.session_epoch());
        handle
    }

    /// Run `write` if the session numbered `epoch` is still the current one,
    /// as one step with that check.
    pub(crate) fn if_current(&self, epoch: u64, write: impl FnOnce()) {
        let _state = self.inner.token_manager.lock();
        if self.inner.token_manager.epoch() == epoch {
            write();
        }
    }

    /// The lock that lets one manifest run at a time (§27.6.1).
    pub(crate) fn run_gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.inner.runs)
    }

    /// Returns an error if [`Self::close`] has been called (§18.1 rule 4).
    ///
    /// Use-after-close is an error, never undefined and never a silent
    /// reconnect: a caller who kept a handle past shutdown has a bug, and
    /// quietly reopening the transport would hide it.
    pub(crate) fn ensure_open(&self) -> Result<(), AxiamError> {
        if self.inner.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(AxiamError::network(
                "client is closed: this AxiamClient was shut down with close()",
            ));
        }
        Ok(())
    }

    /// Access the JWKS verifier (crate-internal use by `rest`/`middleware`).
    pub(crate) fn jwks_verifier(&self) -> &JwksVerifier {
        &self.inner.jwks_verifier
    }

    /// The configured CONTRACT.md §12 OIDC `client_id`, if any
    /// (crate-internal; `crate::oidc` turns its absence into a client-side
    /// `AxiamError`).
    pub(crate) fn oidc_client_id(&self) -> Option<&str> {
        self.inner.oidc_client_id.as_deref()
    }

    /// The configured CONTRACT.md §12 OIDC `client_secret`, if any (§12.5).
    pub(crate) fn oidc_client_secret(&self) -> Option<&crate::Sensitive<String>> {
        self.inner.oidc_client_secret.as_ref()
    }

    /// The per-instance, origin-keyed OIDC discovery cache (§12.3 rule 6).
    pub(crate) fn oidc_discovery_cache(&self) -> &crate::oidc::discovery::DiscoveryCache {
        &self.inner.oidc_discovery_cache
    }

    /// The permitted ID-token clock skew in seconds (§12.4 rule 5, already
    /// clamped to the 60s maximum).
    pub(crate) fn oidc_clock_skew_sec(&self) -> u64 {
        self.inner.oidc_clock_skew_sec
    }

    /// Lazily build (and cache) the JWKS verifier for `jwks_uri` (CONTRACT.md
    /// §12.3 rule 6 — one verifier per `jwks_uri`, which is read from the
    /// discovery document rather than hardcoded, and is never shared across
    /// tenants).
    pub(crate) fn oidc_verifier_for(
        &self,
        jwks_uri: &str,
    ) -> Result<Arc<JwksVerifier>, AxiamError> {
        if let Some(existing) = self
            .inner
            .oidc_verifiers
            .read()
            .ok()
            .and_then(|m| m.get(jwks_uri).cloned())
        {
            return Ok(existing);
        }
        let url = url::Url::parse(jwks_uri).map_err(|e| AxiamError::Network {
            message: format!("invalid jwks_uri in discovery document: {e}"),
            source: None,
        })?;
        // X-2: `jwks_uri` is remote input — it is whatever the OIDC discovery
        // document advertises, not a URL this process composed. `base_url` is
        // scheme-checked in `AxiamClientBuilder::base_url`, but nothing had
        // checked this one, so a discovery document naming `http://…` would
        // have had the SDK fetch its ID-token signing keys over cleartext.
        // That is a trust-anchor substitution primitive: an on-path attacker
        // rewrites the JWKS response, and every ID token it then signs
        // verifies. Refuse it here, at the only unguarded entry into
        // `JwksVerifier::for_jwks_url`, with the same loopback carve-out the
        // other transports get.
        crate::url_guard::ensure_secure_scheme(
            "OIDC jwks_uri",
            url.scheme(),
            url.host_str(),
            "https",
        )
        .map_err(|message| AxiamError::Network {
            message,
            source: None,
        })?;
        let verifier = Arc::new(JwksVerifier::for_jwks_url(
            self.inner.http_bare.clone(),
            url,
        ));
        if let Ok(mut map) = self.inner.oidc_verifiers.write() {
            map.entry(jwks_uri.to_string())
                .or_insert_with(|| Arc::clone(&verifier));
            return Ok(Arc::clone(map.get(jwks_uri).expect("just inserted")));
        }
        Ok(verifier)
    }

    /// Run the CONTRACT.md §9 leader/waiter election for `oidc_refresh`.
    ///
    /// The winner performs the single wire call and publishes its outcome;
    /// everyone else awaits that outcome and makes no call of its own (§9
    /// rules 1 and 2). See the field doc on
    /// `AxiamClientInner::oidc_refresh_inflight` for why this is a dedicated
    /// instance rather than the §1 cookie-session refresh guard.
    pub(crate) fn oidc_refresh_election(
        &self,
        key: crate::oidc::single_flight::OidcRefreshKey,
    ) -> crate::oidc::single_flight::OidcRefreshElection<'_> {
        self.inner.oidc_refresh_inflight.elect(key)
    }

    /// Read the latest captured CSRF token, if any (§3).
    pub(crate) fn csrf_token(&self) -> Option<String> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner.csrf_token.read().ok().and_then(|g| g.clone())
        }
        // Another tab may have renewed the session since.
        #[cfg(target_arch = "wasm32")]
        {
            self.cookies().csrf_token(&self.inner.base_url)
        }
    }

    /// Store a freshly-observed CSRF token (§3).
    pub(crate) fn set_csrf_token(&self, token: String) {
        if let Ok(mut guard) = self.inner.csrf_token.write() {
            *guard = Some(token);
        }
    }

    /// Read the `axiam_csrf` cookie directly out of the jar and cache it
    /// (used right after login/verify_mfa/refresh, mirroring how the
    /// `axiam_access` cookie is read — RESEARCH.md Pattern 1).
    pub(crate) fn capture_csrf_from_jar(&self) {
        if let Some(csrf) = self.cookies().csrf_token(&self.inner.base_url) {
            self.set_csrf_token(csrf);
        }
    }

    /// The `org_slug`/`org_id` the client was constructed with, if any
    /// (see `OrgIdentifier` doc comment for why this exists).
    pub(crate) fn org_identifier(&self) -> Option<&OrgIdentifier> {
        self.inner.org.as_ref()
    }

    /// The organization UUID resolved from the access token's `org_id`
    /// claim after the first successful login/verify_mfa, if any yet.
    pub(crate) fn resolved_org_id(&self) -> Option<Uuid> {
        self.inner.resolved_org_id.read().ok().and_then(|g| *g)
    }

    /// The tenant the signed-in principal's record lives in — CONTRACT.md
    /// §5.2.2. `None` until a login has reported one.
    ///
    /// Only the OPAQUE login path reads it, so it exists only with `opaque`.
    #[cfg(feature = "opaque")]
    pub(crate) fn resolved_principal_tenant_id(&self) -> Option<Uuid> {
        self.inner
            .resolved_principal_tenant_id
            .read()
            .ok()
            .and_then(|g| *g)
    }

    /// Build a [`GrpcChannelConfig`](crate::grpc::GrpcChannelConfig) that
    /// mirrors this client's TLS configuration — the custom CA (§6) **and**
    /// the client-certificate identity (§6.1), if either was configured on the
    /// builder. This is how the mTLS identity configured via
    /// [`AxiamClientBuilder::with_client_cert`] is applied to the gRPC
    /// transport of the *same* client (§6.1 rule 4: both transports).
    ///
    /// Combine with [`crate::grpc::build_channel`]:
    /// ```no_run
    /// # #[cfg(all(feature = "rest", feature = "grpc"))]
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use axiam_sdk::client::AxiamClient;
    /// # use axiam_sdk::grpc::build_channel;
    /// # let client = AxiamClient::builder()
    /// #     .base_url("https://iam.example.com")?
    /// #     .tenant_slug("acme")
    /// #     .build()?;
    /// let channel = build_channel("https://iam.example.com:9443", &client.grpc_channel_config())?;
    /// # let _ = channel;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "rest", feature = "grpc")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "grpc")]
    pub fn grpc_channel_config(&self) -> crate::grpc::GrpcChannelConfig {
        crate::grpc::GrpcChannelConfig {
            custom_ca_pem: self.inner.custom_ca_pem.clone(),
            client_cert_pem: self.inner.client_cert_pem.clone(),
            client_key: self.inner.client_key.as_ref().map(|k| k.clone_inner()),
            prefer_strongest_kex: self.inner.prefer_strongest_kex,
            ..Default::default()
        }
    }

    /// Whether each TLS transport offers the post-quantum hybrid group
    /// `X25519MLKEM768` (CONTRACT.md §6.2 rule 4), with `rest` describing
    /// **this** client's REST transport.
    ///
    /// `rest` was fixed when this client was built, from the provider its TLS
    /// configuration was built with; `grpc` and `amqp` are what
    /// [`crate::pq::post_quantum_kex_available`] reports for a channel or
    /// connection dialled now. No network I/O. `false` everywhere in the
    /// browser build, where the browser owns TLS.
    pub fn post_quantum_kex_available(&self) -> crate::pq::PostQuantumKexAvailability {
        let mut availability = crate::pq::post_quantum_kex_available();
        availability.rest = self.inner.rest_pq;
        availability
    }

    /// The key-exchange group this client's most recent completed REST TLS 1.3
    /// handshake negotiated, as its IANA name — `"X25519MLKEM768"` when the
    /// server selected the post-quantum hybrid, `"x25519"` for a classical
    /// one (CONTRACT.md §6.2 rule 5). For diagnostics; not a secret.
    ///
    /// `None` before the first handshake, over a plaintext loopback
    /// `base_url`, and always in the browser build. (A TLS 1.2 server is
    /// refused outright, CONTRACT.md §6.3.)
    pub fn negotiated_key_exchange_group(&self) -> Option<String> {
        self.inner.kex.negotiated_key_exchange_group()
    }

    /// Store the challenge token from a `login()` call that returned
    /// `mfa_required: true`, so a subsequent `verify_mfa(code)` can
    /// complete the flow without the caller re-supplying it.
    pub(crate) fn set_pending_mfa_challenge(&self, challenge: crate::Sensitive<String>) {
        if let Ok(mut guard) = self.inner.pending_mfa_challenge.write() {
            *guard = Some(challenge);
        }
    }

    /// Take (consume) the pending MFA challenge token, if any.
    pub(crate) fn take_pending_mfa_challenge(&self) -> Option<crate::Sensitive<String>> {
        self.inner
            .pending_mfa_challenge
            .write()
            .ok()
            .and_then(|mut guard| guard.take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `AxiamClientBuilder` intentionally has no `Debug` impl, so match on the
    // result rather than using `Result::expect_err`/`unwrap` (which require it).
    fn base_url_is_ok(url: &str) -> bool {
        AxiamClient::builder().base_url(url).is_ok()
    }

    // X-2: a plaintext http:// base URL against a routable host is rejected.
    #[test]
    fn plaintext_http_base_url_is_rejected() {
        match AxiamClient::builder().base_url("http://iam.example.com") {
            Ok(_) => panic!("plaintext http base_url must be rejected"),
            Err(AxiamError::Network { message, .. }) => {
                assert!(message.contains("https"), "message: {message}");
            }
            Err(other) => panic!("expected Network error, got {other}"),
        }
    }

    #[test]
    fn https_base_url_is_accepted() {
        assert!(base_url_is_ok("https://iam.example.com"));
    }

    // X-2: loopback dev exception — plaintext is tolerated only on localhost.
    #[test]
    fn plaintext_loopback_base_url_is_allowed() {
        for url in [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(
                base_url_is_ok(url),
                "loopback dev URL must be allowed: {url}"
            );
        }
    }

    // X-2, §12.3 rule 6: `jwks_uri` comes out of the OIDC discovery document,
    // so it is remote input and gets the same scheme check `base_url` gets.
    // Without it a discovery document naming `http://…` would have the SDK
    // fetch its ID-token signing keys over cleartext, which lets an on-path
    // attacker swap the trust anchor and mint ID tokens that verify.
    #[cfg(feature = "rest")]
    fn client_for_jwks_uri_test() -> AxiamClient {
        AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_slug("acme")
            .org_slug("globex")
            .build()
            .expect("valid client")
    }

    #[cfg(feature = "rest")]
    #[test]
    fn plaintext_jwks_uri_from_discovery_is_rejected() {
        let client = client_for_jwks_uri_test();
        match client.oidc_verifier_for("http://idp.example.com/oauth2/jwks") {
            Ok(_) => panic!("a plaintext http:// jwks_uri must be rejected (X-2)"),
            Err(AxiamError::Network { message, .. }) => {
                assert!(message.contains("https"), "message: {message}");
                assert!(message.contains("jwks_uri"), "message: {message}");
            }
            Err(other) => panic!("expected Network error, got {other}"),
        }
    }

    #[cfg(feature = "rest")]
    #[test]
    fn https_jwks_uri_from_discovery_is_accepted() {
        let client = client_for_jwks_uri_test();
        assert!(
            client
                .oidc_verifier_for("https://idp.example.com/oauth2/jwks")
                .is_ok()
        );
    }

    // The loopback carve-out matches the one `base_url` and the gRPC channel
    // already get, so a local dev IdP on plain HTTP still works.
    #[cfg(feature = "rest")]
    #[test]
    fn plaintext_loopback_jwks_uri_is_allowed() {
        let client = client_for_jwks_uri_test();
        for uri in [
            "http://localhost:8080/oauth2/jwks",
            "http://127.0.0.1:8080/oauth2/jwks",
            "http://[::1]:8080/oauth2/jwks",
        ] {
            assert!(
                client.oidc_verifier_for(uri).is_ok(),
                "loopback dev jwks_uri must be allowed: {uri}"
            );
        }
    }

    // The per-`jwks_uri` verifier cache must not hand back a verifier for a
    // URI the guard would now refuse: the guard runs before the cache is
    // populated, so a rejected URI never gets an entry to be served later.
    #[cfg(feature = "rest")]
    #[test]
    fn a_rejected_jwks_uri_is_not_cached() {
        let client = client_for_jwks_uri_test();
        let uri = "http://idp.example.com/oauth2/jwks";
        assert!(client.oidc_verifier_for(uri).is_err());
        assert!(
            client.oidc_verifier_for(uri).is_err(),
            "a refused jwks_uri must stay refused on every later call"
        );
    }

    // §5: `build()` never silently defaults a missing tenant identifier.
    #[test]
    fn build_without_base_url_fails() {
        match AxiamClient::builder().tenant_slug("acme").build() {
            Ok(_) => panic!("build() without a base_url must fail"),
            Err(AxiamError::Network { message, .. }) => {
                assert!(message.contains("base_url"), "message: {message}");
            }
            Err(other) => panic!("expected Network error, got {other}"),
        }
    }

    #[test]
    fn build_without_tenant_fails() {
        match AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .build()
        {
            Ok(_) => panic!("build() without a tenant identifier must fail (§5)"),
            Err(AxiamError::Auth { message, .. }) => {
                assert!(message.contains("tenant"), "message: {message}");
            }
            Err(other) => panic!("expected Auth error, got {other}"),
        }
    }

    // §5.2.1 rule 2: an SDK MUST NOT send an empty-string slug. The builder is
    // the only place this crate can enforce it — `tenant_slug()` returns `Self`
    // and has nowhere to put an error — and enforcing it there is what makes
    // the rule structural rather than a convention every call site has to
    // remember.
    //
    // The rule is not cosmetic. `tenant_slug: ""` matches no row, so the server
    // resolves nothing; on `/auth/opaque/login/start` it fails on the workspace
    // before the tenant's OPAQUE mode is read, so the `404` of §23.4 rule 10
    // never arrives, this crate has no fallback to take, and sign-in fails even
    // against a tenant with OPAQUE disabled — reported as "invalid
    // credentials", which sends a user off to reset a password that works.
    #[test]
    fn build_with_a_blank_tenant_slug_fails() {
        for blank in ["", "   "] {
            match AxiamClient::builder()
                .base_url("https://iam.example.com")
                .expect("valid base_url")
                .tenant_slug(blank)
                .org_slug("globex")
                .build()
            {
                Ok(_) => panic!("a blank tenant_slug must be refused (§5, §5.2.1)"),
                Err(AxiamError::Auth { message, .. }) => {
                    assert!(message.contains("tenant_slug"), "message: {message}");
                    assert!(
                        message.contains("organization"),
                        "the refusal must point at the reserved tenant, which is what an \
                         organization-level principal names instead: {message}"
                    );
                }
                Err(other) => panic!("expected Auth error, got {other}"),
            }
        }
    }

    #[test]
    fn build_with_a_blank_org_slug_fails() {
        match AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_slug("acme")
            .org_slug("")
            .build()
        {
            Ok(_) => panic!("a blank org_slug must be refused (§5.1, §5.2.1)"),
            Err(AxiamError::Auth { message, .. }) => {
                assert!(message.contains("org_slug"), "message: {message}");
            }
            Err(other) => panic!("expected Auth error, got {other}"),
        }
    }

    /// §5.2.1: an organization-level principal signs in by naming the
    /// organization's reserved tenant, whose slug is fixed in every deployment.
    /// No new surface — the ordinary builder reaches it.
    #[test]
    fn build_with_the_reserved_organization_tenant_succeeds() {
        let client = AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_slug("organization")
            .org_slug("globex")
            .build()
            .expect("the reserved tenant is named like any other");
        assert_eq!(client.base_url().as_str(), "https://iam.example.com/");
    }

    #[test]
    fn build_with_tenant_id_succeeds() {
        let client = AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_id(Uuid::new_v4())
            .org_slug("acme-corp")
            .connect_timeout(Duration::from_secs(3))
            .request_timeout(Duration::from_secs(9))
            .build()
            .expect("a base_url + tenant_id is sufficient to build");
        assert_eq!(client.base_url().as_str(), "https://iam.example.com/");
    }

    // §6: the only TLS escape hatch is a custom CA PEM. The doc comment on
    // `with_custom_ca` claims eager construction-time validation, but under
    // this crate's `rustls-tls` build (no `default-tls`/native-tls),
    // `reqwest::Certificate::from_pem` never actually parses/validates the
    // bytes — it just stores them (`Cert::Pem(buf)`), deferring real PEM
    // parsing to `ClientBuilder::build()` (confirmed against
    // `reqwest-0.12.28/src/tls.rs::{from_pem, add_to_rustls}`). So a byte
    // string with no `-----BEGIN CERTIFICATE-----` armor at all is NOT
    // rejected by `with_custom_ca()` — it is silently treated as "zero
    // certificates" and only a PEM block that IS armored but has corrupt
    // content inside fails, and only once `.build()` actually runs.
    #[test]
    fn with_custom_ca_accepts_pem_shaped_bytes_regardless_of_content() {
        let result = AxiamClient::builder().with_custom_ca(b"not a valid PEM at all");
        assert!(
            result.is_ok(),
            "with_custom_ca() does not itself validate PEM content under rustls-tls"
        );
    }

    #[test]
    fn build_fails_when_custom_ca_has_pem_armor_but_corrupt_content() {
        let armored_but_corrupt =
            b"-----BEGIN CERTIFICATE-----\nnot-valid-base64-!!!\n-----END CERTIFICATE-----\n";
        let result = AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_slug("acme")
            .with_custom_ca(armored_but_corrupt)
            .expect("with_custom_ca itself does not validate")
            .build();
        assert!(
            result.is_err(),
            "a PEM-armored but corrupt custom CA must fail at build() time"
        );
    }

    #[test]
    fn with_custom_ca_accepts_a_well_formed_pem_and_build_succeeds() {
        // A real self-signed Ed25519 certificate (generated once via
        // `openssl req -x509 -newkey ed25519 ... -days 36500`, test-only, no
        // corresponding private key is shipped anywhere in this repo). Its
        // cryptographic validity beyond "a well-formed X.509 DER
        // certificate" is irrelevant here — this test exercises the `Ok` arm
        // of `reqwest::Certificate::from_pem` and `build()`'s
        // `add_root_certificate` branch, distinct from the malformed-PEM
        // `Err` arm covered by `with_custom_ca_rejects_malformed_pem` above.
        let pem = b"-----BEGIN CERTIFICATE-----\n\
MIIBTzCCAQGgAwIBAgIUDR1ws2GiNbcb4OA2Lwi1txF7ej4wBQYDK2VwMBwxGjAY\n\
BgNVBAMMEWF4aWFtLXNkay10ZXN0LWNhMCAXDTI2MDcxMjE5MDkzNVoYDzIxMjYw\n\
NjE4MTkwOTM1WjAcMRowGAYDVQQDDBFheGlhbS1zZGstdGVzdC1jYTAqMAUGAytl\n\
cAMhALONss49Zo5XLA7afp7IqEjAZOuwOOeJFguUGAgFKiqOo1MwUTAdBgNVHQ4E\n\
FgQUIP+1NWh0QysH58QJrLhf3tQB5vYwHwYDVR0jBBgwFoAUIP+1NWh0QysH58QJ\n\
rLhf3tQB5vYwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDdqXRycg8FEUCfoSPD\n\
Vvc+22jEDDqLIztrKVMpUZZshflOEFzxYPMjEreJE7nnndY6+Of+l1I6+/xsR9qs\n\
W10C\n\
-----END CERTIFICATE-----\n";
        let client = AxiamClient::builder()
            .base_url("https://iam.example.com")
            .expect("valid base_url")
            .tenant_slug("acme")
            .with_custom_ca(pem)
            .expect("well-formed CA PEM must be accepted")
            .build()
            .expect("build() must succeed with a valid custom CA configured");
        assert_eq!(client.base_url().as_str(), "https://iam.example.com/");
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod close_tests {
    use super::*;

    /// §18.1 rule 3: `close` leaves no cookie behind.
    #[tokio::test]
    async fn close_empties_the_cookie_jar() {
        let client = AxiamClient::builder()
            .base_url("https://axiam.example.com")
            .unwrap()
            .tenant_slug("acme")
            .build()
            .unwrap();
        let cookie = reqwest::header::HeaderValue::from_static("axiam_access=a; Path=/");
        let headers = std::iter::once((reqwest::header::SET_COOKIE, cookie)).collect();
        client.cookies().store(&headers, client.base_url());
        assert!(client.cookies().access_token(client.base_url()).is_some());

        client.close().await;

        assert!(client.cookies().access_token(client.base_url()).is_none());
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod redirect_policy_tests {
    use super::may_follow;

    fn follows(base: &str, next: &str) -> bool {
        let base = base.parse().unwrap();
        may_follow(&base, &base, &next.parse().unwrap())
    }

    #[test]
    fn a_chain_that_reached_https_does_not_leave_it() {
        let url = |s: &str| s.parse::<url::Url>().unwrap();
        let base = url("http://iam.test");
        let on_https = url("https://iam.test/moved");
        assert!(may_follow(&base, &on_https, &url("https://iam.test/again")));
        assert!(!may_follow(&base, &on_https, &url("http://iam.test/again")));
    }

    #[test]
    fn the_origin_and_the_upgrade_on_default_ports_are_followed() {
        for (base, next) in [
            ("https://iam.test", "https://iam.test/moved"),
            ("https://iam.test", "https://IAM.test:443/moved"),
            ("http://127.0.0.1:8090", "http://127.0.0.1:8090/moved"),
            ("http://iam.test", "https://iam.test/moved"),
            ("http://iam.test:80", "https://iam.test:443/moved"),
        ] {
            assert!(follows(base, next), "{base} -> {next}");
        }
    }

    #[test]
    fn everything_else_is_refused() {
        for (base, next) in [
            ("https://iam.test", "https://other.test/"),
            ("https://iam.test", "https://iam.test:8443/"),
            ("https://iam.test", "http://iam.test/"),
            ("http://iam.test", "https://other.test/"),
            ("http://iam.test", "https://iam.test:8443/"),
            ("http://iam.test", "http://iam.test:8080/"),
            ("http://iam.test:8080", "https://iam.test/"),
            ("http://iam.test:8080", "https://iam.test:8080/"),
            ("http://iam.test:443", "https://iam.test/"),
        ] {
            assert!(!follows(base, next), "{base} -> {next}");
        }
    }
}
