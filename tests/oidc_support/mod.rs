//! Shared fixtures for the CONTRACT.md §12 OIDC/SSO integration tests
//! (`tests/oidc_*_test.rs`). Included via `#[path] mod oidc_support;` from
//! each test file — not a `tests/*.rs` file itself, so cargo does not treat
//! it as its own test binary.
//!
//! Mirrors the fixed-Ed25519-keypair JWT pattern already used by
//! `tests/jwks_fetch_and_refetch_test.rs` / `tests/rest_auth_lifecycle_test.rs`,
//! extended to mint several *distinct* deterministic test keys (needed for
//! "published"/"rogue"/"impostor" kid scenarios) via `ed25519-dalek`
//! (already a transitive dependency, promoted to a named `[dev-dependencies]`
//! entry — see `Cargo.toml`).

#![allow(dead_code)]

use axiam_sdk::client::AxiamClient;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// PKCS#8 DER prefix for a raw 32-byte Ed25519 seed (matches the existing
/// `ED25519_PKCS8_DER_PREFIX` pattern in the pre-existing JWKS tests).
const ED25519_PKCS8_DER_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub const ISSUER: &str = "https://iam.example.com";
pub const CLIENT_ID: &str = "axiam-rp";
pub const CLIENT_SECRET: &str = "rp-secret-value";
pub const REDIRECT_URI: &str = "https://app.example.com/auth/callback";

pub fn tenant_id() -> Uuid {
    Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap()
}

pub fn org_id() -> Uuid {
    Uuid::parse_str("66666666-7777-8888-9999-aaaaaaaaaaaa").unwrap()
}

/// A deterministic (test-only — never used for anything security-sensitive)
/// Ed25519 signing key plus the JWK it publishes.
pub struct SigningKeyFixture {
    pub kid: String,
    seed: [u8; 32],
    pub x_b64: String,
}

/// Derive a distinct, deterministic Ed25519 key for `kid` (SHA-256 of the
/// name as the seed — reproducible across test runs, not a real secret).
pub fn generate_signing_key(kid: &str) -> SigningKeyFixture {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&Sha256::digest(kid.as_bytes()));
    let signing_key = SigningKey::from_bytes(&seed);
    let x_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    SigningKeyFixture {
        kid: kid.to_string(),
        seed,
        x_b64,
    }
}

fn encoding_key(fixture: &SigningKeyFixture) -> EncodingKey {
    let mut der = ED25519_PKCS8_DER_PREFIX.to_vec();
    der.extend_from_slice(&fixture.seed);
    EncodingKey::from_ed_der(&der)
}

/// An access token (`typ: at+jwt`, §10.1 rule 10) of `tenant`, signed by `key`.
pub fn sign_guard_token(key: &SigningKeyFixture, tenant: Uuid) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(key.kid.clone());
    header.typ = Some("at+jwt".to_string());
    let claims = json!({
        "sub": Uuid::new_v4(), "tenant_id": tenant, "org_id": org_id(), "iss": ISSUER,
        "iat": 0, "exp": 9_999_999_999i64, "jti": Uuid::new_v4(),
    });
    jsonwebtoken::encode(&header, &claims, &encoding_key(key)).expect("sign access token")
}

/// Build a `JwksDocument` body publishing the given keys.
pub fn jwks_body(keys: &[&SigningKeyFixture]) -> Value {
    json!({
        "keys": keys
            .iter()
            .map(|k| json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": k.kid,
                "alg": "EdDSA",
                "x": k.x_b64,
            }))
            .collect::<Vec<_>>()
    })
}

/// Claim/header knobs for [`sign_id_token`] — each maps to one §12.4 rule.
#[derive(Default)]
pub struct IdTokenOptions<'a> {
    pub issuer: Option<&'a str>,
    /// A string or array JSON value for `aud`. Defaults to [`CLIENT_ID`].
    pub audience: Option<Value>,
    pub azp: Option<&'a str>,
    /// `Some(Some(n))` sets `nonce: n`; `Some(None)` omits the claim
    /// entirely; `None` (the default) uses `"test-nonce"`.
    pub nonce: Option<Option<&'a str>>,
    pub subject: Option<&'a str>,
    pub expires_in_sec: Option<i64>,
    pub issued_at_sec: Option<i64>,
    pub not_before_sec: Option<i64>,
    /// `kid` written into the header — defaults to the signing key's own.
    pub kid_override: Option<&'a str>,
    /// When `true`, the header carries NO `kid` at all (§12.4 rule 2 "a
    /// token with no kid ... MUST be rejected"). Overrides `kid_override`.
    pub omit_kid: bool,
    pub extra_claims: Vec<(String, Value)>,
}

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

/// Sign an ID token with the given (possibly deliberately wrong) claims.
pub fn sign_id_token(key: &SigningKeyFixture, opts: IdTokenOptions<'_>) -> String {
    let now = now_sec();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = if opts.omit_kid {
        None
    } else {
        Some(opts.kid_override.unwrap_or(&key.kid).to_string())
    };

    let mut claims = serde_json::Map::new();
    claims.insert("iss".into(), json!(opts.issuer.unwrap_or(ISSUER)));
    claims.insert("sub".into(), json!(opts.subject.unwrap_or("user-1")));
    claims.insert(
        "aud".into(),
        opts.audience.unwrap_or_else(|| json!(CLIENT_ID)),
    );
    claims.insert(
        "exp".into(),
        json!(now + opts.expires_in_sec.unwrap_or(3600)),
    );
    claims.insert("iat".into(), json!(opts.issued_at_sec.unwrap_or(now)));
    if let Some(nbf) = opts.not_before_sec {
        claims.insert("nbf".into(), json!(nbf));
    }
    match opts.nonce {
        Some(Some(n)) => {
            claims.insert("nonce".into(), json!(n));
        }
        Some(None) => {}
        None => {
            claims.insert("nonce".into(), json!("test-nonce"));
        }
    }
    if let Some(azp) = opts.azp {
        claims.insert("azp".into(), json!(azp));
    }
    for (k, v) in opts.extra_claims {
        claims.insert(k, v);
    }

    jsonwebtoken::encode(&header, &Value::Object(claims), &encoding_key(key))
        .expect("sign id token")
}

/// Sign a §1/§4 **session** access token — the JWT AXIAM puts in the
/// `axiam_access` cookie, whose claim shape (`sub`/`tenant_id`/`org_id`/`exp`/
/// `jti`) is what `absorb_session_cookies` decodes after a `login()` or a
/// `sso_complete()`. Distinct from [`sign_id_token`], which mints an OIDC ID
/// token.
pub fn sign_session_access_token(
    key: &SigningKeyFixture,
    tenant: Uuid,
    org: Uuid,
    session_id: Uuid,
) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(key.kid.clone());
    let claims = json!({
        "sub": Uuid::new_v4().to_string(),
        "tenant_id": tenant.to_string(),
        "org_id": org.to_string(),
        "iss": ISSUER,
        "iat": 0,
        "exp": 9_999_999_999i64,
        "jti": session_id.to_string(),
    });
    jsonwebtoken::encode(&header, &claims, &encoding_key(key)).expect("sign session access token")
}

/// `Set-Cookie` headers for a §4 session: the httpOnly access/refresh pair
/// plus the readable `axiam_csrf` value (§3).
pub fn session_cookie_headers(access_token: &str, refresh_token: &str, csrf: &str) -> Vec<String> {
    vec![
        format!("axiam_access={access_token}; Path=/; HttpOnly"),
        format!("axiam_refresh={refresh_token}; Path=/; HttpOnly"),
        format!("axiam_csrf={csrf}; Path=/"),
    ]
}

/// Build an unsigned `alg: none` JWT — the §12.4 rule 1 "must be rejected
/// outright" case.
pub fn unsigned_id_token(claims: Value) -> String {
    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("serialize"))
    }
    format!(
        "{}.{}.",
        b64(&json!({"alg": "none", "kid": "any"})),
        b64(&claims)
    )
}

/// A discovery document pointing every endpoint at the mocked origin.
pub fn discovery_document(base_url: &str) -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{base_url}/oauth2/authorize"),
        "token_endpoint": format!("{base_url}/oauth2/token"),
        "userinfo_endpoint": format!("{base_url}/oauth2/userinfo"),
        "jwks_uri": format!("{base_url}/oauth2/jwks"),
        "revocation_endpoint": format!("{base_url}/oauth2/revoke"),
        "introspection_endpoint": format!("{base_url}/oauth2/introspect"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce"],
        "grant_types_supported": [
            "authorization_code", "client_credentials", "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ],
        "device_authorization_endpoint": format!("{base_url}/oauth2/device_authorization"),
        "pushed_authorization_request_endpoint": format!("{base_url}/oauth2/par"),
        "backchannel_authentication_endpoint": format!("{base_url}/oauth2/bc-authorize"),
        "end_session_endpoint": format!("{base_url}/oauth2/end_session"),
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
    })
}

/// The discovery document a **tenant-scoped** AXIAM serves (contract 1.42).
///
/// Since the first OIDF conformance run, every endpoint that authenticates a
/// client — token, revocation, introspection, device authorization, PAR — plus
/// `authorization_endpoint` and `end_session_endpoint` are published already
/// carrying `?tenant_id=<uuid>`, whenever the discovery request named a tenant
/// or the deployment configures a default one. `userinfo_endpoint` and
/// `jwks_uri` are bare on purpose: one resolves the tenant from its bearer
/// token, the other is deployment-wide.
///
/// `token_endpoint` additionally carries an unrelated parameter, because
/// RFC 6749 §3.2 requires a client adding parameters of its own to retain the
/// endpoint's existing query component — not merely the part it recognises.
pub fn tenant_scoped_discovery_document(base_url: &str, tenant: Uuid) -> Value {
    let mut doc = discovery_document(base_url);
    let map = doc
        .as_object_mut()
        .expect("discovery document is an object");
    for endpoint in [
        "authorization_endpoint",
        "token_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
        "device_authorization_endpoint",
        "pushed_authorization_request_endpoint",
        "end_session_endpoint",
    ] {
        let bare = map[endpoint].as_str().expect("endpoint is a string");
        map[endpoint] = json!(format!("{bare}?tenant_id={tenant}"));
    }
    let token = map["token_endpoint"].as_str().expect("token endpoint");
    map["token_endpoint"] = json!(format!("{token}&deployment=eu-west"));
    doc
}

/// The seven RFC 8705 §5 aliases, every one on `mtls_base_url` (CONTRACT.md
/// §21.3 rule 2, contract 1.40; the seventh, CIBA's, contract 1.58).
pub fn mtls_endpoint_aliases(mtls_base_url: &str) -> Value {
    json!({
        "token_endpoint": format!("{mtls_base_url}/oauth2/token"),
        "userinfo_endpoint": format!("{mtls_base_url}/oauth2/userinfo"),
        "revocation_endpoint": format!("{mtls_base_url}/oauth2/revoke"),
        "introspection_endpoint": format!("{mtls_base_url}/oauth2/introspect"),
        "device_authorization_endpoint": format!("{mtls_base_url}/oauth2/device_authorization"),
        "pushed_authorization_request_endpoint": format!("{mtls_base_url}/oauth2/par"),
        "backchannel_authentication_endpoint": format!("{mtls_base_url}/oauth2/bc-authorize"),
    })
}

/// The standard discovery document plus an `mtls_endpoint_aliases` object
/// pointing at a *second* origin — the shape a deployment that terminates
/// mutual TLS on its own host publishes.
pub fn discovery_document_with_aliases(base_url: &str, mtls_base_url: &str) -> Value {
    let mut doc = discovery_document(base_url);
    doc.as_object_mut().expect("discovery is an object").insert(
        "mtls_endpoint_aliases".into(),
        mtls_endpoint_aliases(mtls_base_url),
    );
    doc
}

/// Generate a throwaway self-signed certificate + PKCS#8 key PEM pair, for use
/// as a §6.1 client identity. Minted fresh in-process; nothing is committed.
pub fn generate_client_identity() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["axiam-sdk-test-client".to_string()])
        .expect("rcgen must generate a self-signed cert");
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

/// [`build_client`], plus a §6.1 mTLS client identity — so every request this
/// client makes presents a certificate, and CONTRACT.md §21.3 rule 2 applies.
pub fn build_mtls_client(base_url: &str, with_client_secret: bool) -> AxiamClient {
    let (cert_pem, key_pem) = generate_client_identity();
    let mut builder = AxiamClient::builder()
        .base_url(base_url)
        .expect("valid base url")
        .tenant_id(tenant_id())
        .org_id(org_id())
        .oidc_client_id(CLIENT_ID)
        .with_client_cert(cert_pem.as_bytes(), key_pem.as_bytes())
        .expect("a freshly-minted rcgen identity is valid PEM");
    if with_client_secret {
        builder = builder.oidc_client_secret(CLIENT_SECRET);
    }
    builder.build().expect("client builds")
}

/// A discovery document with the §14/§12.7 endpoints deliberately absent —
/// the shape an older AXIAM, or a third-party OP without those features,
/// publishes. Used to assert the SDK errors rather than concatenating a URL
/// onto the issuer (§12.7.2 rule 1).
pub fn discovery_document_without_optional_endpoints(base_url: &str) -> Value {
    let mut doc = discovery_document(base_url);
    let obj = doc.as_object_mut().expect("discovery is an object");
    obj.remove("device_authorization_endpoint");
    obj.remove("end_session_endpoint");
    obj.remove("pushed_authorization_request_endpoint");
    doc
}

/// Options for [`sign_logout_token`]. Defaults produce a **valid** AXIAM
/// back-channel logout token; each field exists so one test can break exactly
/// one §12.7.3 rule.
#[derive(Default)]
pub struct LogoutTokenOptions<'a> {
    pub issuer: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub subject: Option<&'a str>,
    /// `Some(None)` omits `sid`; `None` uses the default.
    pub sid: Option<Option<&'a str>>,
    pub jti: Option<&'a str>,
    pub expires_in_sec: Option<i64>,
    pub issued_at_sec: Option<i64>,
    /// When `true`, the `events` claim is omitted entirely — the check that
    /// separates a logout token from an ID token.
    pub omit_events: bool,
    /// When `true`, `events` is present but carries some other event key.
    pub wrong_event: bool,
    /// A `nonce`, which Back-Channel Logout 1.0 §2.4 forbids.
    pub nonce: Option<&'a str>,
    /// Omit `sub` as well as `sid`, so the token names nothing.
    pub omit_sub: bool,
    /// When `true`, the header carries NO `kid` (what a pre-1.69 server sent).
    pub omit_kid: bool,
    /// When `true`, the header carries NO `typ`.
    pub omit_typ: bool,
    /// Extra claims merged in last.
    pub extra_claims: Vec<(String, Value)>,
}

pub const LOGOUT_SID: &str = "session-abc";
pub const LOGOUT_JTI: &str = "logout-token-jti-1";

/// Mint a back-channel logout token (OIDC Back-Channel Logout 1.0 §2.4),
/// signed with the same EdDSA fixture keys as the ID-token helpers.
///
/// The header is exactly the server's (contract 1.69): `alg` `EdDSA`, `typ`
/// `logout+jwt` and the JWKS `kid`, nothing else.
pub fn sign_logout_token(key: &SigningKeyFixture, opts: LogoutTokenOptions<'_>) -> String {
    let now = now_sec();
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = (!opts.omit_typ).then(|| "logout+jwt".to_string());
    header.kid = (!opts.omit_kid).then(|| key.kid.clone());

    let mut claims = serde_json::Map::new();
    claims.insert("iss".into(), json!(opts.issuer.unwrap_or(ISSUER)));
    claims.insert("aud".into(), json!(opts.audience.unwrap_or(CLIENT_ID)));
    claims.insert("iat".into(), json!(opts.issued_at_sec.unwrap_or(now)));
    claims.insert(
        "exp".into(),
        json!(now + opts.expires_in_sec.unwrap_or(120)),
    );
    claims.insert("jti".into(), json!(opts.jti.unwrap_or(LOGOUT_JTI)));
    if !opts.omit_sub {
        claims.insert("sub".into(), json!(opts.subject.unwrap_or("user-1")));
    }
    match opts.sid {
        Some(Some(s)) => {
            claims.insert("sid".into(), json!(s));
        }
        Some(None) => {}
        None => {
            claims.insert("sid".into(), json!(LOGOUT_SID));
        }
    }
    if !opts.omit_events {
        let key_name = if opts.wrong_event {
            "http://schemas.openid.net/event/some-other-thing"
        } else {
            "http://schemas.openid.net/event/backchannel-logout"
        };
        claims.insert("events".into(), json!({ key_name: {} }));
    }
    if let Some(n) = opts.nonce {
        claims.insert("nonce".into(), json!(n));
    }
    for (k, v) in opts.extra_claims {
        claims.insert(k, v);
    }

    jsonwebtoken::encode(&header, &Value::Object(claims), &encoding_key(key))
        .expect("sign logout token")
}

/// A `TokenResponse` wire body, with `overrides` merged in (shallow).
pub fn token_response(overrides: Value) -> Value {
    let mut base = json!({
        "access_token": "access-token-value",
        "token_type": "Bearer",
        "expires_in": 900,
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

/// A token response a code exchange accepts, its `id_token` carrying `nonce`,
/// with the keys it is signed by served on `server`.
pub async fn mount_exchange_keys(server: &wiremock::MockServer, nonce: &str) -> Value {
    let key = generate_signing_key("exchange-key");
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/oauth2/jwks"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(jwks_body(&[&key])))
        .mount(server)
        .await;
    let id_token = sign_id_token(
        &key,
        IdTokenOptions {
            nonce: Some(Some(nonce)),
            ..Default::default()
        },
    );
    token_response(json!({ "id_token": id_token }))
}

/// Build an `AxiamClient` against the mocked origin, with the standard test
/// tenant and (optionally) a confidential-client secret.
pub fn build_client(base_url: &str, with_client_secret: bool) -> AxiamClient {
    let mut builder = AxiamClient::builder()
        .base_url(base_url)
        .expect("valid base url")
        .tenant_id(tenant_id())
        .org_id(org_id())
        .oidc_client_id(CLIENT_ID);
    if with_client_secret {
        builder = builder.oidc_client_secret(CLIENT_SECRET);
    }
    builder.build().expect("client builds")
}
