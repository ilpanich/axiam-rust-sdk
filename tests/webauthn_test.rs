//! §24 WebAuthn relying-party layer — the CONTRACT.md §24.8 test set.
//!
//! Every assertion maps to a named requirement in §24.8. Two are worth reading
//! twice:
//!
//! * `register_start_does_not_retry_503` asserts on the **request count**, not
//!   the error variant, because §24.4 rule 2 regresses the moment someone tidies
//!   a retry predicate — and a variant assertion would still pass.
//!
//! * `state_token_is_never_parsed` hands the SDK a state token that is not a
//!   JWT at all. If anything decoded one, this is where it would fail.

#![cfg(feature = "rest")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axiam_sdk::client::AxiamClient;
use axiam_sdk::rest::{WebauthnFailure, WebauthnWorkspace, webauthn_response_from_json};
use axiam_sdk::{AuthzKind, AxiamError, Sensitive};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const STATE_TOKEN: &str = "state-token-fixture-value-do-not-log";
const CHALLENGE_TOKEN: &str = "challenge-token-fixture-do-not-log";
const ACCESS_TOKEN_FIXTURE: &str = "access-token-fixture-do-not-log";
const REFRESH_TOKEN_FIXTURE: &str = "refresh-token-fixture-do-not-log";
const SETUP_TOKEN: &str = "setup-token-fixture-do-not-log";

const REGISTER_START: &str = "/api/v1/auth/webauthn/register/start";
const REGISTER_FINISH: &str = "/api/v1/auth/webauthn/register/finish";
const AUTH_START: &str = "/api/v1/auth/webauthn/authenticate/start";
const AUTH_FINISH: &str = "/api/v1/auth/webauthn/authenticate/finish";
const DISCOVERABLE_START: &str = "/api/v1/auth/webauthn/authenticate/discoverable/start";
const SETUP_REGISTER_START: &str = "/api/v1/auth/webauthn/setup/register/start";
const SETUP_REGISTER_FINISH: &str = "/api/v1/auth/webauthn/setup/register/finish";
const DISCOVERABLE_FINISH: &str = "/api/v1/auth/webauthn/authenticate/discoverable/finish";

const TEST_ED25519_SEED: [u8; 32] = [
    0x74, 0x8c, 0x0b, 0xd3, 0xad, 0xc0, 0x28, 0x0a, 0xfd, 0xd7, 0xc0, 0x7c, 0x35, 0x07, 0x03, 0x64,
    0x6d, 0x14, 0x2d, 0x1d, 0xbd, 0x73, 0x4c, 0xd4, 0xf8, 0x17, 0x17, 0x0b, 0x91, 0x7b, 0x49, 0xfc,
];
const ED25519_PKCS8_DER_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const TEST_ED25519_PUBLIC_X: &str = "_r-I_0nRSSV8kvwA93gwhX-hFRiWkaNk5HEud-DjnMk";
const TEST_KID: &str = "test-kid-1";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Deliberately "unusual but valid": every optional field populated, so the
/// pass-through assertion has something to catch an over-eager implementation
/// dropping. A minimal fixture would prove nothing.
fn creation_challenge() -> Value {
    json!({
        "publicKey": {
            "challenge": "Y2hhbGxlbmdlLWJ5dGVz",
            "rp": { "id": "axiam.test", "name": "AXIAM Test" },
            "user": { "id": "dXNlci1oYW5kbGU", "name": "alice", "displayName": "Alice" },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -8 },
                { "type": "public-key", "alg": -257 }
            ],
            "timeout": 60000,
            "excludeCredentials": [
                { "id": "ZXhpc3Rpbmc", "type": "public-key", "transports": ["usb", "nfc"] }
            ],
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required"
            },
            "attestation": "direct",
            "extensions": { "credProps": true }
        }
    })
}

fn minimal_creation_challenge() -> Value {
    json!({
        "publicKey": {
            "challenge": "bWluaW1hbA",
            "rp": { "name": "AXIAM Test" },
            "user": { "id": "dQ", "name": "bob", "displayName": "Bob" },
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
        }
    })
}

fn discoverable_challenge() -> Value {
    json!({
        "publicKey": {
            "challenge": "ZGlzY292ZXJhYmxl",
            "rpId": "axiam.test",
            "allowCredentials": [],
            "userVerification": "required"
        }
    })
}

/// Carries an unknown key the SDK must forward rather than strip — the shape a
/// platform actually produces, not a curated subset.
fn registration_response() -> Value {
    json!({
        "id": "bmV3LWNyZWQ",
        "rawId": "bmV3LWNyZWQ",
        "response": {
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
            "attestationObject": "o2NmbXRkbm9uZQ",
            "transports": ["internal"],
            "vendorSpecific": "must-survive"
        },
        "type": "public-key",
        "clientExtensionResults": { "credProps": { "rk": true } }
    })
}

fn authentication_response() -> Value {
    json!({
        "id": "bmV3LWNyZWQ",
        "rawId": "bmV3LWNyZWQ",
        "response": {
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
            "authenticatorData": "YXV0aC1kYXRh",
            "signature": "c2ln",
            "userHandle": "dXNlci1oYW5kbGU"
        },
        "type": "public-key",
        "clientExtensionResults": {}
    })
}

#[derive(Debug, Serialize)]
struct TestClaims {
    sub: String,
    tenant_id: String,
    org_id: String,
    iss: String,
    iat: i64,
    exp: i64,
    jti: String,
}

fn access_token(tenant_id: Uuid, org_id: Uuid) -> String {
    let now = chrono_now();
    let claims = TestClaims {
        sub: Uuid::new_v4().to_string(),
        tenant_id: tenant_id.to_string(),
        org_id: org_id.to_string(),
        iss: "axiam".into(),
        iat: now,
        exp: now + 900,
        jti: Uuid::new_v4().to_string(),
    };
    let mut der = ED25519_PKCS8_DER_PREFIX.to_vec();
    der.extend_from_slice(&TEST_ED25519_SEED);
    let key = EncodingKey::from_ed_der(&der);
    let mut header = Header::new(Algorithm::EdDSA);
    // Access tokens carry `typ: at+jwt` (CONTRACT.md §10.1 rule 10).
    header.typ = Some("at+jwt".to_string());
    header.kid = Some(TEST_KID.into());
    jsonwebtoken::encode(&header, &claims, &key).expect("encode test access token")
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

async fn mount_jwks(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/oauth2/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "kty": "OKP", "crv": "Ed25519", "kid": TEST_KID,
                "alg": "EdDSA", "x": TEST_ED25519_PUBLIC_X,
            }]
        })))
        .mount(server)
        .await;
}

/// A `200` carrying the cookie triple a completed passkey sign-in sets.
///
/// The server started setting these with contract 1.28 — before that, a passkey
/// sign-in returned tokens in the body and left the caller with no session at
/// all.
fn login_response(tenant_id: Uuid, org_id: Uuid) -> ResponseTemplate {
    let access = access_token(tenant_id, org_id);
    ResponseTemplate::new(200)
        .set_body_json(json!({
            "access_token": ACCESS_TOKEN_FIXTURE,
            "refresh_token": REFRESH_TOKEN_FIXTURE,
            "session_id": Uuid::new_v4(),
            "expires_in": 900,
        }))
        .append_header(
            "Set-Cookie",
            format!("axiam_access={access}; Path=/; HttpOnly").as_str(),
        )
        .append_header(
            "Set-Cookie",
            "axiam_refresh=refresh-cookie; Path=/; HttpOnly",
        )
        .append_header("Set-Cookie", "axiam_csrf=csrf-tok; Path=/")
}

fn build_client(base_url: &str) -> AxiamClient {
    AxiamClient::builder()
        .base_url(base_url)
        .expect("valid base_url")
        .tenant_slug("acme")
        .org_slug("globex")
        .build()
        .expect("client builds")
}

/// Sign a client in, so `register/*`'s §24.1 precondition is satisfied.
async fn signed_in_client(server: &MockServer) -> AxiamClient {
    mount_jwks(server).await;
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    // The password path answers LoginSuccessResponse, not the webauthn body —
    // this only exists to put the cookie triple in the jar so register/*'s
    // §24.1 precondition is satisfied.
    let access = access_token(tenant_id, org_id);
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "user": { "id": Uuid::new_v4(), "username": "alice", "email": "a@example.com" },
                    "session_id": Uuid::new_v4(),
                    "expires_in": 900,
                }))
                .append_header(
                    "Set-Cookie",
                    format!("axiam_access={access}; Path=/; HttpOnly").as_str(),
                )
                .append_header(
                    "Set-Cookie",
                    "axiam_refresh=refresh-cookie; Path=/; HttpOnly",
                )
                .append_header("Set-Cookie", "axiam_csrf=csrf-tok; Path=/"),
        )
        .mount(server)
        .await;

    let client = build_client(&server.uri());
    client
        .login("alice@example.com", "pw")
        .await
        .expect("login");
    client
}

/// Mount a handler that records how many times it was hit.
async fn mount_counted(
    server: &MockServer,
    endpoint: &str,
    template: ResponseTemplate,
) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    Mock::given(method("POST"))
        .and(path(endpoint))
        .respond_with(move |_: &Request| {
            counter.fetch_add(1, Ordering::SeqCst);
            template.clone()
        })
        .mount(server)
        .await;
    hits
}

/// Mount a handler that records the request body it received.
async fn mount_capturing(
    server: &MockServer,
    endpoint: &str,
    template: ResponseTemplate,
) -> Arc<std::sync::Mutex<Vec<Value>>> {
    let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&bodies);
    Mock::given(method("POST"))
        .and(path(endpoint))
        .respond_with(move |req: &Request| {
            if let Ok(value) = serde_json::from_slice::<Value>(&req.body) {
                sink.lock().expect("lock").push(value);
            }
            template.clone()
        })
        .mount(server)
        .await;
    bodies
}

fn challenge_body(challenge: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "challenge": challenge,
        "state_token": STATE_TOKEN,
    }))
}

fn credential_body() -> ResponseTemplate {
    ResponseTemplate::new(201).set_body_json(json!({
        "id": Uuid::new_v4(),
        "credential_id": "bmV3LWNyZWQ",
        "name": "Alice's laptop",
        "credential_type": "passkey",
        "created_at": "2026-08-22T10:00:00Z",
    }))
}

/// §27.18 (d) (contract 1.76): `algorithm` is optional and an open set.
#[test]
fn a_credential_algorithm_is_optional_and_any_string_decodes() {
    for algorithm in [None, Some("EdDSA"), Some("a-later-algorithm")] {
        let mut body = json!({
            "id": Uuid::new_v4(), "credential_id": "c", "name": "k",
            "credential_type": "passkey", "created_at": "2026-12-30T00:00:00Z",
        });
        if let Some(a) = algorithm {
            body["algorithm"] = json!(a);
        }
        let credential: axiam_sdk::rest::WebauthnCredential =
            serde_json::from_value(body).expect("decodes");
        assert_eq!(credential.algorithm.as_deref(), algorithm);
    }
}

// ---------------------------------------------------------------------------
// §24.0 — options and responses pass through untouched
// ---------------------------------------------------------------------------

#[tokio::test]
async fn options_pass_through_structurally_unchanged() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_START))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;

    let challenge = client.webauthn_register_start().await.expect("start");
    // Structural equality, not a spot-check of three fields: the failure mode
    // this guards is an SDK that quietly drops the one option it did not
    // recognize.
    assert_eq!(challenge.challenge, creation_challenge());
}

#[tokio::test]
async fn synthesizes_no_field_the_server_omitted() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_START))
        .respond_with(challenge_body(minimal_creation_challenge()))
        .mount(&server)
        .await;

    let challenge = client.webauthn_register_start().await.expect("start");
    let options = &challenge.challenge["publicKey"];
    for key in [
        "authenticatorSelection",
        "timeout",
        "excludeCredentials",
        "attestation",
    ] {
        assert!(options.get(key).is_none(), "SDK synthesized {key}");
    }
    assert_eq!(challenge.challenge, minimal_creation_challenge());
}

#[tokio::test]
async fn authenticator_response_is_sent_back_verbatim() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    let bodies = mount_capturing(&server, REGISTER_FINISH, credential_body()).await;

    client
        .webauthn_register_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            "laptop",
            registration_response(),
            None,
        )
        .await
        .expect("finish");

    let sent = &bodies.lock().expect("lock")[0];
    assert_eq!(sent["response"], registration_response());
}

/// §5.2 rule 4: `current_password` rides along only when given.
#[tokio::test]
async fn register_finish_sends_current_password_only_when_given() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    let bodies = mount_capturing(&server, REGISTER_FINISH, credential_body()).await;

    let pw = Uuid::new_v4().simple().to_string();
    for password in [Some(Sensitive::new(pw.clone())), None] {
        client
            .webauthn_register_finish(
                &Sensitive::new(STATE_TOKEN.into()),
                "laptop",
                registration_response(),
                password.as_ref(),
            )
            .await
            .expect("finish");
    }

    let sent = bodies.lock().expect("lock");
    assert_eq!(sent[0]["current_password"], pw.as_str());
    assert!(sent[1].get("current_password").is_none());
}

// ---------------------------------------------------------------------------
// §24.1 — preconditions and workspace resolution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_without_a_session_makes_no_wire_call() {
    let server = MockServer::start().await;
    let hits = mount_counted(
        &server,
        REGISTER_START,
        challenge_body(creation_challenge()),
    )
    .await;
    let client = build_client(&server.uri());

    let err = client
        .webauthn_register_start()
        .await
        .expect_err("no session");
    assert!(matches!(err, AxiamError::Auth { .. }));
    // Asserted on the transport, not on the error variant alone.
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn discoverable_workspace_comes_from_the_client_in_slug_form() {
    let server = MockServer::start().await;
    let bodies = mount_capturing(
        &server,
        DISCOVERABLE_START,
        challenge_body(discoverable_challenge()),
    )
    .await;
    let client = build_client(&server.uri());

    client
        .webauthn_discoverable_start(None)
        .await
        .expect("start");

    let sent = &bodies.lock().expect("lock")[0];
    assert_eq!(sent["org_slug"], "globex");
    assert_eq!(sent["tenant_slug"], "acme");
    // §24.2: a discoverable ceremony has no prior step to have minted one.
    assert!(sent.get("challenge_token").is_none());
}

#[tokio::test]
async fn discoverable_workspace_can_be_overridden() {
    let server = MockServer::start().await;
    let bodies = mount_capturing(
        &server,
        DISCOVERABLE_START,
        challenge_body(discoverable_challenge()),
    )
    .await;
    let client = build_client(&server.uri());
    let org_id = Uuid::new_v4();

    client
        .webauthn_discoverable_start(Some(&WebauthnWorkspace {
            org_id: Some(org_id),
            tenant_slug: Some("other".into()),
            ..Default::default()
        }))
        .await
        .expect("start");

    let sent = &bodies.lock().expect("lock")[0];
    assert_eq!(sent["org_id"], org_id.to_string());
    assert_eq!(sent["tenant_slug"], "other");
}

// ---------------------------------------------------------------------------
// §24.2 — two distinct flows
// ---------------------------------------------------------------------------

/// CONTRACT 1.52 (C-12) — §5 rule 2: the session-based ceremonies
/// (`webauthn_post`) sent no `X-Tenant-ID` either — its
/// `.acting_tenant_of(self)` call only ever adds `X-Axiam-Tenant`.
#[tokio::test]
async fn authenticate_start_sends_the_x_tenant_id_header() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(AUTH_START))
        .and(header("X-Tenant-ID", "acme"))
        .respond_with(challenge_body(discoverable_challenge()))
        .mount(&server)
        .await;

    build_client(&server.uri())
        .webauthn_authenticate_start(&Sensitive::new(CHALLENGE_TOKEN.into()))
        .await
        .expect("§5 rule 2: webauthn_authenticate_start() must send X-Tenant-ID");
}

#[tokio::test]
async fn second_factor_start_sends_only_the_challenge_token() {
    let server = MockServer::start().await;
    let bodies = mount_capturing(
        &server,
        AUTH_START,
        challenge_body(discoverable_challenge()),
    )
    .await;
    let client = build_client(&server.uri());

    client
        .webauthn_authenticate_start(&Sensitive::new(CHALLENGE_TOKEN.into()))
        .await
        .expect("start");

    let sent = &bodies.lock().expect("lock")[0];
    assert_eq!(sent["challenge_token"], CHALLENGE_TOKEN);
    assert_eq!(sent.as_object().expect("object").len(), 1);
}

#[tokio::test]
async fn discoverable_finish_reaches_its_own_endpoint() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    let discoverable = mount_counted(
        &server,
        DISCOVERABLE_FINISH,
        login_response(tenant_id, org_id),
    )
    .await;
    let username_bound =
        mount_counted(&server, AUTH_FINISH, login_response(tenant_id, org_id)).await;

    let client = build_client(&server.uri());
    client
        .webauthn_discoverable_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            authentication_response(),
        )
        .await
        .expect("finish");

    assert_eq!(discoverable.load(Ordering::SeqCst), 1);
    assert_eq!(username_bound.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// §24.3 — credential adoption
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_completed_sign_in_adopts_the_session() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    Mock::given(method("POST"))
        .and(path(AUTH_FINISH))
        .respond_with(login_response(tenant_id, org_id))
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    let result = client
        .webauthn_authenticate_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            authentication_response(),
        )
        .await
        .expect("finish");

    // The client's own state — not merely that a token came back. §24.3 rule 1
    // exists because returning a token set without adopting it would make this
    // the one way to log in that does not log you in. `resolved_tenant_id` is
    // populated by `absorb_session_cookies` from the access token's claims, so
    // it is `Some` exactly when the session was adopted.
    assert_eq!(client.resolved_tenant_id().await, Some(tenant_id));
    let _ = org_id;
    assert_eq!(result.access_token.expose(), ACCESS_TOKEN_FIXTURE);
    assert_eq!(result.refresh_token.expose(), REFRESH_TOKEN_FIXTURE);
    assert_eq!(result.expires_in, 900);
}

#[tokio::test]
async fn register_finish_returns_the_credential() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_FINISH))
        .respond_with(credential_body())
        .mount(&server)
        .await;

    let credential = client
        .webauthn_register_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
            None,
        )
        .await
        .expect("finish");

    assert_eq!(credential.credential_id, "bmV3LWNyZWQ");
    assert_eq!(credential.credential_type, "passkey");
    assert!(credential.last_used_at.is_none());
}

// ---------------------------------------------------------------------------
// §24.4 — error taxonomy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_start_does_not_retry_503() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    let hits = mount_counted(
        &server,
        REGISTER_START,
        ResponseTemplate::new(503).set_body_json(json!({"message": "FIDO metadata unavailable"})),
    )
    .await;

    client.webauthn_register_start().await.expect_err("503");
    // §24.4 rule 2. Asserted on the request count: a 503 here is a server
    // CONFIGURATION state, retrying changes nothing, and this regresses
    // silently the moment the retry predicate is tidied.
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_403_is_an_authorization_error_carrying_the_policy_message() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_FINISH))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!({"message": "this security key is not FIDO certified"})),
        )
        .mount(&server)
        .await;

    let err = client
        .webauthn_register_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            "key",
            registration_response(),
            None,
        )
        .await
        .expect_err("403");

    match err {
        AxiamError::Authz { ref message, .. } => {
            // §24.4 rule 1: the policy message is the only way the person
            // holding the key learns a different one would work.
            assert!(
                message.contains("FIDO certified"),
                "the attestation policy message was lost: {message}"
            );
        }
        other => panic!("expected Authz, got {other:?}"),
    }
}

#[tokio::test]
async fn a_failed_assertion_is_an_auth_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(AUTH_FINISH))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"message": "nope"})))
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    let err = client
        .webauthn_authenticate_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            authentication_response(),
        )
        .await
        .expect_err("401");
    assert!(matches!(err, AxiamError::Auth { .. }));
}

// ---------------------------------------------------------------------------
// §24.5 — the state token is opaque, and Sensitive
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_token_is_never_parsed() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let bodies = mount_capturing(
        &server,
        AUTH_FINISH,
        login_response(Uuid::new_v4(), Uuid::new_v4()),
    )
    .await;

    // Not a JWT, not three dot-separated segments, not base64 anything. If the
    // SDK decoded state tokens at all, this would fail — which is exactly the
    // assertion §24.8 asks for.
    let not_a_jwt = "this-is-not-a-jwt-and-never-will-be";
    let client = build_client(&server.uri());
    client
        .webauthn_authenticate_finish(&Sensitive::new(not_a_jwt.into()), authentication_response())
        .await
        .expect("finish");

    assert_eq!(bodies.lock().expect("lock")[0]["state_token"], not_a_jwt);
}

#[tokio::test]
async fn secrets_never_render() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_START))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(AUTH_FINISH))
        .respond_with(login_response(Uuid::new_v4(), Uuid::new_v4()))
        .mount(&server)
        .await;

    let challenge = client.webauthn_register_start().await.expect("start");
    let login = client
        .webauthn_authenticate_finish(
            &Sensitive::new(STATE_TOKEN.into()),
            authentication_response(),
        )
        .await
        .expect("finish");

    let rendered = format!("{challenge:?}{challenge:#?}{login:?}{login:#?}");
    for (name, secret) in [
        ("the state token", STATE_TOKEN),
        ("the access token", ACCESS_TOKEN_FIXTURE),
        ("the refresh token", REFRESH_TOKEN_FIXTURE),
    ] {
        // The failure message names the secret, it does not print it: a test
        // asserting that secrets stay out of renderings must not put one in
        // the test log on its way to reporting that they did not.
        assert!(
            !rendered.contains(secret),
            "{name} leaked into a Debug rendering"
        );
    }
}

// ---------------------------------------------------------------------------
// §24.1, §24.3, §24.8, §25.2 rule 2 (contract 1.45) — `setup/register/*`
// ---------------------------------------------------------------------------

/// A `200` carrying the `LoginSuccessResponse` shape `setup/register/finish`
/// answers — `user`/`session_id`/`expires_in` in the body and the cookie
/// triple, exactly as `mfa_setup_confirm` answers. Unlike [`login_response`],
/// there is no `access_token`/`refresh_token` in the body at all (§24.3
/// rule 2): the tokens arrive only via `Set-Cookie`.
fn setup_login_response(tenant_id: Uuid, org_id: Uuid, csrf: &str) -> ResponseTemplate {
    let access = access_token(tenant_id, org_id);
    ResponseTemplate::new(200)
        .set_body_json(json!({
            "user": { "id": Uuid::new_v4(), "username": "alice", "email": "a@example.com" },
            "session_id": Uuid::new_v4(),
            "expires_in": 900,
        }))
        .append_header(
            "Set-Cookie",
            format!("axiam_access={access}; Path=/; HttpOnly").as_str(),
        )
        .append_header(
            "Set-Cookie",
            "axiam_refresh=refresh-cookie; Path=/; HttpOnly",
        )
        .append_header("Set-Cookie", format!("axiam_csrf={csrf}; Path=/").as_str())
}

#[tokio::test]
async fn setup_register_start_returns_the_challenge() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_START))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;

    // Deliberately built with NO prior login: the whole point of the setup
    // pair is that it works with no session at all.
    let client = build_client(&server.uri());
    let challenge = client
        .webauthn_setup_register_start(&Sensitive::new(SETUP_TOKEN.into()))
        .await
        .expect("start");

    assert_eq!(challenge.state_token.expose(), STATE_TOKEN);
    assert_eq!(challenge.challenge, creation_challenge());
}

/// CONTRACT 1.52 (C-12) — §5 rule 2: `X-Tenant-ID` is unconditional on every
/// outgoing request, including the sessionless setup pair.
/// `webauthn_post_no_session` sent no headers at all beyond the empty
/// `Cookie` it deliberately pre-empts the jar with.
#[tokio::test]
async fn setup_register_start_sends_the_x_tenant_id_header() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_START))
        .and(header("X-Tenant-ID", "acme"))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;

    build_client(&server.uri())
        .webauthn_setup_register_start(&Sensitive::new(SETUP_TOKEN.into()))
        .await
        .expect("§5 rule 2: webauthn_setup_register_start() must send X-Tenant-ID");
}

/// §25.1 rule 2 / §24.1: the same `400` `mfa_setup_enroll` gives for an
/// account that already has a factor — a setup token adds a first factor,
/// never a second.
#[tokio::test]
async fn setup_register_start_refuses_an_account_that_already_has_a_factor() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_START))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"message": "this account already has an MFA factor"})),
        )
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    let err = client
        .webauthn_setup_register_start(&Sensitive::new(SETUP_TOKEN.into()))
        .await
        .expect_err("400");
    // §2's status table has no dedicated variant for `400`; it falls to the
    // `Network` catch-all exactly as `mfa_setup_enroll`'s own `400` does.
    match err {
        AxiamError::Network { ref message, .. } => {
            assert!(
                message.contains("already has an MFA factor"),
                "the refusal's message was lost: {message}"
            );
        }
        other => panic!("expected Network (the §2 mapping of 400), got {other:?}"),
    }
}

/// §25.2 rule 2 / §24.8: `setup/register/finish` adopts credentials **exactly
/// as `mfa_setup_confirm` does** — the client is authenticated afterwards
/// (asserted on its own state, not merely that a `LoginResult` came back),
/// the captured CSRF token is the one the response set, and a state-changing
/// call made immediately afterwards (`refresh()`) carries it. The two
/// completions of a forced first-login enrolment must leave the client in the
/// same state, or a caller's next request succeeds or fails depending on
/// which factor the user happened to choose.
#[tokio::test]
async fn setup_register_finish_adopts_credentials_exactly_as_mfa_setup_confirm_does() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_FINISH))
        .respond_with(setup_login_response(tenant_id, org_id, "setup-csrf-tok"))
        .mount(&server)
        .await;

    // The follow-on §1 refresh, capturing the CSRF header it carries.
    let refresh_csrf: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let csrf_for = Arc::clone(&refresh_csrf);
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/refresh"))
        .respond_with(move |req: &Request| {
            if let Some(value) = req.headers.get("X-CSRF-Token") {
                csrf_for
                    .lock()
                    .unwrap()
                    .push(value.to_str().unwrap_or_default().to_string());
            }
            ResponseTemplate::new(200).set_body_json(json!({ "expires_in": 900 }))
        })
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    let result = client
        .webauthn_setup_register_finish(
            &Sensitive::new(SETUP_TOKEN.into()),
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
        )
        .await
        .expect("finish");

    // The client's own state, as §24.3 rule 1 requires — not merely that a
    // `LoginResult` came back.
    assert_eq!(client.resolved_tenant_id().await, Some(tenant_id));
    assert!(result.session_id.is_some());
    assert_eq!(result.expires_in, Some(900));
    assert!(!result.mfa_required);
    assert!(!result.mfa_setup_required);

    // A cookie-jar SDK additionally captures the CSRF token and a
    // state-changing call afterwards carries it (§24.3 rule 2).
    client
        .refresh()
        .await
        .expect("refresh uses the adopted session");
    assert_eq!(
        refresh_csrf.lock().unwrap().as_slice(),
        ["setup-csrf-tok"],
        "the CSRF token captured at setup/register/finish must be forwarded"
    );
}

/// CONTRACT 1.52 N5.5 (C-12): `webauthn_setup_register_finish` completes a
/// login and the server's response carries a full user object, so it must
/// record the §5.2 rule 1 gate from it rather than resetting it to unknown
/// through `absorb_session_cookies`.
#[tokio::test]
async fn setup_register_finish_records_the_acting_tenant_gate() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();
    let reachable = Uuid::new_v4();
    let unreachable = Uuid::new_v4();
    let access = access_token(tenant_id, org_id);

    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_FINISH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "user": {
                        "id": Uuid::new_v4(), "username": "alice", "email": "a@example.com",
                        "organization_level": true,
                        "reachable_tenant_ids": [reachable],
                    },
                    "session_id": Uuid::new_v4(),
                    "expires_in": 900,
                }))
                .append_header(
                    "Set-Cookie",
                    format!("axiam_access={access}; Path=/; HttpOnly").as_str(),
                )
                .append_header(
                    "Set-Cookie",
                    "axiam_refresh=refresh-cookie; Path=/; HttpOnly",
                )
                .append_header("Set-Cookie", "axiam_csrf=setup-csrf-tok; Path=/"),
        )
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    client
        .webauthn_setup_register_finish(
            &Sensitive::new(SETUP_TOKEN.into()),
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
        )
        .await
        .expect("finish");

    assert!(
        client.acting_tenant(reachable).is_ok(),
        "the reported reach must be recorded, not reset to unknown"
    );
    let Err(err) = client.acting_tenant(unreachable) else {
        panic!("outside the reported reach, so the gate must refuse client-side");
    };
    assert!(
        matches!(
            err,
            AxiamError::Authz {
                kind: AuthzKind::Denied,
                ..
            }
        ),
        "{err:?}"
    );
}

/// §24.8: with a session already configured *and* a setup token supplied,
/// neither `setup/register/start` nor `setup/register/finish` may send this
/// client's own session credential — the setup token is the only one either
/// call carries. Asserted on the transport: the captured request headers on
/// both calls carry no `Authorization` header and no session cookie.
#[tokio::test]
async fn setup_register_carries_no_session_credential_even_with_a_session_configured() {
    let server = MockServer::start().await;
    // A client with an established session — the thing that must NOT ride
    // along on the setup calls below.
    let client = signed_in_client(&server).await;

    let start_requests: Arc<std::sync::Mutex<Vec<Request>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let start_sink = Arc::clone(&start_requests);
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_START))
        .respond_with(move |req: &Request| {
            start_sink.lock().unwrap().push(req.clone());
            challenge_body(creation_challenge())
        })
        .mount(&server)
        .await;

    let finish_requests: Arc<std::sync::Mutex<Vec<Request>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let finish_sink = Arc::clone(&finish_requests);
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_FINISH))
        .respond_with(move |req: &Request| {
            finish_sink.lock().unwrap().push(req.clone());
            setup_login_response(Uuid::new_v4(), Uuid::new_v4(), "unrelated-csrf")
        })
        .mount(&server)
        .await;

    client
        .webauthn_setup_register_start(&Sensitive::new(SETUP_TOKEN.into()))
        .await
        .expect("start");
    client
        .webauthn_setup_register_finish(
            &Sensitive::new(SETUP_TOKEN.into()),
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
        )
        .await
        .expect("finish");

    for (name, requests) in [
        ("start", start_requests.lock().unwrap().clone()),
        ("finish", finish_requests.lock().unwrap().clone()),
    ] {
        assert_eq!(
            requests.len(),
            1,
            "{name} must have been called exactly once"
        );
        let headers = &requests[0].headers;
        assert!(
            headers.get("Authorization").is_none(),
            "{name} sent an Authorization header, which no session-less call may carry"
        );
        let cookie_value = headers
            .get("Cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            !cookie_value.contains("axiam_access") && !cookie_value.contains("axiam_refresh"),
            "{name} sent this client's session cookie: {cookie_value:?}"
        );
        assert!(
            headers.get("X-CSRF-Token").is_none(),
            "{name} sent this client's stored CSRF token, which is a session credential here"
        );
    }
}

/// §24.8: the second completion of a forced first-login enrolment clears the
/// §17 decision memo exactly as `mfa_setup_confirm` and every other login
/// completion do (§17.1 rule 9 — entries are keyed by subject, and this call
/// changes it).
#[tokio::test]
async fn setup_register_finish_clears_the_decision_memo() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/authz/check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allowed": true,
            "reason_code": "allowed",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_FINISH))
        .respond_with(setup_login_response(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "csrf-tok",
        ))
        .mount(&server)
        .await;

    let client = AxiamClient::builder()
        .base_url(server.uri())
        .expect("valid base_url")
        .tenant_slug("acme")
        .org_slug("globex")
        .decision_memo_ttl(std::time::Duration::from_secs(5))
        .build()
        .expect("client builds");

    let resource = Uuid::from_u128(0x5555_5555_5555_5555_5555_5555_5555_5555);
    client.check_access("read", resource, None).await.unwrap();
    client.check_access("read", resource, None).await.unwrap();

    client
        .webauthn_setup_register_finish(
            &Sensitive::new(SETUP_TOKEN.into()),
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
        )
        .await
        .expect("finish");
    let after_finish = server.received_requests().await.unwrap().len();

    client.check_access("read", resource, None).await.unwrap();
    let after_check = server.received_requests().await.unwrap().len();

    assert_eq!(
        after_check,
        after_finish + 1,
        "setup/register/finish must drop memoized decisions, exactly as mfa_setup_confirm does"
    );
}

/// The setup token is treated as opaque, exactly as `state_token` and
/// `challenge_token` are (§24.5) — and it must never render.
#[tokio::test]
async fn setup_token_and_state_token_never_render() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_START))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(SETUP_REGISTER_FINISH))
        .respond_with(setup_login_response(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "csrf-tok",
        ))
        .mount(&server)
        .await;

    let client = build_client(&server.uri());
    let challenge = client
        .webauthn_setup_register_start(&Sensitive::new(SETUP_TOKEN.into()))
        .await
        .expect("start");
    let login = client
        .webauthn_setup_register_finish(
            &Sensitive::new(SETUP_TOKEN.into()),
            &Sensitive::new(STATE_TOKEN.into()),
            "Alice's laptop",
            registration_response(),
        )
        .await
        .expect("finish");

    let rendered = format!("{challenge:?}{challenge:#?}{login:?}{login:#?}");
    for (name, secret) in [
        ("the setup token", SETUP_TOKEN),
        ("the state token", STATE_TOKEN),
    ] {
        // Named, not printed — see the §24.3 twin of this assertion above.
        assert!(
            !rendered.contains(secret),
            "{name} leaked into a Debug rendering"
        );
    }
}

// ---------------------------------------------------------------------------
// §24.6a — the JSON bridge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn request_json_round_trips_and_drops_the_wrapper() {
    let server = MockServer::start().await;
    let client = signed_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(REGISTER_START))
        .respond_with(challenge_body(creation_challenge()))
        .mount(&server)
        .await;

    let challenge = client.webauthn_register_start().await.expect("start");
    let parsed: Value = serde_json::from_str(&challenge.request_json()).expect("valid JSON");

    // The string an Android app hands to CreatePublicKeyCredentialRequest, and
    // a browser to PublicKeyCredential.parseCreationOptionsFromJSON.
    assert!(parsed.get("publicKey").is_none());
    assert_eq!(parsed, creation_challenge()["publicKey"]);
}

#[tokio::test]
async fn finish_accepts_a_platform_response_string() {
    let server = MockServer::start().await;
    mount_jwks(&server).await;
    let bodies = mount_capturing(
        &server,
        AUTH_FINISH,
        login_response(Uuid::new_v4(), Uuid::new_v4()),
    )
    .await;

    // A plain string, exactly as Android's authenticationResponseJson or a
    // browser's credential.toJSON() arrives.
    let platform_string = authentication_response().to_string();
    let response = webauthn_response_from_json(&platform_string).expect("valid JSON");

    let client = build_client(&server.uri());
    client
        .webauthn_authenticate_finish(&Sensitive::new(STATE_TOKEN.into()), response)
        .await
        .expect("finish");

    assert_eq!(
        bodies.lock().expect("lock")[0]["response"],
        authentication_response()
    );
}

#[test]
fn a_malformed_response_string_is_refused() {
    let err = webauthn_response_from_json("{not json").expect_err("malformed");
    assert!(matches!(err, AxiamError::Auth { .. }));
    // A JSON scalar is valid JSON but not an authenticator response.
    assert!(webauthn_response_from_json("\"a string\"").is_err());
}

// ---------------------------------------------------------------------------
// §24.6b rule 5 — the classification, with no authenticator in sight
// ---------------------------------------------------------------------------

#[test]
fn classification_maps_the_five_outcomes() {
    for (name, expected) in [
        ("NotAllowedError", WebauthnFailure::Cancelled),
        ("InvalidStateError", WebauthnFailure::AlreadyRegistered),
        ("AbortError", WebauthnFailure::Timeout),
        ("NotSupportedError", WebauthnFailure::Unsupported),
        ("SecurityError", WebauthnFailure::Unsupported),
        ("SomethingElseError", WebauthnFailure::Unknown),
        // An Android CreateCredentialException or an ASAuthorizationError code
        // relayed to a Rust service as a bare name (§24.6b rule 5's last line).
        ("canceled", WebauthnFailure::Cancelled),
        ("", WebauthnFailure::Unknown),
    ] {
        assert_eq!(
            WebauthnFailure::classify(name),
            expected,
            "classify({name})"
        );
    }
}

#[test]
fn already_registered_is_distinguishable_from_cancelled() {
    assert_ne!(
        WebauthnFailure::classify("InvalidStateError"),
        WebauthnFailure::classify("NotAllowedError")
    );
    // The only classification whose remedy is a different device.
    assert!(
        WebauthnFailure::AlreadyRegistered
            .message()
            .contains("different device")
    );
    // The same name covers a silent timeout, and the spec will not say which,
    // so the copy must not accuse the user.
    assert!(
        WebauthnFailure::Cancelled
            .message()
            .contains("cancelled or timed out")
    );
}
