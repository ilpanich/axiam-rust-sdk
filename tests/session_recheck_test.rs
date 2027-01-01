//! The findings of the re-check: CONTRACT.md §5.2 rule 4 (a password or a
//! single-use proof is sent once), §9 (account operations refresh once), §9
//! rule 10 (a late challenge) and §12.1 rule 3 (no redirect of a write).
//! Every test counts the requests the server saw.

#![cfg(feature = "rest")]

mod management_support;
#[allow(dead_code)]
mod matrix_support;

use axiam_sdk::client::AxiamClient;
use axiam_sdk::management::models::{
    CreateGroupRequest, OidcAuthorizeRequest, OidcCallbackRequest, UpdateUserRequest,
};
use axiam_sdk::management::page::PageRequest;
use axiam_sdk::{AxiamError, Sensitive};
use matrix_support::{PUBLIC_X, Session, slug_client};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount(server: &MockServer, verb: &str, route: &str, answer: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(answer)
        .mount(server)
        .await;
}

fn answer(status: u16, body: serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(body)
}

fn with_session(mut template: ResponseTemplate, session: &Session) -> ResponseTemplate {
    for cookie in session.cookies() {
        template = template.append_header("set-cookie", cookie.as_str());
    }
    template
}

/// A server that signs `client` in and refreshes on request.
async fn signed_in() -> (MockServer, AxiamClient, Session) {
    let server = MockServer::start().await;
    let session = Session::new("a");
    mount(
        &server,
        "GET",
        "/oauth2/jwks",
        answer(
            200,
            json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "test-kid-1",
                "alg": "EdDSA", "x": PUBLIC_X}]}),
        ),
    )
    .await;
    mount(
        &server,
        "POST",
        "/api/v1/auth/login",
        with_session(answer(200, session.login_body()), &session),
    )
    .await;
    mount(
        &server,
        "POST",
        "/api/v1/auth/refresh",
        with_session(answer(200, json!({"expires_in": 900})), &Session::new("a2")),
    )
    .await;
    let client = slug_client(&server.uri());
    client
        .login("u@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login");
    (server, client, session)
}

async fn count(server: &MockServer, fragment: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().contains(fragment))
        .count()
}

async fn refuse_everything_under(server: &MockServer, prefix: &str) {
    Mock::given(path_regex(format!("^{prefix}")))
        .respond_with(answer(401, json!({"error": "authentication_failed"})))
        .mount(server)
        .await;
}

fn assert_auth<T: std::fmt::Debug>(outcome: Result<T, AxiamError>) {
    assert!(
        matches!(outcome, Err(AxiamError::Auth { .. })),
        "{outcome:?}"
    );
}

// ------------------------------------------------ R1: sent once, no refresh

async fn sent_once(route: &str, run: impl AsyncFn(&AxiamClient) -> Result<(), AxiamError>) {
    let (server, client, _a) = signed_in().await;
    refuse_everything_under(&server, "/api/v1/(users|federation|account|auth/account)").await;
    assert_auth(run(&client).await);
    assert_eq!(count(&server, route).await, 1, "{route}: sent once");
    assert_eq!(
        count(&server, "/auth/refresh").await,
        0,
        "{route}: no refresh"
    );
}

fn password() -> Sensitive<String> {
    Sensitive::new(Uuid::new_v4().to_string())
}

#[tokio::test]
async fn a_user_update_with_a_password_is_sent_once() {
    sent_once("/users/", async |c| {
        let body = UpdateUserRequest {
            current_password: Some(password()),
            ..Default::default()
        };
        c.users().update(Uuid::new_v4(), &body).await.map(|_| ())
    })
    .await;
}

#[tokio::test]
async fn deleting_an_mfa_method_with_a_password_is_sent_once() {
    sent_once("/mfa-methods/", async |c| {
        c.users()
            .delete_mfa_method(Uuid::new_v4(), "m", Some(&password()))
            .await
    })
    .await;
}

#[tokio::test]
async fn resetting_mfa_with_a_password_is_sent_once() {
    sent_once("/reset-mfa", async |c| {
        c.users().reset_mfa(Uuid::new_v4(), Some(&password())).await
    })
    .await;
}

#[tokio::test]
async fn a_federation_authorize_with_a_password_is_sent_once() {
    sent_once("/oidc/authorize", async |c| {
        let body = OidcAuthorizeRequest {
            factor_proof: None,
            config_id: Uuid::new_v4(),
            current_password: Some(password()),
            nonce: Uuid::new_v4().to_string(),
            redirect_uri: "https://app.example.test/cb".into(),
            state: None,
        };
        c.federation().oidc_authorize(&body).await.map(|_| ())
    })
    .await;
}

#[tokio::test]
async fn a_federation_callback_with_its_state_is_sent_once() {
    sent_once("/oidc/callback", async |c| {
        let body = OidcCallbackRequest {
            callback_config_id: None,
            iss: None,
            code: "c".into(),
            config_id: Uuid::new_v4(),
            nonce: Uuid::new_v4().to_string(),
            redirect_uri: "https://app.example.test/cb".into(),
            state: "s".into(),
        };
        c.federation().oidc_callback(&body).await.map(|_| ())
    })
    .await;
}

#[tokio::test]
async fn a_cancellation_token_is_sent_once() {
    sent_once("/account/delete/cancel", async |c| {
        c.privacy().cancel_delete("tok").await.map(|_| ())
    })
    .await;
}

#[tokio::test]
async fn a_user_update_without_a_password_is_still_refreshed_and_replayed() {
    let (server, client, _a) = signed_in().await;
    refuse_everything_under(&server, "/api/v1/users").await;
    let body = UpdateUserRequest::default();
    assert_auth(client.users().update(Uuid::new_v4(), &body).await);
    assert_eq!(count(&server, "/users/").await, 2);
    assert_eq!(count(&server, "/auth/refresh").await, 1);
}

// ------------------------------------------- R7: account operations refresh

/// `route` answers `401` once and `ok` from then on.
async fn refreshed_and_replayed(
    verb: &str,
    route: &str,
    ok: ResponseTemplate,
    run: impl AsyncFn(&AxiamClient) -> Result<(), AxiamError>,
) {
    let (server, client, _a) = signed_in().await;
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(answer(401, json!({"error": "authentication_failed"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount(&server, verb, route, ok).await;
    run(&client).await.expect("replayed after a refresh");
    assert_eq!(count(&server, route).await, 2, "{route}");
    assert_eq!(count(&server, "/auth/refresh").await, 1, "{route}");
    let last = server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .rfind(|r| r.url.path() == route)
        .expect("replay");
    if verb != "GET" {
        assert_eq!(
            last.headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok()),
            Some("a2-csrf"),
            "{route}: the replay carries the rotated CSRF value"
        );
    }
}

#[tokio::test]
async fn mfa_enroll_is_refreshed_once() {
    refreshed_and_replayed(
        "POST",
        "/api/v1/auth/mfa/enroll",
        answer(
            200,
            json!({"secret_base32": "S", "totp_uri": "otpauth://totp/x"}),
        ),
        async |c| c.mfa_enroll().await.map(|_| ()),
    )
    .await;
}

#[tokio::test]
async fn resend_own_verification_is_refreshed_once() {
    refreshed_and_replayed(
        "POST",
        "/api/v1/users/me/resend-verification",
        answer(202, json!({})),
        async |c| c.resend_own_verification().await,
    )
    .await;
}

#[tokio::test]
async fn webauthn_register_start_is_refreshed_once() {
    refreshed_and_replayed(
        "POST",
        "/api/v1/auth/webauthn/register/start",
        answer(200, json!({"challenge": {}, "state_token": "s"})),
        async |c| c.webauthn_register_start().await.map(|_| ()),
    )
    .await;
}

#[tokio::test]
async fn listing_provider_links_is_refreshed_once() {
    refreshed_and_replayed(
        "GET",
        "/api/v1/users/me/federation-links",
        answer(200, json!({"links": [], "providers": []})),
        async |c| c.list_my_provider_links().await.map(|_| ()),
    )
    .await;
}

/// The access cookie has run out: the call still reaches the server, which
/// answers `401`, and is refreshed.
#[tokio::test]
async fn webauthn_register_start_works_with_an_expired_access_cookie() {
    let (server, client, _a) = signed_in().await;
    mount(
        &server,
        "GET",
        "/api/v1/groups",
        answer(
            200,
            json!({"items": [], "total": 0, "offset": 0, "limit": 50}),
        )
        .append_header("set-cookie", "axiam_access=; Max-Age=0; Path=/"),
    )
    .await;
    client
        .groups()
        .list(PageRequest::first(50))
        .await
        .expect("list");
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/webauthn/register/start"))
        .respond_with(answer(401, json!({"error": "authentication_failed"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    mount(
        &server,
        "POST",
        "/api/v1/auth/webauthn/register/start",
        answer(200, json!({"challenge": {}, "state_token": "s"})),
    )
    .await;
    client.webauthn_register_start().await.expect("refreshed");
    assert_eq!(count(&server, "/auth/refresh").await, 1);
}

// ---------------------------------------------------- R3: no redirect of a write

fn moved(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).append_header("location", "/elsewhere")
}

#[tokio::test]
async fn a_sign_in_is_not_sent_again_by_a_redirect() {
    for status in [307, 308] {
        let server = MockServer::start().await;
        mount(&server, "POST", "/api/v1/auth/login", moved(status)).await;
        let client = slug_client(&server.uri());
        client
            .login("u@example.com", &Uuid::new_v4().to_string())
            .await
            .expect_err("a redirect is not followed");
        assert_eq!(count(&server, "/elsewhere").await, 0, "{status}");
    }
}

#[tokio::test]
async fn a_write_and_a_refresh_are_not_redirected() {
    for status in [301, 302, 303, 307, 308] {
        let server = MockServer::start().await;
        let session = Session::new("a");
        mount(
            &server,
            "GET",
            "/oauth2/jwks",
            answer(
                200,
                json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "test-kid-1",
                    "alg": "EdDSA", "x": PUBLIC_X}]}),
            ),
        )
        .await;
        mount(
            &server,
            "POST",
            "/api/v1/auth/login",
            with_session(answer(200, session.login_body()), &session),
        )
        .await;
        mount(&server, "POST", "/api/v1/groups", moved(status)).await;
        mount(&server, "POST", "/api/v1/auth/refresh", moved(status)).await;
        let client = slug_client(&server.uri());
        client
            .login("u@example.com", &Uuid::new_v4().to_string())
            .await
            .expect("login");
        let body = CreateGroupRequest {
            name: "g".into(),
            description: "d".into(),
            metadata: None,
        };
        client.groups().create(&body).await.expect_err("write");
        client.refresh().await.expect_err("refresh");
        assert_eq!(count(&server, "/elsewhere").await, 0, "{status}");
    }
}

/// A read may still be redirected within the same origin.
#[tokio::test]
async fn a_read_still_follows_a_same_origin_redirect() {
    let (server, client, _a) = signed_in().await;
    mount(&server, "GET", "/api/v1/groups", moved(307)).await;
    mount(
        &server,
        "GET",
        "/elsewhere",
        answer(
            200,
            json!({"items": [], "total": 0, "offset": 0, "limit": 50}),
        ),
    )
    .await;
    client
        .groups()
        .list(PageRequest::first(50))
        .await
        .expect("followed");
    assert_eq!(count(&server, "/elsewhere").await, 1);
}

// ------------------------------------------------------ R10: a late challenge

#[tokio::test]
async fn a_challenge_of_an_older_sign_in_is_not_stored() {
    let mut server = matrix_support::Server::start().await;
    let client = slug_client(&server.url);
    let older = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .login("a@example.com", &Uuid::new_v4().to_string())
                .await
        }
    });
    let held = server.next(matrix_support::LOGIN).await;
    matrix_support::login(&mut server, &client, &Session::new("b")).await;
    held.reply(
        matrix_support::Reply::new(202)
            .body(json!({"mfa_required": true, "challenge_token": "of-a",
                "available_methods": ["totp"]})),
    );
    assert_auth(older.await.expect("join"));
    assert_auth(client.verify_mfa("000000").await);
    server.assert_quiet();
}
