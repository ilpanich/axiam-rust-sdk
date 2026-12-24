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
    client.login("u@example.com", "pw").await.expect("login");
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
    Sensitive::new("wrong".to_string())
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
            config_id: Uuid::new_v4(),
            current_password: Some(password()),
            nonce: "n".into(),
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
            code: "c".into(),
            config_id: Uuid::new_v4(),
            nonce: "n".into(),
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
            .login("u@example.com", "pw")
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
        client.login("u@example.com", "pw").await.expect("login");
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
