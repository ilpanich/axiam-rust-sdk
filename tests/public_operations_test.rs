//! CONTRACT §27.4 rule 1: `platform.health`, `platform.ready` and
//! `privacy.cancel_delete` (the registry's `authenticated: false`) need no
//! session. Whoever cancels a deletion may be unable to sign in.

#![cfg(feature = "rest")]

mod management_support;

use axiam_sdk::client::AxiamClient;
use axiam_sdk::{AxiamError, Sensitive};
use management_support::*;
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CANCEL: &str = "/api/v1/auth/account/delete/cancel";
const PATHS: [&str; 3] = ["/health", "/ready", CANCEL];

async fn call(client: &AxiamClient, at: &str) -> Result<(), AxiamError> {
    match at {
        "/health" => client.platform().health().await.map(drop),
        "/ready" => client.platform().ready().await.map(drop),
        _ => {
            let token = Uuid::new_v4().to_string();
            client.privacy().cancel_delete(&token).await
        }
    }
}

async fn answer(server: &MockServer, at: &str, status: u16) {
    let body = match at {
        "/health" => json!({ "status": "ok", "profile": "full" }),
        "/ready" => json!({ "status": "ok", "database": "ok" }),
        _ => json!({}),
    };
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

async fn sent(server: &MockServer, at: &str) -> Vec<wiremock::Request> {
    let all = server.received_requests().await.expect("recording");
    all.into_iter().filter(|r| r.url.path() == at).collect()
}

/// No bearer, no session cookie, no CSRF token.
fn assert_anonymous(request: &wiremock::Request) {
    assert!(!request.headers.contains_key("authorization"));
    assert!(!request.headers.contains_key("x-csrf-token"));
    let cookies = request.headers.get("cookie");
    let cookies = cookies.and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(!cookies.contains("axiam_access") && !cookies.contains("axiam_refresh"));
}

#[tokio::test]
async fn a_client_that_never_signed_in_reaches_the_server() {
    for at in PATHS {
        let server = MockServer::start().await;
        answer(&server, at, 200).await;
        let client = anonymous_client(&server.uri());

        let got = call(&client, at).await;
        assert!(got.is_ok(), "{at}: {got:?}");
        let requests = sent(&server, at).await;
        assert_eq!(requests.len(), 1, "{at}");
        assert_anonymous(&requests[0]);
    }
}

#[tokio::test]
async fn a_client_that_signed_out_reaches_the_server_without_its_session() {
    for at in PATHS {
        let server = MockServer::start().await;
        answer(&server, at, 200).await;
        let client = logged_in_client(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client.logout().await.expect("logout");

        let got = call(&client, at).await;
        assert!(got.is_ok(), "{at}: {got:?}");
        assert_anonymous(&sent(&server, at).await[0]);
    }
}

/// A `401` starts no refresh, and the retry rules stay: §16 for the two
/// probes, one request for the link that spends its token.
#[tokio::test]
async fn the_retry_rules_hold_and_a_401_refreshes_nothing() {
    for (at, status, requests) in [
        ("/health", 401, 1),
        (CANCEL, 401, 1),
        ("/health", 503, 3),
        ("/ready", 503, 3),
        (CANCEL, 503, 1),
    ] {
        let server = MockServer::start().await;
        answer(&server, at, status).await;
        mount_refresh(&server).await;
        let client = AxiamClient::builder()
            .base_url(server.uri())
            .expect("valid base_url")
            .tenant_id(Uuid::parse_str(TENANT_ID).unwrap())
            .build()
            .expect("client builds");

        call(&client, at).await.expect_err("refused");
        assert_eq!(sent(&server, at).await.len(), requests, "{at} {status}");
        assert!(sent(&server, "/api/v1/auth/refresh").await.is_empty());
    }
}

#[tokio::test]
async fn other_operations_still_need_a_session_and_a_closed_client_refuses() {
    let server = MockServer::start().await;
    let client = anonymous_client(&server.uri());
    let got = client.platform().mds_status().await.map(drop);
    assert!(matches!(got, Err(AxiamError::Auth { .. })), "{got:?}");

    client.close().await;
    for at in PATHS {
        let got = call(&client, at).await;
        assert!(matches!(got, Err(AxiamError::Network { .. })), "{at}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// The token of an anonymous cancellation stays out of a transport error too.
#[tokio::test]
async fn an_anonymous_transport_error_does_not_carry_the_token() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let token = Sensitive::new(Uuid::new_v4().simple().to_string());
    let error = anonymous_client(&dead)
        .privacy()
        .cancel_delete(token.expose())
        .await
        .unwrap_err();
    assert!(matches!(error, AxiamError::Network { .. }), "another type");
    let said = format!("{error} {error:?}");
    assert!(
        !said.contains(token.expose().as_str()),
        "the token is shown"
    );
}
