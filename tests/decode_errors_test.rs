//! A decode error quotes the value it could not read, and an answer can hold a
//! secret: no part of the SDK's error may carry it.

#![cfg(feature = "rest")]

mod management_support;

use management_support::*;
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn said(error: &axiam_sdk::AxiamError) -> String {
    let mut said = format!("{error} {error:?}");
    let mut cause = std::error::Error::source(error);
    while let Some(c) = cause {
        said.push_str(&format!(" {c} {c:?}"));
        cause = c.source();
    }
    said
}

#[tokio::test]
async fn an_unreadable_login_answer_is_not_quoted() {
    let server = MockServer::start().await;
    let value = format!("value-{}", Uuid::new_v4());
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": { "id": Uuid::new_v4(), "username": "a", "email": "a@b.test" },
            "session_id": Uuid::new_v4(),
            "expires_in": value,
        })))
        .mount(&server)
        .await;

    let error = anonymous_client(&server.uri())
        .login("a@b.test", &Uuid::new_v4().to_string())
        .await
        .map(drop)
        .unwrap_err();
    assert!(!said(&error).contains(&value), "the answer is quoted");
}

#[tokio::test]
async fn an_unreadable_discovery_document_is_not_quoted() {
    let server = MockServer::start().await;
    let value = format!("value-{}", Uuid::new_v4());
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": server.uri(),
            "authorization_endpoint": "a",
            "token_endpoint": "t",
            "jwks_uri": "j",
            "response_types_supported": value,
        })))
        .mount(&server)
        .await;

    let error = anonymous_client(&server.uri())
        .oidc_discover()
        .await
        .map(drop)
        .unwrap_err();
    assert!(!said(&error).contains(&value), "the answer is quoted");
}
