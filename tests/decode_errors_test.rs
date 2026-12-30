//! A decode error quotes the value it could not read, and an answer can hold a
//! secret: no part of the SDK's error may carry it.

#![cfg(feature = "rest")]

mod management_support;

use axiam_sdk::Sensitive;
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

/// The reset token is in the query, so no transport error may carry the URL.
#[tokio::test]
async fn a_transport_error_does_not_carry_the_reset_token() {
    // A port that nothing listens on, and a server that answers too late.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let server = MockServer::start().await;
    let late = logged_in_client_with_timeout(&server, std::time::Duration::from_millis(300)).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(5)))
        .mount(&server)
        .await;

    for client in [anonymous_client(&dead), late] {
        let token = format!("token-{}", Uuid::new_v4().simple());
        let error = client
            .password_reset_context(&Sensitive::new(token.clone()))
            .await
            .map(drop)
            .unwrap_err();
        assert!(!said(&error).contains(&token), "the token is in the error");
    }
}

/// One conversion takes the URL off every error of the HTTP library: a request
/// or a body read that skips it is found here.
#[test]
fn every_request_takes_the_url_off_its_error() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    for file in files {
        // Code only: comments out, and no white space, so that a chain broken
        // over lines reads as one.
        let code: String = std::fs::read_to_string(&file)
            .unwrap()
            .lines()
            .take_while(|l| !l.starts_with("mod tests"))
            .filter(|l| !l.trim_start().starts_with("//"))
            .flat_map(|l| l.split_whitespace())
            .collect();
        for call in [
            ".send().await",
            ".bytes().await",
            ".json().await",
            ".text().await",
        ] {
            // `wire.rs` reads an answer of its own type, whose readers call these.
            if file.ends_with("wire.rs") {
                continue;
            }
            for after in code.split(call).skip(1) {
                assert!(after.starts_with(".no_url()"), "{}: {call}", file.display());
            }
        }
    }
}
