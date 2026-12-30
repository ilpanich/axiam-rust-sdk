//! CONTRACT.md §12.4 rule 2 (contract 1.76): a JWKS with several keys. The key
//! is selected by `kid`, never by its position. The access-token guard and the
//! logout token share the selection of the ID token and the SET.

#![cfg(feature = "rest")]

mod oidc_support;

use axiam_sdk::token::JwksVerifier;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use oidc_support::{
    LogoutTokenOptions, SigningKeyFixture, build_client, discovery_document, generate_signing_key,
    jwks_body, sign_guard_token, sign_logout_token, tenant_id,
};

async fn serve(server: &MockServer, keys: &[&SigningKeyFixture]) {
    Mock::given(method("GET"))
        .and(path("/oauth2/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body(keys)))
        .mount(server)
        .await;
}

async fn fetches(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == "/oauth2/jwks")
        .count()
}

fn token(key: &SigningKeyFixture) -> String {
    sign_guard_token(key, tenant_id())
}

#[tokio::test]
async fn the_guard_selects_either_of_two_keys_by_kid() {
    let server = MockServer::start().await;
    let (active, next) = (generate_signing_key("active"), generate_signing_key("next"));
    serve(&server, &[&active, &next]).await;
    let url = url::Url::parse(&server.uri()).unwrap();
    let verifier = JwksVerifier::new(reqwest::Client::new(), &url)
        .unwrap()
        .expect_tenant_id(tenant_id())
        .accept_any_tenant_audience();

    verifier.verify(&token(&next)).await.expect("second key");
    assert!(verifier.verify(&token(&active)).await.is_ok(), "first key");
    assert_eq!(fetches(&server).await, 1);

    let unlisted = generate_signing_key("unlisted");
    for _ in 0..3 {
        assert!(verifier.verify(&token(&unlisted)).await.is_err());
    }
    assert_eq!(fetches(&server).await, 2, "at most one re-fetch");
}

#[tokio::test]
async fn a_logout_token_of_either_key_verifies() {
    let server = MockServer::start().await;
    let (active, next) = (generate_signing_key("active"), generate_signing_key("next"));
    serve(&server, &[&active, &next]).await;
    let configuration = serde_json::from_value(discovery_document(&server.uri())).unwrap();
    let client = build_client(&server.uri(), false);

    for key in [&next, &active] {
        let token = sign_logout_token(key, LogoutTokenOptions::default());
        assert!(
            client
                .verify_logout_token(&token, &configuration)
                .await
                .is_ok()
        );
    }
    let unlisted = generate_signing_key("unlisted");
    let token = sign_logout_token(&unlisted, LogoutTokenOptions::default());
    assert!(
        client
            .verify_logout_token(&token, &configuration)
            .await
            .is_err()
    );
    assert_eq!(fetches(&server).await, 2, "at most one re-fetch");
}
