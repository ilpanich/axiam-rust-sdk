//! CONTRACT.md §32.7 (contract 1.77): SETs that need a key share one fetch, and a caller
//! that cancels `verify_set` is not a failed fetch.

#![cfg(feature = "rest")]

use std::time::Duration;

use axiam_sdk::client::AxiamClient;
use axiam_sdk::ssf::{SsfKeySource, SsfReceiver, SsfReceiverConfig};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn ten_aborted_pushes_then_a_genuine_one_make_one_fetch() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/conformance-vectors.json"
    );
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let jws = &vectors["groups"]["jws"];
    let set = jws["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "set" && c["expect"] == "accept")
        .expect("an accepted SET");

    let server = MockServer::start().await;
    let slow = Duration::from_millis(500);
    Mock::given(method("GET"))
        .and(path("/.well-known/ssf-configuration"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"issuer": jws["issuer"],
                                      "jwks_uri": format!("{}/jwks", server.uri())}))
                .set_delay(slow),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(set["jwks"].clone()))
        .mount(&server)
        .await;

    let client = AxiamClient::builder()
        .base_url(server.uri())
        .unwrap()
        .tenant_id(uuid::Uuid::new_v4())
        .build()
        .unwrap();
    let config = SsfReceiverConfig::new(
        jws["issuer"].as_str().unwrap(),
        jws["audience"]["set"].as_str().unwrap(),
        SsfKeySource::DiscoveryUrl(format!("{}/.well-known/ssf-configuration", server.uri())),
    );
    let now = jws["now"].as_u64().unwrap();
    let receiver = std::sync::Arc::new(
        SsfReceiver::new(&client, config)
            .unwrap()
            .with_clock(move || std::time::UNIX_EPOCH + Duration::from_secs(now)),
    );
    let token = set["token"].as_str().unwrap().to_owned();
    for _ in 0..10 {
        let (receiver, token) = (receiver.clone(), token.clone());
        let push = tokio::spawn(async move { receiver.verify_set(&token).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        push.abort();
        let _ = push.await;
    }
    receiver.verify_set(&token).await.expect("the genuine SET");
    let discoveries = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().starts_with("/.well-known"))
        .count();
    assert_eq!(discoveries, 1);
}
