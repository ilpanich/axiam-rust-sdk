//! Contract 1.75, CONTRACT.md §12.4 rule 1: a JWK whose `alg` is not EdDSA is
//! not a key.

#![cfg(feature = "rest")]

mod guard_support;

use guard_support::*;
use serde_json::{Value, json};

async fn verifies_with(jwk_alg: Value) -> bool {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![with(key.bare_jwk(), "alg", jwk_alg)]).await;
    let verifier = verifier.expect_audience("axiam:user");
    verifier.verify(&key.sign(&claims())).await.is_ok()
}

#[tokio::test]
async fn a_key_naming_another_algorithm_verifies_nothing() {
    for alg in [
        json!("ES256"),
        json!(""),
        json!(null),
        json!(7),
        json!("eddsa"),
    ] {
        assert!(!verifies_with(alg.clone()).await, "alg {alg} was used");
    }
}

#[tokio::test]
async fn a_key_without_an_alg_member_verifies() {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.bare_jwk()]).await;
    let verifier = verifier.expect_audience("axiam:user");
    verifier
        .verify(&key.sign(&claims()))
        .await
        .expect("implied by crv");
}

#[tokio::test]
async fn an_entry_of_an_unknown_key_type_leaves_the_set_usable() {
    let key = Key::generate();
    let other = json!({"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AA"});
    let (server, verifier) = verifier(vec![other, key.jwk()]).await;
    let verifier = verifier.expect_audience("axiam:user");
    verifier
        .verify(&key.sign(&claims()))
        .await
        .expect("the Ed25519 key");

    let header = json!({"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "pq"});
    let fetches = server.received_requests().await.unwrap().len();
    assert!(
        verifier
            .verify(&key.sign_with_header(&header, &claims()))
            .await
            .is_err()
    );
    assert_eq!(server.received_requests().await.unwrap().len(), fetches);
}
