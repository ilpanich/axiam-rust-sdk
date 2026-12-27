//! Contract 1.75, CONTRACT.md §8 rule 1: an empty AMQP signing key is refused.

#![cfg(feature = "amqp")]

use axiam_sdk::Sensitive;
use axiam_sdk::amqp::{ConsumerTarget, EventType, consume, sign_payload, verify_payload};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;

/// The empty key this file is about.
fn empty_key() -> Vec<u8> {
    Vec::new()
}

#[test]
fn verifying_with_an_empty_key_fails() {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&empty_key()).unwrap();
    mac.update(b"{}");
    let forged = hex::encode(mac.finalize().into_bytes());
    let error = verify_payload(&empty_key(), b"{}", &forged).unwrap_err();
    assert!(error.to_string().contains("signing_key"), "{error}");
    assert!(sign_payload(&empty_key(), b"{}").is_err());
}

#[tokio::test]
async fn a_consumer_with_an_empty_key_is_refused_before_connecting() {
    // Nothing listens on port 1: a refusal naming the key proves no dial.
    let error = consume(
        "amqps://127.0.0.1:1/%2f?connection_timeout=2000",
        "queue",
        Sensitive::new(empty_key()),
        ConsumerTarget {
            tenant_id: &Uuid::new_v4().to_string(),
            event_type: EventType::AuthzRequest,
        },
        None,
        |_| async {},
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("signing_key"), "{error}");
}

#[cfg(feature = "reactor-macros")]
#[test]
fn a_reactor_with_an_empty_key_is_refused_when_built() {
    let error = axiam_sdk::amqp::reactor::ReactorConfig::builder()
        .amqp_url("amqps://broker.example.com/%2f")
        .tenant_id(Uuid::new_v4())
        .reactor_id(Uuid::new_v4())
        .signing_key(Sensitive::new(empty_key()))
        .build()
        .unwrap_err();
    assert!(error.to_string().contains("empty"), "{error}");
}

#[cfg(feature = "reactor-macros")]
#[test]
fn the_reactor_primitives_refuse_an_empty_key() {
    use axiam_sdk::amqp::reactor::{EventRejection, verify_event};
    let body = serde_json::json!({});
    let skew = chrono::Duration::seconds(300);
    assert_eq!(
        verify_event(&body, &empty_key(), chrono::Utc::now(), skew),
        Err(EventRejection::EmptySigningKey)
    );
}
