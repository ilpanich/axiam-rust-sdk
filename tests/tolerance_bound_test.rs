//! A tolerance or window above [`MAX_TOLERANCE`] is refused, never accepted or
//! silently replaced by the default.

#![cfg(all(feature = "rest", feature = "amqp"))]

use std::time::Duration;

use axiam_sdk::amqp::consumer::{ConsumerTarget, consume};
use axiam_sdk::amqp::reactor::ReactorConfig;
use axiam_sdk::client::AxiamClient;
use axiam_sdk::ssf::{SsfKeySource, SsfReceiver, SsfReceiverConfig};
use axiam_sdk::token::{DpopRequest, InMemoryJtiStore, verify_dpop_proof};
use axiam_sdk::webhook::{WebhookVerifyError, WebhookVerifyOptions, verify_webhook};
use axiam_sdk::{MAX_TOLERANCE, Sensitive};
use uuid::Uuid;

const OVER: Duration = Duration::from_secs(MAX_TOLERANCE.as_secs() + 1);

fn reactor(skew: Duration) -> Result<ReactorConfig, axiam_sdk::AxiamError> {
    ReactorConfig::builder()
        .amqp_url("amqps://broker.example.com:5671")
        .tenant_id(Uuid::new_v4())
        .reactor_id(Uuid::new_v4())
        .signing_key(Sensitive::new(Uuid::new_v4().as_bytes().repeat(2)))
        .freshness_skew(skew)
        .build()
}

#[test]
fn the_reactor_builder_refuses_an_oversized_skew() {
    for skew in [OVER, Duration::MAX] {
        let error = reactor(skew).expect_err("refused").to_string();
        assert!(error.contains("freshness_skew"), "{error}");
    }
    reactor(MAX_TOLERANCE).expect("the maximum itself is allowed");
}

#[tokio::test]
async fn the_consumer_refuses_an_oversized_skew_before_dialling() {
    for skew in [OVER, Duration::MAX] {
        let target = ConsumerTarget {
            tenant_id: "t",
            event_type: axiam_sdk::amqp::EventType::AuthzRequest,
        };
        let error = consume(
            "amqps://127.0.0.1:1",
            "q",
            Sensitive::new(Uuid::new_v4().as_bytes().repeat(2)),
            target,
            Some(skew),
            |_| async {},
        )
        .await
        .expect_err("refused")
        .to_string();
        assert!(error.contains("freshness_skew"), "{error}");
    }
}

#[test]
fn the_webhook_verifier_refuses_an_oversized_tolerance() {
    let secret = Sensitive::new(Uuid::new_v4().to_string());
    let header = "t=1,v1=00";
    for tolerance in [OVER, Duration::MAX] {
        let options = WebhookVerifyOptions::new().tolerance(tolerance);
        let error = verify_webhook(&secret, header, b"{}", &options).expect_err("refused");
        assert!(
            matches!(error, WebhookVerifyError::ToleranceTooLarge),
            "{error}"
        );
    }
}

#[test]
fn the_dpop_verifier_refuses_an_oversized_leeway() {
    let mut request = DpopRequest::new("POST", "https://rs.example.com/x", "token");
    request.leeway_secs = MAX_TOLERANCE.as_secs() + 1;
    let error = verify_dpop_proof("a.b.c", &request, &InMemoryJtiStore::new())
        .expect_err("refused")
        .to_string();
    assert!(error.contains("leeway_secs"), "{error}");
}

#[test]
fn the_ssf_receiver_refuses_an_oversized_replay_window() {
    let client = AxiamClient::builder()
        .base_url("https://axiam.example.com")
        .unwrap()
        .tenant_id(Uuid::new_v4())
        .build()
        .unwrap();
    for window in [OVER, Duration::MAX] {
        let mut config = SsfReceiverConfig::new(
            "https://axiam.example.com",
            "rp",
            SsfKeySource::JwksUri("https://axiam.example.com/oauth2/jwks".into()),
        );
        config.replay_window = window;
        let error = SsfReceiver::new(&client, config).expect_err("refused");
        assert!(error.to_string().contains("replay_window"), "{error}");
    }
}
