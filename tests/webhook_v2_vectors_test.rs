//! CONTRACT.md §13.3 rules 9 to 11 (contract 1.75): every case of
//! `testdata/webhook-signature-vectors.json`.

#![cfg(any(feature = "rest", feature = "amqp"))]

use axiam_sdk::Sensitive;
use axiam_sdk::webhook::{
    WebhookEvent, WebhookSignatureVersion, WebhookVerifyError, WebhookVerifyOptions, verify_webhook,
};
use serde_json::Value;

struct Vector {
    name: String,
    secret: Sensitive<String>,
    now: i64,
    require_v2: bool,
    header: String,
    delivery: Option<String>,
    event: Option<String>,
    body: Vec<u8>,
    accept: bool,
    signed_by: Option<String>,
}

impl Vector {
    fn verify_with<'a>(
        &'a self,
        header: &str,
        delivery: Option<&'a str>,
        event: Option<&'a str>,
    ) -> Result<WebhookEvent<'a>, WebhookVerifyError> {
        let mut options = WebhookVerifyOptions::new()
            .now(self.now)
            .require_v2(self.require_v2);
        if let Some(delivery) = delivery {
            options = options.delivery_id(delivery);
        }
        if let Some(event) = event {
            options = options.event_type(event);
        }
        verify_webhook(&self.secret, header, &self.body, &options)
    }

    fn verify(&self) -> Result<WebhookEvent<'_>, WebhookVerifyError> {
        self.verify_with(
            &self.header,
            self.delivery.as_deref(),
            self.event.as_deref(),
        )
    }
}

fn vectors() -> Vec<Vector> {
    let file: Value =
        serde_json::from_str(include_str!("../testdata/webhook-signature-vectors.json")).unwrap();
    let text = |v: &Value| v.as_str().map(str::to_owned);
    file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Vector {
            name: text(&c["name"]).unwrap(),
            secret: Sensitive::new(text(&c["secret"]).unwrap()),
            now: c["now"].as_i64().unwrap(),
            require_v2: c["require_v2"].as_bool().unwrap(),
            header: text(&c["signature_header"]).unwrap(),
            delivery: text(&c["delivery_header"]),
            event: text(&c["event_header"]),
            body: hex::decode(c["body_hex"].as_str().unwrap()).unwrap(),
            accept: c["expect"] == "accept",
            signed_by: text(&c["signed_by"]),
        })
        .collect()
}

fn named(name: &str) -> Vector {
    vectors().into_iter().find(|v| v.name == name).unwrap()
}

#[test]
fn every_vector_is_decided_as_stated_and_returns_only_signed_values() {
    let all = vectors();
    assert_eq!(all.len(), 17);
    for v in &all {
        let outcome = v.verify();
        assert_eq!(outcome.is_ok(), v.accept, "{}: {outcome:?}", v.name);
        let Ok(event) = outcome else { continue };
        assert_eq!(event.body, v.body.as_slice(), "{}", v.name);
        match event.signature_version {
            WebhookSignatureVersion::V2 => {
                assert_eq!(v.signed_by.as_deref(), Some("v2"), "{}", v.name);
                assert_eq!(event.delivery_id, v.delivery.as_deref(), "{}", v.name);
                assert_eq!(event.event_type, v.event.as_deref(), "{}", v.name);
            }
            _ => {
                assert_eq!(v.signed_by.as_deref(), Some("v1"), "{}", v.name);
                assert_eq!(event.delivery_id, None, "{}", v.name);
                let body: Value = serde_json::from_slice(&v.body).unwrap();
                assert_eq!(event.event_type, body["event"].as_str(), "{}", v.name);
            }
        }
    }
}

#[test]
fn a_value_outside_visible_ascii_or_too_long_is_refused() {
    let v = named("mixed");
    let long_delivery = "a".repeat(129);
    let long_event = "a".repeat(256);
    for bad in ["", " ", "a b", "a\nb", "é", &long_delivery] {
        let outcome = v.verify_with(&v.header, Some(bad), v.event.as_deref());
        assert_eq!(
            outcome.map(|_| ()),
            Err(WebhookVerifyError::SignatureMismatch),
            "{bad:?}"
        );
    }
    for bad in ["", "a\tb", &long_event] {
        let outcome = v.verify_with(&v.header, v.delivery.as_deref(), Some(bad));
        assert!(outcome.is_err(), "{bad:?}");
    }
}

#[test]
fn an_unusable_v2_is_not_fallen_back_from() {
    let v = named("v1_only_default");
    for bad in ["v2=", "v2=zz", "v2=00"] {
        let header = format!("{},{bad}", v.header);
        let outcome = v.verify_with(&header, v.delivery.as_deref(), v.event.as_deref());
        assert!(outcome.is_err(), "{bad}");
    }
}

#[test]
fn the_second_of_two_signatures_may_match_and_a_bad_one_stops_nothing() {
    let v = named("mixed");
    let header = v
        .header
        .replace(",v1=", &format!(",v1=zz,v1={},v1=", "0".repeat(64)))
        .replace(",v2=", &format!(",v2=zz,v2={},v2=", "0".repeat(128)));
    let event = v
        .verify_with(&header, v.delivery.as_deref(), v.event.as_deref())
        .unwrap();
    assert_eq!(event.signature_version, WebhookSignatureVersion::V2);
}

#[test]
fn a_failure_names_neither_the_secret_nor_an_expected_value() {
    let wrong = named("wrong_v2_good_v1");
    let mixed = named("mixed");
    let expected = mixed.header.split("v2=").nth(1).unwrap();
    let error = wrong.verify().unwrap_err();
    let rendered = format!("{error} / {error:?}");
    assert!(!rendered.contains(expected));
    assert!(!rendered.contains(wrong.secret.expose()));
}
