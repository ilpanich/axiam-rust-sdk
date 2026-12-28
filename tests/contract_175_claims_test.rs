//! Contract 1.75, CONTRACT.md §10.1 rule 13 and the tolerance rule: a token
//! needs a subject, and time claims that cannot overflow.

#![cfg(feature = "rest")]

mod guard_support;

use guard_support::*;
use serde_json::{Value, json};

async fn accepts(member: &str, value: Value) -> bool {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.jwk()]).await;
    let verifier = verifier.expect_audience("axiam:user");
    let token = key.sign(&with(claims(), member, value));
    verifier.verify(&token).await.is_ok()
}

#[tokio::test]
async fn an_empty_or_non_string_subject_is_refused() {
    for sub in [json!(""), json!(null), json!(12)] {
        assert!(!accepts("sub", sub.clone()).await, "sub {sub} accepted");
    }
}

#[tokio::test]
async fn an_out_of_range_time_claim_is_refused() {
    for member in ["exp", "nbf", "iat"] {
        for value in [json!(i64::MAX), json!(1_u64 << 53), json!(1e300), json!(-1)] {
            assert!(
                !accepts(member, value.clone()).await,
                "{member} {value} accepted"
            );
        }
    }
}

#[tokio::test]
async fn a_time_claim_is_any_finite_number_and_never_a_string() {
    for member in ["exp", "nbf", "iat"] {
        let value = if member == "exp" {
            now() + 300
        } else {
            now() - 1
        };
        assert!(
            accepts(member, json!(value as f64)).await,
            "{member} as an integral float refused"
        );
        for bad in [json!("1"), json!(-0.5), Value::Null] {
            assert!(
                !accepts(member, bad.clone()).await,
                "{member} {bad} accepted"
            );
        }
    }
    assert!(accepts("exp", json!(253_402_300_799_i64)).await);
}

// RFC 7519 allows fractions. Where whole seconds are needed they round so that
// the token never lives longer: `exp` down, `nbf` and `iat` up.
#[tokio::test]
async fn a_fractional_time_claim_is_accepted_and_rounded_inwards() {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.jwk()]).await;
    let verifier = verifier.expect_audience("axiam:user");
    let (exp, iat) = (now() + 300, now() - 10);
    let token = with(claims(), "exp", json!(exp as f64 + 0.9));
    let token = with(token, "iat", json!(iat as f64 + 0.1));
    let claims = verifier
        .verify(&key.sign(&with(token, "nbf", json!(iat as f64 + 0.5))))
        .await
        .expect("fractions are valid");
    assert_eq!((claims.exp, claims.iat), (exp, Some(iat + 1)));
}

#[tokio::test]
async fn a_permission_entry_exp_follows_the_same_rule() {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.jwk()]).await;
    let verifier = verifier
        .expect_audience("axiam:user")
        .accept_permission_tokens();
    let token = |exp: Value| {
        let entry = json!({"resource_id": TENANT, "resource_scopes": [], "exp": exp});
        key.sign(&with(claims(), "permissions", json!([entry])))
    };
    for exp in [json!((now() + 300) as f64 + 0.5), json!(1e10)] {
        let claims = verifier.verify(&token(exp)).await.expect("integral");
        assert_eq!(claims.permissions.unwrap().len(), 1);
    }
    for exp in [json!(-1), json!(1e300), json!("9999999999")] {
        assert!(verifier.verify(&token(exp.clone())).await.is_err(), "{exp}");
    }
}
