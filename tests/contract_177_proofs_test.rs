//! Contract 1.77: the proofs of the account's factors and links (§5.2 rule 4,
//! §24.1, §38.1 rule 20), the callback members (§12.1 rule 12e) and the PAT
//! (§20.2 rule 1), each by what the server receives.

#![cfg(feature = "rest")]

mod management_support;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use axiam_sdk::Sensitive;
use axiam_sdk::oidc::CallbackReturn;
use axiam_sdk::rest::{LinkProof, SecondFactorProof};
use management_support::{EXAMPLE_ID, logged_in_client};

fn secret(text: &str) -> Sensitive<String> {
    Sensitive::new(text.to_string())
}

async fn refusing(server: &MockServer, verb: &str, at: &str) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "authentication_failed"})),
        )
        .mount(server)
        .await;
}

async fn received(server: &MockServer, at: &str) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == at)
        .collect()
}

/// The bodies sent to `at`: one for each call, so a `401` was not re-sent.
async fn bodies(server: &MockServer, at: &str) -> Vec<Value> {
    received(server, at)
        .await
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

#[tokio::test]
async fn the_mfa_removals_carry_both_proofs_and_are_sent_once() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let user: uuid::Uuid = EXAMPLE_ID.parse().unwrap();
    let delete = format!("/api/v1/users/{user}/mfa-methods/totp");
    let reset = format!("/api/v1/users/{user}/reset-mfa");
    refusing(&server, "DELETE", &delete).await;
    refusing(&server, "POST", &reset).await;

    let token = LinkProof::step_up_token(secret("st"));
    let factor = SecondFactorProof::webauthn(secret("state"), json!({"id": "c"}));
    let users = client.users();
    users
        .delete_mfa_method_with_proof(user, "totp", Some(&token), Some(&factor))
        .await
        .unwrap_err();
    users
        .reset_mfa_with_proof(user, None, Some(&SecondFactorProof::totp(secret("1"))))
        .await
        .unwrap_err();

    assert_eq!(
        bodies(&server, &delete).await,
        [json!({"step_up_token": "st",
                "factor_proof": {"state_token": "state", "response": {"id": "c"}}})]
    );
    assert_eq!(
        bodies(&server, &reset).await,
        [json!({"factor_proof": {"totp_code": "1"}})]
    );
}

#[tokio::test]
async fn webauthn_step_up_start_sends_no_body_and_the_finish_carries_the_proof() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let start = "/api/v1/auth/webauthn/step-up/start";
    let finish = "/api/v1/auth/webauthn/register/finish";
    Mock::given(method("POST"))
        .and(path(start))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"options": {"publicKey": {}}, "challenge": {}, "state_token": "state"}),
        ))
        .mount(&server)
        .await;
    refusing(&server, "POST", finish).await;

    // The answer's shape is `register/start`'s, whose decoding has its own tests.
    let _ = client.webauthn_step_up_start().await;
    let sent = received(&server, start).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].body.is_empty());

    client
        .webauthn_register_finish_with_proof(
            &secret("s"),
            "key",
            json!({}),
            Some(&LinkProof::password(secret("pw"))),
            Some(&SecondFactorProof::totp(secret("1"))),
        )
        .await
        .unwrap_err();
    assert_eq!(
        bodies(&server, finish).await,
        [
            json!({"state_token": "s", "credential_name": "key", "response": {},
                "current_password": "pw", "factor_proof": {"totp_code": "1"}})
        ]
    );
}

#[tokio::test]
async fn provider_links_carry_the_factor_and_the_callback_members() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let base = "/api/v1/users/me/federation-links";
    let id: uuid::Uuid = EXAMPLE_ID.parse().unwrap();
    let start = format!("{base}/start");
    let unlink = format!("{base}/{id}");
    let accept = format!("{base}/offer/complete");
    let complete = format!("{base}/complete");
    let step_up = format!("{base}/step-up/complete");
    for (verb, at) in [
        ("POST", &start),
        ("DELETE", &unlink),
        ("POST", &accept),
        ("POST", &complete),
        ("POST", &step_up),
    ] {
        refusing(&server, verb, at).await;
    }
    let proof = LinkProof::password(secret("pw"));
    let factor = SecondFactorProof::totp(secret("1"));
    let came_back = CallbackReturn {
        callback_config_id: Some("cfg".into()),
        iss: Some("https://idp.example".into()),
    };

    client
        .start_provider_link_with_factor(id, "https://app.example/cb", &proof, &factor, None)
        .await
        .unwrap_err();
    client
        .unlink_provider_with_factor(id, &proof, &factor)
        .await
        .unwrap_err();
    client
        .accept_provider_link_offer_with_factor(&secret("offer"), None, &factor)
        .await
        .unwrap_err();
    client
        .complete_provider_link_with_return("s", &secret("c"), came_back.clone())
        .await
        .unwrap_err();
    client
        .complete_provider_link_step_up_with_return("s", &secret("c"), came_back)
        .await
        .unwrap_err();
    client
        .complete_provider_link("s", &secret("c"))
        .await
        .unwrap_err();

    let factor = json!({"totp_code": "1"});
    assert_eq!(
        bodies(&server, &start).await,
        [
            json!({"federation_config_id": id, "redirect_uri": "https://app.example/cb",
                "current_password": "pw", "factor_proof": factor})
        ]
    );
    assert_eq!(
        bodies(&server, &unlink).await,
        [json!({"current_password": "pw", "factor_proof": factor})]
    );
    assert_eq!(
        bodies(&server, &accept).await,
        [json!({"offer": "offer", "factor_proof": factor})]
    );
    let returned = json!({"state": "s", "code": "c", "callback_config_id": "cfg",
                          "iss": "https://idp.example"});
    assert_eq!(
        bodies(&server, &complete).await,
        [returned.clone(), json!({"state": "s", "code": "c"})]
    );
    assert_eq!(bodies(&server, &step_up).await, [returned]);
}

/// §20.2 rule 1: a signed-in client sends the PAT and nothing of its session.
#[tokio::test]
async fn the_pat_is_the_only_credential_of_a_protection_call() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let id: uuid::Uuid = EXAMPLE_ID.parse().unwrap();
    let at = format!("/uma2/rreg/resource_set/{id}");
    refusing(&server, "GET", &at).await;
    refusing(&server, "DELETE", &at).await;

    let pat = secret("the-pat");
    client.uma_read_resource(&pat, id).await.unwrap_err();
    client.uma_delete_resource(&pat, id).await.unwrap_err();

    let sent = received(&server, &at).await;
    assert_eq!(sent.len(), 2, "a 401 starts no refresh and no replay");
    for request in sent {
        assert_eq!(request.headers["authorization"], "Bearer the-pat");
        assert!(!request.headers.contains_key("cookie"));
        assert!(!request.headers.contains_key("x-csrf-token"));
    }
    assert!(received(&server, "/api/v1/auth/refresh").await.is_empty());
}
