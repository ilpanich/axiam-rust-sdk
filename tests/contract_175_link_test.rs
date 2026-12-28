//! Contract 1.75, provider linking: confirming with a provider (CONTRACT.md
//! §38), the choice of proof, and the link offer a refused sign-in carries
//! (§38.3).

mod management_support;

use std::sync::{Arc, LazyLock, Mutex};

use axiam_sdk::client::AxiamClient;
use axiam_sdk::oidc::{
    SsoCompleteHandoffParams, SsoCompleteOauth2Params, SsoCompleteParams, SsoStartParams,
};
use axiam_sdk::rest::LinkProof;
use axiam_sdk::{AuthzKind, AxiamError, Sensitive};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use management_support::{
    EXAMPLE_ID, anonymous_client, issue_test_access_token, jwks_body, logged_in_client,
};

const LINKS: &str = "/api/v1/users/me/federation-links";
const OFFERS: &str = "/api/v1/auth/federation/link-offer";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

static PASSWORD: LazyLock<String> = LazyLock::new(random);
static TOKEN: LazyLock<String> = LazyLock::new(random);
static CODE: LazyLock<String> = LazyLock::new(random);
static OFFER: LazyLock<String> = LazyLock::new(random);

fn secrets() -> [&'static str; 4] {
    [&PASSWORD, &TOKEN, &CODE, &OFFER]
}

fn secret(value: &str) -> Sensitive<String> {
    Sensitive::new(value.to_string())
}

fn link_json() -> Value {
    json!({"id": EXAMPLE_ID, "federation_config_id": EXAMPLE_ID, "provider_name": "Google",
           "provider_kind": "google", "external_account": "ann@example.com",
           "created_at": "2026-12-27T00:00:00Z"})
}

fn result_json() -> Value {
    json!({"link": link_json(), "already_linked": false})
}

fn start_json() -> Value {
    json!({"authorize_url": "https://idp.example/a", "state": "st", "expires_in_secs": 600})
}

fn described() -> Value {
    json!({"provider_name": "Google", "provider_kind": "later", "federation_config_id": EXAMPLE_ID,
           "external_account": "ann@example.com", "external_name": "Ann", "email": "ann@example.com",
           "org_slug": "globex", "tenant_slug": "acme", "expires_in_secs": 900})
}

fn id() -> Uuid {
    Uuid::parse_str(EXAMPLE_ID).unwrap()
}

/// Answer `verb route` once per call from a fresh mount, recording requests.
async fn mount(
    server: &MockServer,
    verb: &str,
    route: &str,
    response: ResponseTemplate,
) -> Arc<Mutex<Vec<Request>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(move |r: &Request| {
            sink.lock().unwrap().push(r.clone());
            response.clone()
        })
        .with_priority(1)
        .mount(server)
        .await;
    seen
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

fn last_body(seen: &Arc<Mutex<Vec<Request>>>) -> Value {
    serde_json::from_slice(&seen.lock().unwrap().last().expect("a request").body).expect("JSON")
}

#[tokio::test]
async fn the_step_up_operations_have_their_exact_shapes() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let start = mount(
        &server,
        "POST",
        &format!("{LINKS}/step-up/start"),
        ok(start_json()),
    )
    .await;
    let complete = mount(
        &server,
        "POST",
        &format!("{LINKS}/step-up/complete"),
        ok(json!({"step_up_token": *TOKEN, "expires_in_secs": 300})),
    )
    .await;

    let started = client
        .start_provider_link_step_up(id(), "https://app/cb?x=1")
        .await
        .expect("start");
    assert_eq!(
        last_body(&start),
        json!({"link_id": EXAMPLE_ID, "redirect_uri": "https://app/cb?x=1"})
    );
    let done = client
        .complete_provider_link_step_up(&started.state, &secret(&CODE))
        .await
        .expect("complete");
    assert_eq!(last_body(&complete), json!({"state": "st", "code": *CODE}));
    assert_eq!(done.step_up_token.expose(), TOKEN.as_str());
    assert_eq!(done.expires_in_secs, 300);
    assert!(!format!("{done:?}").contains(TOKEN.as_str()));
}

#[tokio::test]
async fn a_proof_sends_exactly_one_member() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let start = mount(&server, "POST", &format!("{LINKS}/start"), ok(start_json())).await;
    let unlink = mount(
        &server,
        "DELETE",
        &format!("{LINKS}/{EXAMPLE_ID}"),
        ResponseTemplate::new(204),
    )
    .await;
    let accept = mount(
        &server,
        "POST",
        &format!("{LINKS}/offer/complete"),
        ok(result_json()),
    )
    .await;

    for (proof, member, value) in [
        (
            LinkProof::password(secret(&PASSWORD)),
            "current_password",
            PASSWORD.as_str(),
        ),
        (
            LinkProof::step_up_token(secret(&TOKEN)),
            "step_up_token",
            TOKEN.as_str(),
        ),
    ] {
        let mut expected = json!({"federation_config_id": EXAMPLE_ID, "redirect_uri": "r"});
        expected[member] = json!(value);
        client
            .start_provider_link_with_proof(id(), "r", &proof, None)
            .await
            .expect("start");
        assert_eq!(last_body(&start), expected);
        client
            .start_provider_link_with_proof(id(), "r", &proof, Some(&secret("invite")))
            .await
            .expect("start");
        expected["invitation_token"] = json!("invite");
        assert_eq!(last_body(&start), expected);

        client
            .unlink_provider_with_proof(id(), &proof)
            .await
            .expect("unlink");
        let mut only = json!({});
        only[member] = json!(value);
        assert_eq!(last_body(&unlink), only);

        let linked = client
            .accept_provider_link_offer(&secret(&OFFER), Some(&proof))
            .await
            .expect("accept");
        let mut body = json!({"offer": *OFFER});
        body[member] = json!(value);
        assert_eq!(last_body(&accept), body);
        assert_eq!(linked.link.external_account, "ann@example.com");
        assert!(!format!("{proof:?}").contains(value));
    }
    client
        .accept_provider_link_offer(&secret(&OFFER), None)
        .await
        .expect("accept");
    assert_eq!(last_body(&accept), json!({"offer": *OFFER}));
}

#[tokio::test]
async fn the_released_operations_send_the_same_bytes() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let start = mount(&server, "POST", &format!("{LINKS}/start"), ok(start_json())).await;
    let complete = mount(
        &server,
        "POST",
        &format!("{LINKS}/complete"),
        ok(result_json()),
    )
    .await;
    let unlink = mount(
        &server,
        "DELETE",
        &format!("{LINKS}/{EXAMPLE_ID}"),
        ResponseTemplate::new(204),
    )
    .await;
    client
        .start_provider_link(id(), "r", &secret(&PASSWORD), None)
        .await
        .expect("start");
    client
        .complete_provider_link("s", &secret("c"))
        .await
        .expect("complete");
    client
        .unlink_provider(id(), &secret(&PASSWORD))
        .await
        .expect("unlink");
    let bytes = |seen: &Arc<Mutex<Vec<Request>>>| {
        String::from_utf8(seen.lock().unwrap()[0].body.clone()).unwrap()
    };
    assert_eq!(
        bytes(&start),
        format!(
            r#"{{"federation_config_id":"{EXAMPLE_ID}","redirect_uri":"r","current_password":"{}"}}"#,
            PASSWORD.as_str()
        )
    );
    assert_eq!(bytes(&complete), r#"{"state":"s","code":"c"}"#);
    assert_eq!(
        bytes(&unlink),
        format!(r#"{{"current_password":"{}"}}"#, PASSWORD.as_str())
    );
}

#[tokio::test]
async fn the_offer_is_described_and_declined_without_a_session() {
    let server = MockServer::start().await;
    let client = anonymous_client(&server.uri());
    let describe = mount(&server, "POST", OFFERS, ok(described())).await;
    let decline = mount(
        &server,
        "POST",
        &format!("{OFFERS}/decline"),
        ResponseTemplate::new(204),
    )
    .await;

    let offer = client
        .get_provider_link_offer(&secret(&OFFER))
        .await
        .expect("describe");
    assert_eq!(last_body(&describe), json!({"offer": *OFFER}));
    assert_eq!(offer.provider_kind, "later");
    assert_eq!(offer.federation_config_id, Some(id()));
    assert_eq!(offer.external_account, "ann@example.com");
    assert_eq!(offer.external_name.as_deref(), Some("Ann"));
    assert_eq!(offer.tenant_slug.as_deref(), Some("acme"));
    assert_eq!(
        (offer.org_slug.as_str(), offer.expires_in_secs),
        ("globex", 900)
    );
    client
        .decline_provider_link_offer(&secret(&OFFER))
        .await
        .expect("decline");
    assert_eq!(last_body(&decline), json!({"offer": *OFFER}));
}

#[tokio::test]
async fn the_listing_decodes_with_and_without_the_new_members() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    mount(
        &server,
        "GET",
        LINKS,
        ok(json!({"links": [link_json()], "providers": []})),
    )
    .await;
    let old = client.list_my_provider_links().await.expect("list");
    assert_eq!((old.step_up, old.first_password), (None, None));
    assert_eq!(old.links[0].can_step_up, None);
    assert!(!old.managed);

    for (step_up, first, can) in [
        ("password", "reset_mail", true),
        ("a_method_added_later", "a_route_added_later", false),
    ] {
        server.reset().await;
        let mut link = link_json();
        link["can_step_up"] = json!(can);
        mount(
            &server,
            "GET",
            LINKS,
            ok(json!({"links": [link], "providers": [], "step_up": step_up,
                      "first_password": first})),
        )
        .await;
        let now = client.list_my_provider_links().await.expect("list");
        assert_eq!(now.step_up.as_deref(), Some(step_up));
        assert_eq!(now.first_password.as_deref(), Some(first));
        assert_eq!(now.links[0].can_step_up, Some(can));
    }
}

async fn call(client: &AxiamClient, operation: usize) -> Result<(), AxiamError> {
    let password = LinkProof::password(secret(&PASSWORD));
    let token = LinkProof::step_up_token(secret(&TOKEN));
    let offer = secret(&OFFER);
    match operation {
        0 => client
            .start_provider_link_step_up(id(), "r")
            .await
            .map(drop),
        1 => client
            .complete_provider_link_step_up("s", &secret(&CODE))
            .await
            .map(drop),
        2 => client
            .start_provider_link_with_proof(id(), "r", &password, None)
            .await
            .map(drop),
        3 => client.unlink_provider_with_proof(id(), &token).await,
        4 => client.get_provider_link_offer(&offer).await.map(drop),
        5 => client.decline_provider_link_offer(&offer).await,
        _ => client
            .accept_provider_link_offer(&offer, Some(&password))
            .await
            .map(drop),
    }
}

#[tokio::test]
async fn a_refusal_is_sent_once_and_names_its_reason() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let routes = [
        ("POST", format!("{LINKS}/step-up/start")),
        ("POST", format!("{LINKS}/step-up/complete")),
        ("POST", format!("{LINKS}/start")),
        ("DELETE", format!("{LINKS}/{EXAMPLE_ID}")),
        ("POST", OFFERS.to_string()),
        ("POST", format!("{OFFERS}/decline")),
        ("POST", format!("{LINKS}/offer/complete")),
    ];
    let refusals: [(u16, &str, Option<&str>); 10] = [
        (400, "validation_error", None),
        (401, "authentication_failed", None),
        (401, "x", Some("link_offer_invalid")),
        (403, "step_up_required", None),
        (403, "step_up_required", Some("current_password")),
        (
            403,
            "step_up_unavailable",
            Some("provider_cannot_prove_sign_in"),
        ),
        (403, "step_up_unavailable", Some("sign_in_time_missing")),
        (403, "step_up_unavailable", Some("sign_in_too_old")),
        (404, "not_found", None),
        (409, "conflict", Some("signed_in_to_another_account")),
    ];
    for (operation, (verb, route)) in routes.iter().enumerate() {
        for (status, error, reason) in refusals {
            server.reset().await;
            let mut body = json!({"error": error, "message": "said"});
            if let Some(reason) = reason {
                body["reason_code"] = json!(reason);
            }
            mount(
                &server,
                verb,
                route,
                ResponseTemplate::new(status).set_body_json(body),
            )
            .await;

            let err = call(&client, operation).await.expect_err("refused");

            let at = format!("{operation} {status} {reason:?}: {err:?}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1, "{at}");
            match status {
                400 => assert!(matches!(err, AxiamError::Network { .. }), "{at}"),
                401 => assert!(matches!(err, AxiamError::Auth { .. }), "{at}"),
                404 => assert!(err.is_not_found(), "{at}"),
                409 => assert!(
                    matches!(
                        err,
                        AxiamError::Authz {
                            kind: AuthzKind::Conflict,
                            ..
                        }
                    ),
                    "{at}"
                ),
                _ => assert!(matches!(err, AxiamError::Authz { .. }), "{at}"),
            }
            if status != 400 {
                assert_eq!(err.error_code(), Some(error), "{at}");
                assert_eq!(err.reason_code(), reason, "{at}");
                assert_eq!(err.server_message(), Some("said"), "{at}");
            }
            for secret in secrets() {
                assert!(!format!("{err} {err:?}").contains(secret), "{at}");
            }
        }
    }
}

/// §38.5 test 11.
#[tokio::test]
async fn an_account_whose_links_a_provider_manages() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    mount(
        &server,
        "GET",
        LINKS,
        ok(json!({"links": [], "providers": [], "managed": true})),
    )
    .await;
    assert!(client.list_my_provider_links().await.expect("list").managed);

    for (operation, verb, route) in [
        (2, "POST", format!("{LINKS}/start")),
        (3, "DELETE", format!("{LINKS}/{EXAMPLE_ID}")),
        (6, "POST", format!("{LINKS}/offer/complete")),
    ] {
        server.reset().await;
        let body = json!({"error": "step_up_unavailable", "message": "said",
                          "reason_code": "managed_by_provider"});
        mount(
            &server,
            verb,
            &route,
            ResponseTemplate::new(403).set_body_json(body),
        )
        .await;

        let err = call(&client, operation).await.expect_err("refused");

        assert!(matches!(err, AxiamError::Authz { .. }), "{err:?}");
        assert_eq!(err.error_code(), Some("step_up_unavailable"));
        assert_eq!(err.reason_code(), Some("managed_by_provider"));
        assert_eq!(err.server_message(), Some("said"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    // Nothing is refused locally: an administrator's invitation still works.
    server.reset().await;
    let start = mount(&server, "POST", &format!("{LINKS}/start"), ok(start_json())).await;
    client
        .start_provider_link(id(), "r", &secret("pw"), Some(&secret("invitation")))
        .await
        .expect("an invitation is still sent");
    assert_eq!(last_body(&start)["invitation_token"], json!("invitation"));
}

async fn sign_in(client: &AxiamClient, operation: usize) -> Result<(), AxiamError> {
    match operation {
        0 => client
            .sso_complete(SsoCompleteParams {
                state: "s".into(),
                code: "c".into(),
            })
            .await
            .map(drop),
        1 => client
            .sso_complete_oauth2(SsoCompleteOauth2Params {
                state: "s".into(),
                code: "c".into(),
            })
            .await
            .map(drop),
        _ => client
            .sso_complete_handoff(SsoCompleteHandoffParams { code: "c".into() })
            .await
            .map(drop),
    }
}

const SIGN_INS: [&str; 3] = [
    "/api/v1/auth/federation/oidc/callback",
    "/api/v1/auth/federation/oauth2/callback",
    "/api/v1/auth/federation/handoff",
];

#[tokio::test]
async fn a_refused_sign_in_carries_the_link_offer() {
    let server = MockServer::start().await;
    let client = anonymous_client(&server.uri());
    for (operation, route) in SIGN_INS.iter().enumerate() {
        server.reset().await;
        mount(
            &server,
            "POST",
            route,
            ResponseTemplate::new(409).set_body_json(
                json!({"error": "conflict", "message": "An account exists.", "link_offer": *OFFER}),
            ),
        )
        .await;
        let err = sign_in(&client, operation).await.expect_err("409");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "{route}"
        );
        assert_eq!(err.link_offer().expect("offer").expose(), OFFER.as_str());
        assert_eq!(err.server_message(), Some("An account exists."));
        assert!(
            !format!("{err} {err:?}").contains(OFFER.as_str()),
            "{err:?}"
        );

        server.reset().await;
        mount(
            &server,
            "POST",
            route,
            ResponseTemplate::new(409).set_body_json(json!({"error": "conflict", "message": "m"})),
        )
        .await;
        let err = sign_in(&client, operation).await.expect_err("409");
        assert!(err.link_offer().is_none());
    }
}

#[tokio::test]
async fn the_binding_cookie_survives_the_sign_in_between() {
    let server = MockServer::start().await;
    let client = anonymous_client(&server.uri());
    mount(
        &server,
        "POST",
        "/api/v1/auth/federation/oidc/start",
        ok(start_json()).append_header("Set-Cookie", "axiam_fed_bind=bind-1; Path=/; HttpOnly"),
    )
    .await;
    mount(
        &server,
        "POST",
        SIGN_INS[0],
        ResponseTemplate::new(409)
            .set_body_json(json!({"error": "conflict", "message": "m", "link_offer": *OFFER})),
    )
    .await;
    let describe = mount(&server, "POST", OFFERS, ok(described())).await;
    mount(&server, "GET", "/oauth2/jwks", ok(jwks_body())).await;
    let access = issue_test_access_token();
    let mut session = ok(json!({"user": {"id": EXAMPLE_ID, "username": "ann",
        "email": "ann@example.com"}, "session_id": EXAMPLE_ID, "expires_in": 900}));
    for cookie in [
        format!("axiam_access={access}; Path=/; HttpOnly"),
        "axiam_refresh=r; Path=/; HttpOnly".to_string(),
        "axiam_csrf=csrf-1; Path=/".to_string(),
    ] {
        session = session.append_header("Set-Cookie", cookie.as_str());
    }
    mount(&server, "POST", "/api/v1/auth/login", session).await;
    let accept = mount(
        &server,
        "POST",
        &format!("{LINKS}/offer/complete"),
        ok(result_json()),
    )
    .await;
    let decline = mount(
        &server,
        "POST",
        &format!("{OFFERS}/decline"),
        ResponseTemplate::new(204),
    )
    .await;

    client
        .sso_start(SsoStartParams {
            federation_config_id: EXAMPLE_ID.into(),
            redirect_uri: "https://app/cb".into(),
            ..Default::default()
        })
        .await
        .expect("start");
    let refused = sign_in(&client, 0).await.expect_err("409");
    let offer = refused.link_offer().expect("offer").clone();
    client
        .get_provider_link_offer(&offer)
        .await
        .expect("describe");
    client
        .login("ann@example.com", &PASSWORD)
        .await
        .expect("login");
    client
        .accept_provider_link_offer(&offer, None)
        .await
        .expect("accept");
    client
        .decline_provider_link_offer(&offer)
        .await
        .expect("decline");

    let cookie = |seen: &Arc<Mutex<Vec<Request>>>| {
        seen.lock().unwrap()[0].headers["cookie"]
            .to_str()
            .unwrap()
            .to_string()
    };
    for seen in [&describe, &accept, &decline] {
        assert!(
            cookie(seen).contains("axiam_fed_bind=bind-1"),
            "{}",
            cookie(seen)
        );
    }
    assert!(cookie(&accept).contains("axiam_access="));
    assert_eq!(accept.lock().unwrap()[0].headers["x-csrf-token"], "csrf-1");
}
