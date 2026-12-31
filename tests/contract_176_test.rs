//! Contract 1.76, the management side (CONTRACT.md §27.18) and §12.1.

#![cfg(feature = "rest")]

mod management_support;

use axiam_sdk::client::AxiamClient;
use axiam_sdk::management::{PageRequest, models};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use management_support::{ORG_ID, TENANT_ID, logged_in_client, mount, mount_jwks, sign_claims};

const NOW: &str = "2026-12-30T00:00:00Z";

async fn writes_and_reads_since_login(server: &MockServer) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !matches!(r.url.path(), "/api/v1/auth/login" | "/oauth2/jwks"))
        .collect()
}

fn view(kind: &str, source: &str) -> Value {
    json!({
        "kind": kind, "source": source, "subject": "s", "html_body": "h", "text_body": "t",
        "placeholders": ["name"], "required_placeholders": [],
    })
}

// -- (a) email_templates ------------------------------------------------------

/// Both lists are bare arrays, and a `kind` or `source` this SDK does not know
/// decodes (§27.18 (f)).
#[tokio::test]
async fn both_template_lists_are_bare_arrays_and_unknown_values_decode() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let body = json!([
        view("activation", "builtin"),
        view("a_later_kind", "a_later_source")
    ]);
    let tenant = Uuid::parse_str(TENANT_ID).unwrap();
    for route in [
        format!("/api/v1/organizations/{ORG_ID}/email-templates"),
        format!("/api/v1/tenants/{tenant}/email-templates"),
    ] {
        mount(&server, "GET", &route, 200, &body.to_string()).await;
    }
    let templates = client.email_templates();
    for list in [
        templates.list_org().await.unwrap(),
        templates.list_tenant(tenant).await.unwrap(),
    ] {
        assert_eq!(list[0].kind, models::TemplateKind::Activation);
        assert!(list[0].updated_at.is_none());
        assert_eq!(
            list[1].kind,
            models::TemplateKind::Unknown("a_later_kind".into())
        );
        assert_eq!(
            list[1].source,
            models::TemplateSource::Unknown("a_later_source".into())
        );
    }
}

/// `set_*` sends the three texts and nothing else; `delete_*` answers `204`.
#[tokio::test]
async fn a_template_is_replaced_with_all_three_texts_and_deleted() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let route = format!("/api/v1/organizations/{ORG_ID}/email-templates/password_reset");
    mount(
        &server,
        "PUT",
        &route,
        200,
        &view("password_reset", "organization").to_string(),
    )
    .await;
    mount(&server, "DELETE", &route, 204, "").await;

    let templates = client.email_templates();
    let body = models::SetEmailTemplateRequest {
        subject: "s".into(),
        html_body: "h".into(),
        text_body: "t".into(),
    };
    let stored = templates.set_org("password_reset", &body).await.unwrap();
    assert_eq!(stored.source, models::TemplateSource::Organization);
    templates.delete_org("password_reset").await.unwrap();

    let sent = writes_and_reads_since_login(&server).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&sent[0].body).unwrap(),
        json!({"subject": "s", "html_body": "h", "text_body": "t"})
    );
}

/// A `kind` is one path segment: it cannot reach another route.
#[tokio::test]
async fn a_kind_stays_one_path_segment() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let tenant = Uuid::parse_str(TENANT_ID).unwrap();
    let templates = client.email_templates();

    let _ = templates.delete_tenant(tenant, "a/../../b?c#d").await;
    let sent = writes_and_reads_since_login(&server).await;
    assert_eq!(
        sent[0].url.path(),
        format!("/api/v1/tenants/{tenant}/email-templates/a%2F..%2F..%2Fb%3Fc%23d")
    );
    assert!(sent[0].url.query().is_none());

    for kind in ["", ".", ".."] {
        let err = templates.delete_tenant(tenant, kind).await.unwrap_err();
        let parameter = err.validation().map(|v| v.fields[0].field.as_str());
        assert_eq!(parameter, Some("kind"), "{err:?}");
    }
    assert_eq!(
        writes_and_reads_since_login(&server).await.len(),
        1,
        "nothing sent"
    );
}

#[test]
fn a_template_kind_gives_the_text_the_operations_take() {
    for text in ["password_reset", "a_later_kind"] {
        let kind: models::TemplateKind = serde_json::from_value(json!(text)).unwrap();
        assert_eq!(kind.as_str(), text);
    }
}

/// §27.4 rule 2, "three are text".
#[tokio::test]
async fn the_three_text_parameters_reach_the_wire() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let user = Uuid::new_v4();
    let token = Uuid::new_v4().simple().to_string() + "+/=";

    let _ = client.users().delete_mfa_method(user, "totp", None).await;
    let _ = client
        .privacy()
        .withdraw_scope_consent("https://app.example/client.json")
        .await;
    let _ = client.privacy().download_export(&token).await;

    let paths: Vec<String> = writes_and_reads_since_login(&server)
        .await
        .iter()
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(paths.len(), 3, "{paths:?}");
    assert_eq!(paths[0], format!("/api/v1/users/{user}/mfa-methods/totp"));
    assert!(
        paths[1].ends_with("/https%3A%2F%2Fapp.example%2Fclient.json"),
        "{}",
        paths[1]
    );
    assert!(
        paths[2].contains(&token.replace("+/=", "%2B%2F%3D")),
        "the token is not one encoded segment"
    );
}

// -- (b) privacy.get_oidc_consent_client --------------------------------------

#[tokio::test]
async fn the_consent_client_query_leaves_out_an_absent_redirect_uri() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let body = json!({
        "client_id": "c", "name": "App", "redirect_origins": ["https://app.example"],
        "verified": false,
    });
    mount(
        &server,
        "GET",
        "/api/v1/account/consents/oidc-client",
        200,
        &body.to_string(),
    )
    .await;
    let privacy = client.privacy();
    let info = privacy.get_oidc_consent_client("c", None).await.unwrap();
    assert!(!info.verified);
    privacy
        .get_oidc_consent_client("c", Some("https://app.example/cb"))
        .await
        .unwrap();

    let sent = writes_and_reads_since_login(&server).await;
    assert_eq!(sent[0].url.query(), Some("client_id=c"));
    assert_eq!(
        sent[1].url.query(),
        Some("client_id=c&redirect_uri=https%3A%2F%2Fapp.example%2Fcb")
    );
}

// -- (c) optional model fields ------------------------------------------------

fn lock_report() -> Value {
    json!({
        "id": Uuid::new_v4(), "user_id": Uuid::new_v4(), "change_id": Uuid::new_v4(),
        "old_email": "a@example.com", "new_email": "b@example.com", "changed_at": NOW,
        "reported_at": NOW, "lock_incomplete": false, "previous_address_restored": true,
        "status": "Open", "tenant_id": TENANT_ID,
    })
}

#[test]
fn an_absent_address_history_is_empty_and_no_address_of_it_is_printed() {
    let report: models::AccountLockReport = serde_json::from_value(lock_report()).unwrap();
    assert!(report.address_history.is_empty());

    let mut body = lock_report();
    let old = format!("{}@example.org", Uuid::new_v4().simple());
    let new = format!("{}@example.org", Uuid::new_v4().simple());
    body["address_history"] = json!([{"changed_at": NOW, "old_email": old, "new_email": new}]);
    let report: models::AccountLockReport = serde_json::from_value(body).unwrap();
    assert_eq!(report.address_history[0].old_email, old);
    for printed in [
        format!("{report:?}"),
        format!("{:?}", report.address_history),
    ] {
        assert!(!printed.contains(&old), "an old address is printed");
        assert!(!printed.contains(&new), "a new address is printed");
    }

    // The report's own three addresses are no more for a log than its history's.
    let mut body = lock_report();
    let own: Vec<String> = ["old_email", "new_email", "current_email"]
        .iter()
        .map(|member| {
            let address = format!("{}@example.org", Uuid::new_v4().simple());
            body[*member] = json!(address);
            address
        })
        .collect();
    let report: models::AccountLockReport = serde_json::from_value(body).unwrap();
    let printed = format!("{report:?}");
    for address in &own {
        assert!(
            !printed.contains(address),
            "an address of the report is printed"
        );
    }
}

#[test]
fn the_new_members_are_optional() {
    let account = json!({
        "id": Uuid::new_v4(), "tenant_id": TENANT_ID, "name": "n", "client_id": "sa_x",
        "status": "Active", "created_at": NOW, "updated_at": NOW,
    });
    let without: models::ServiceAccountResponse = serde_json::from_value(account.clone()).unwrap();
    assert!(without.tokens_valid_after.is_none());
    let mut with = account;
    with["tokens_valid_after"] = json!(NOW);
    let with: models::ServiceAccountResponse = serde_json::from_value(with).unwrap();
    assert_eq!(with.tokens_valid_after.as_deref(), Some(NOW));

    for algorithm in [None, Some("ES256"), Some("a-later-algorithm")] {
        let mut method = json!({
            "method_id": "m", "method_type": "passkey", "name": "k", "created_at": NOW,
        });
        let mut entry = json!({
            "credential_id": Uuid::new_v4(), "compliant": true, "name": "k",
            "user_id": Uuid::new_v4(),
        });
        if let Some(a) = algorithm {
            method["algorithm"] = json!(a);
            entry["algorithm"] = json!(a);
        }
        let method: models::MfaMethodResponse = serde_json::from_value(method).unwrap();
        assert_eq!(method.algorithm.as_deref(), algorithm);
        let entry: models::ComplianceReportEntry = serde_json::from_value(entry).unwrap();
        assert_eq!(entry.algorithm.as_deref(), algorithm);
    }
}

// -- (j) organizations.list ---------------------------------------------------

#[tokio::test]
async fn an_organization_list_of_several_is_returned_whole() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let org = |n: usize| {
        json!({
            "id": Uuid::new_v4(), "name": format!("o{n}"), "slug": format!("o{n}"),
            "metadata": {}, "created_at": NOW, "updated_at": NOW,
        })
    };
    let body = json!({"items": [org(1), org(2), org(3)], "total": 3, "offset": 0, "limit": 50});
    mount(
        &server,
        "GET",
        "/api/v1/organizations",
        200,
        &body.to_string(),
    )
    .await;
    let page = client
        .organizations()
        .list(PageRequest::first(50))
        .await
        .unwrap();
    assert_eq!(page.items.len(), 3);
    assert_eq!(page.items[2].slug, "o3");
}

// -- (h) a kept service-account token -----------------------------------------

/// A client signed in as the service account `sub` through `authenticate_device`,
/// which is where this SDK keeps a service account's token.
async fn device_client(server: &MockServer, sub: Uuid) -> (AxiamClient, String) {
    let token = sign_claims(&json!({
        "sub": sub, "sub_kind": "service_account", "aud": "axiam:m2m",
        "tenant_id": TENANT_ID, "org_id": ORG_ID, "iss": "axiam-test", "iat": 0,
        "exp": 9_999_999_999i64, "jti": Uuid::new_v4(),
    }));
    mount_jwks(server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/device"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": token, "token_type": "Bearer", "expires_in": 900,
        })))
        .mount(server)
        .await;
    let cert = rcgen::generate_simple_self_signed(vec!["device".to_string()]).unwrap();
    let client = AxiamClient::builder()
        .base_url(server.uri())
        .unwrap()
        .tenant_id(Uuid::parse_str(TENANT_ID).unwrap())
        .org_id(Uuid::parse_str(ORG_ID).unwrap())
        .with_client_cert(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap()
        .build()
        .unwrap();
    client.authenticate_device().await.unwrap();
    (client, token)
}

async fn mount_rotate(server: &MockServer, account: Uuid) {
    let body = json!({"client_secret": Uuid::new_v4().to_string()});
    mount(
        server,
        "POST",
        &format!("/api/v1/service-accounts/{account}/rotate-secret"),
        200,
        &body.to_string(),
    )
    .await;
    mount(
        server,
        "GET",
        "/api/v1/groups",
        200,
        r#"{"items": [], "total": 0, "offset": 0, "limit": 50}"#,
    )
    .await;
}

fn sends(requests: &[Request], token: &str) -> usize {
    let bearer = format!("Bearer {token}");
    requests
        .iter()
        .filter(|r| {
            r.headers
                .get("authorization")
                .is_some_and(|v| v.to_str().is_ok_and(|v| v == bearer))
        })
        .count()
}

#[tokio::test]
async fn rotating_the_own_secret_drops_the_kept_token() {
    let server = MockServer::start().await;
    let account = Uuid::new_v4();
    let (client, token) = device_client(&server, account).await;
    mount_rotate(&server, account).await;

    client
        .service_accounts()
        .rotate_secret(account)
        .await
        .unwrap();
    let after = client.groups().list(PageRequest::first(50)).await;

    assert!(matches!(after, Err(axiam_sdk::AxiamError::Auth { .. })));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(sends(&requests, &token), 1, "only the rotation itself");
}

#[tokio::test]
async fn rotating_another_accounts_secret_keeps_the_token() {
    let server = MockServer::start().await;
    let (client, token) = device_client(&server, Uuid::new_v4()).await;
    let other = Uuid::new_v4();
    mount_rotate(&server, other).await;

    client
        .service_accounts()
        .rotate_secret(other)
        .await
        .unwrap();
    client.groups().list(PageRequest::first(50)).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(sends(&requests, &token), 2);
}
