//! Contract 1.75, final spec: revoking a registration token (H-063), the status an
//! account had before a lock report, the decoding of a body from a server up to
//! 1.7.1, `client_ip` on a token exchange (§15.2 rule 11) and the §27.9 paging walk.

#![cfg(feature = "rest")]

mod management_support;

use axiam_sdk::management::PageRequest;
use axiam_sdk::management::models::{AccountLockReport, UserStatus};
use axiam_sdk::{AuthzKind, AxiamError};
use management_support::{EXAMPLE_ID, TENANT_ID, logged_in_client};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const TOKENS: &str = "/api/v1/oauth2-clients/registration-tokens";

fn example_id() -> Uuid {
    EXAMPLE_ID.parse().unwrap()
}

async fn answer(server: &MockServer, verb: &str, route: &str, status: u16, body: Value) {
    let template = ResponseTemplate::new(status);
    let template = if status == 204 {
        template
    } else {
        template.set_body_json(body)
    };
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(template)
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_registration_token_is_revoked() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let route = format!("{TOKENS}/{EXAMPLE_ID}");
    answer(&server, "DELETE", &route, 204, Value::Null).await;
    client
        .oauth2_clients()
        .revoke_registration_token(example_id())
        .await
        .expect("revoked");
}

#[tokio::test]
async fn a_used_registration_token_is_a_conflict_sent_once() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let route = format!("{TOKENS}/{EXAMPLE_ID}");
    let body = json!({"error": "conflict", "message": "The token has already been used"});
    answer(&server, "DELETE", &route, 409, body).await;
    let error = client
        .oauth2_clients()
        .revoke_registration_token(example_id())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AxiamError::Authz {
                kind: AuthzKind::Conflict,
                ..
            }
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_unknown_registration_token_is_not_found() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let route = format!("{TOKENS}/{EXAMPLE_ID}");
    let body = json!({"error": "not_found", "message": "Resource not found"});
    answer(&server, "DELETE", &route, 404, body).await;
    let error = client
        .oauth2_clients()
        .revoke_registration_token(example_id())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AxiamError::Authz {
                kind: AuthzKind::NotFound,
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_lock_report_says_the_status_the_account_had() {
    let mut report = json!({
        "id": EXAMPLE_ID, "tenant_id": TENANT_ID, "user_id": EXAMPLE_ID,
        "change_id": EXAMPLE_ID, "status": "open",
        "changed_at": "2026-12-27T00:00:00Z", "reported_at": "2026-12-27T00:00:00Z",
        "old_email": "a@example.test", "new_email": "b@example.test",
        "previous_address_restored": true, "email_restored": true,
        "lock_incomplete": false, "previous_status": "Inactive"
    });
    let decoded: AccountLockReport = serde_json::from_value(report.clone()).unwrap();
    assert_eq!(decoded.previous_status, Some(UserStatus::Inactive));
    report["previous_status"] = Value::Null;
    let decoded: AccountLockReport = serde_json::from_value(report).unwrap();
    assert_eq!(decoded.previous_status, None);
}

/// A server up to 1.7.1 sends neither `manages_accounts` nor the two newer members
/// of the token exchange block.
#[tokio::test]
async fn a_federation_listing_from_a_server_up_to_1_7_1_decodes() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let config = json!({
        "allow_tenant_inheritance": true, "allowed_algorithms": [],
        "allowed_issuer_tenants": [], "attribute_map": {}, "client_id": "example",
        "created_at": "2026-08-26T00:00:00Z", "effective_scopes": [], "enabled": true,
        "has_bundled_mark": true, "id": EXAMPLE_ID, "mints_client_secret": true,
        "native_login": {"client_ids": [], "enabled": true, "max_token_age_secs": 1},
        "pkce_required": true, "protocol": "example", "provider": "example",
        "provider_kind": "example", "scopes": [], "tenant_id": TENANT_ID,
        "token_exchange": {"accepted_audiences": [], "enabled": true,
            "max_token_age_secs": 1, "scope_map": {}, "subject_mapping": "example"},
        "updated_at": "2026-08-26T00:00:00Z"
    });
    let page = json!({"items": [config], "total": 1, "offset": 0, "limit": 50});
    answer(&server, "GET", "/api/v1/federation-configs", 200, page).await;
    let page = client
        .federation()
        .list_configs(PageRequest::first(50))
        .await
        .expect("decodes");
    let config = &page.items[0];
    assert!(!config.manages_accounts);
    let exchange = &config.token_exchange;
    assert!(exchange.allowed_client_ids.is_empty());
    assert!(!exchange.single_use);
}

/// §27.9: against a server that puts at most 200 rows on a page, the walk skips none.
#[tokio::test]
async fn the_walk_advances_by_the_rows_received() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(|request: &Request| {
            let offset: u64 = request
                .url
                .query_pairs()
                .find(|(key, _)| key == "offset")
                .map(|(_, value)| value.parse().unwrap())
                .unwrap_or(0);
            let items: Vec<Value> = (offset..450.min(offset + 200))
                .map(|i| {
                    json!({
                        "id": format!("{i:08}-0000-4000-8000-000000000000"),
                        "tenant_id": TENANT_ID, "username": format!("u{i}"),
                        "email": format!("u{i}@example.test"), "email_verified": true,
                        "failed_login_attempts": 0, "is_locked": false, "metadata": {},
                        "mfa_enabled": false, "status": "Active",
                        "created_at": "2026-12-27T00:00:00Z",
                        "updated_at": "2026-12-27T00:00:00Z"
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(
                json!({"items": items, "total": 450, "offset": offset, "limit": 200}),
            )
        })
        .mount(&server)
        .await;

    let rows = client
        .users()
        .list_all(PageRequest::first(500))
        .await
        .expect("walked");

    let offsets: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/v1/users")
        .map(|r| {
            r.url
                .query_pairs()
                .find(|(key, _)| key == "offset")
                .map_or_else(|| "0".into(), |(_, value)| value.into_owned())
        })
        .collect();
    assert_eq!(offsets, ["0", "200", "400"]);
    let mut ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    ids.dedup();
    assert_eq!((rows.len(), ids.len()), (450, 450));
}
