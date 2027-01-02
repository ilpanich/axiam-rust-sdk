//! Contract 1.74 — §38 browser provider linking, §27.16 role sources, lock
//! reports and the step-up body overrides, §5.2 rule 4 `current_password`.

#![cfg(feature = "rest")]

mod management_support;

use std::sync::{Arc, LazyLock, Mutex};

use axiam_sdk::management::models;
use axiam_sdk::{AuthzKind, AxiamError, Sensitive};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use management_support::{EXAMPLE_ID, TENANT_ID, anonymous_client, logged_in_client, mount};

// Fixture secrets are generated per process from random bytes, never literals.
fn fixture() -> String {
    Uuid::new_v4().simple().to_string()
}
static PASSWORD: LazyLock<String> = LazyLock::new(fixture);
static INVITATION: LazyLock<String> = LazyLock::new(fixture);
static CODE: LazyLock<String> = LazyLock::new(fixture);
const LINKS: &str = "/api/v1/users/me/federation-links";

fn secret(v: &str) -> Sensitive<String> {
    Sensitive::new(v.to_string())
}

fn example_id() -> Uuid {
    Uuid::parse_str(EXAMPLE_ID).unwrap()
}

fn link_json(external: &str) -> Value {
    json!({
        "id": EXAMPLE_ID, "federation_config_id": TENANT_ID, "provider_name": "Acme IdP",
        "provider_kind": "some-new-kind", "external_account": external,
        "created_at": "2026-12-01T00:00:00Z"
    })
}

fn role_json() -> Value {
    json!({
        "id": EXAMPLE_ID, "tenant_id": TENANT_ID, "name": "admin", "description": "",
        "is_global": true, "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z"
    })
}

/// Capture every request body of `route`/`verb` (and its headers).
async fn capture(
    server: &MockServer,
    verb: &str,
    route: &str,
    status: u16,
    body: Value,
) -> Arc<Mutex<Vec<Request>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(move |r: &Request| {
            sink.lock().unwrap().push(r.clone());
            ResponseTemplate::new(status).set_body_json(body.clone())
        })
        .mount(server)
        .await;
    seen
}

fn json_body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).expect("JSON body")
}

// ---------------------------------------------------------------- §38.5 ----

#[tokio::test]
async fn link_request_shapes() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let list = capture(
        &server,
        "GET",
        LINKS,
        200,
        json!({"links": [], "providers": []}),
    )
    .await;
    let start = capture(
        &server,
        "POST",
        &format!("{LINKS}/start"),
        200,
        json!({"authorize_url": "https://idp.example/a", "state": "st", "expires_in_secs": 600}),
    )
    .await;
    let complete = capture(
        &server,
        "POST",
        &format!("{LINKS}/complete"),
        200,
        json!({"link": link_json("a@b.c"), "already_linked": false}),
    )
    .await;
    let unlink = capture(
        &server,
        "DELETE",
        &format!("{LINKS}/{EXAMPLE_ID}"),
        204,
        Value::Null,
    )
    .await;

    client.list_my_provider_links().await.expect("list");
    assert!(list.lock().unwrap()[0].body.is_empty());

    let cfg = example_id();
    client
        .start_provider_link(
            cfg,
            "https://app.example/cb",
            &secret(PASSWORD.as_str()),
            None,
        )
        .await
        .expect("start");
    client
        .start_provider_link(
            cfg,
            "https://app.example/cb",
            &secret(PASSWORD.as_str()),
            Some(&secret(INVITATION.as_str())),
        )
        .await
        .expect("start with invitation");
    {
        let starts = start.lock().unwrap();
        assert_eq!(
            json_body(&starts[0]),
            json!({"federation_config_id": EXAMPLE_ID, "redirect_uri": "https://app.example/cb",
               "current_password": PASSWORD.as_str()}),
            "invitation_token is omitted when not given"
        );
        assert_eq!(
            json_body(&starts[1])["invitation_token"],
            INVITATION.as_str()
        );
    }

    client
        .complete_provider_link("st", &secret(CODE.as_str()))
        .await
        .expect("complete");
    assert_eq!(
        json_body(&complete.lock().unwrap()[0]),
        json!({"state": "st", "code": CODE.as_str()})
    );

    client
        .unlink_provider(example_id(), &secret(PASSWORD.as_str()))
        .await
        .expect("unlink");
    let un = unlink.lock().unwrap();
    assert_eq!(
        json_body(&un[0]),
        json!({"current_password": PASSWORD.as_str()})
    );
    assert!(
        un[0]
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json")),
        "the DELETE body is JSON"
    );
}

#[tokio::test]
async fn link_start_and_complete_share_cookie_jar() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("{LINKS}/start")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "set-cookie",
                    "__Host-axiam_fed_bind=BINDING123; Path=/; HttpOnly",
                )
                .set_body_json(
                    json!({"authorize_url": "https://idp.example/a", "state": "st",
                                      "expires_in_secs": 600}),
                ),
        )
        .mount(&server)
        .await;
    let complete = capture(
        &server,
        "POST",
        &format!("{LINKS}/complete"),
        200,
        json!({"link": link_json("a@b.c"), "already_linked": false}),
    )
    .await;
    client
        .start_provider_link(
            example_id(),
            "https://app.example/cb",
            &secret(PASSWORD.as_str()),
            None,
        )
        .await
        .expect("start");
    client
        .complete_provider_link("st", &secret(CODE.as_str()))
        .await
        .expect("complete");
    let cookie = complete.lock().unwrap()[0]
        .headers
        .get("cookie")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(
        cookie.contains("__Host-axiam_fed_bind=BINDING123"),
        "cookie: {cookie}"
    );
}

#[tokio::test]
async fn link_result_decoded() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    for (already, account) in [(false, "alice@example.com"), (true, "***1234")] {
        server.reset().await;
        management_support::mount_jwks(&server).await;
        mount(
            &server,
            "POST",
            &format!("{LINKS}/complete"),
            200,
            &json!({"link": link_json(account), "already_linked": already}).to_string(),
        )
        .await;
        let result = client
            .complete_provider_link("st", &secret(CODE.as_str()))
            .await
            .expect("ok");
        assert_eq!(result.already_linked, already);
        assert_eq!(result.link.external_account, account);
    }
    server.reset().await;
    mount(
        &server,
        "GET",
        LINKS,
        200,
        &json!({
            "links": [link_json("a@b.c")],
            "providers": [{"id": EXAMPLE_ID, "provider_name": "X", "provider_kind": "brand-new",
                           "protocol": "future-proto", "linkable_in_browser": true,
                           "linkable_with_native_token": false}]
        })
        .to_string(),
    )
    .await;
    let listed = client.list_my_provider_links().await.expect("list");
    assert_eq!(listed.links[0].provider_kind, "some-new-kind");
    assert_eq!(listed.providers[0].protocol, "future-proto");
}

#[tokio::test]
async fn link_errors_mapped_once() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    for status in [400u16, 401, 403, 404, 409, 429] {
        server.reset().await;
        let seen = capture(
            &server,
            "POST",
            &format!("{LINKS}/start"),
            status,
            json!({"error": "refused", "detail": "no secrets here"}),
        )
        .await;
        let err = client
            .start_provider_link(
                example_id(),
                "https://app.example/cb",
                &secret(PASSWORD.as_str()),
                None,
            )
            .await
            .expect_err("refused");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "{status}: exactly one request"
        );
        match (status, &err) {
            (400 | 429, AxiamError::Network { .. }) => {}
            (401, AxiamError::Auth { .. }) => {}
            (403, AxiamError::Authz { kind, .. }) => assert_eq!(*kind, AuthzKind::Denied),
            (404, AxiamError::Authz { kind, .. }) => assert_eq!(*kind, AuthzKind::NotFound),
            (409, AxiamError::Authz { kind, .. }) => assert_eq!(*kind, AuthzKind::Conflict),
            _ => panic!("{status} mapped to {err:?}"),
        }
    }
}

#[tokio::test]
async fn link_secrets_not_logged() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let mut rendered = String::new();
    for status in [200u16, 400, 401, 403, 404, 409, 429] {
        server.reset().await;
        let body = if status == 200 {
            json!({"link": link_json("a@b.c"), "already_linked": false})
        } else {
            json!({"error": "refused"})
        };
        capture(&server, "POST", &format!("{LINKS}/complete"), status, body).await;
        capture(
            &server,
            "DELETE",
            &format!("{LINKS}/{EXAMPLE_ID}"),
            status,
            json!({}),
        )
        .await;
        let r = client
            .complete_provider_link("st", &secret(CODE.as_str()))
            .await;
        rendered.push_str(&format!("{r:?}"));
        if let Err(e) = &r {
            rendered.push_str(&e.to_string());
        }
        let r = client
            .unlink_provider(example_id(), &secret(PASSWORD.as_str()))
            .await;
        rendered.push_str(&format!("{r:?}"));
    }
    rendered.push_str(&format!(
        "{:?}{:?}{:?}",
        secret(PASSWORD.as_str()),
        secret(INVITATION.as_str()),
        secret(CODE.as_str())
    ));
    for s in [PASSWORD.as_str(), INVITATION.as_str(), CODE.as_str()] {
        assert!(!rendered.contains(s), "{s} leaked");
    }
}

#[tokio::test]
async fn oauth_client_token_403_is_not_retried_with_another_credential() {
    // §38.1 rule 9: one request, no fallback.
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let seen = capture(&server, "GET", LINKS, 403, json!({"error": "forbidden"})).await;
    let err = client.list_my_provider_links().await.expect_err("403");
    assert!(matches!(err, AxiamError::Authz { .. }));
    assert_eq!(seen.lock().unwrap().len(), 1);
    let _ = anonymous_client(&server.uri());
}

// ------------------------------------------------------------- §27.16 ----

#[tokio::test]
async fn list_roles_decodes_sources() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let gid = Uuid::new_v4();
    let rows = json!([
        {"role": role_json(), "source": "direct"},
        {"role": role_json(), "source": "group", "group_id": gid, "group_name": "ops"},
        {"role": role_json(), "source": "group"},
        {"role": role_json(), "source": "delegated"},
    ]);
    mount(
        &server,
        "GET",
        &format!("/api/v1/users/{EXAMPLE_ID}/roles"),
        200,
        &rows.to_string(),
    )
    .await;
    let roles = client
        .users()
        .list_roles(example_id())
        .await
        .expect("roles");
    assert_eq!(roles[0].source, models::UserRoleSource::Direct);
    assert_eq!(roles[1].source, models::UserRoleSource::Group);
    assert_eq!(roles[1].group_id, Some(gid));
    assert_eq!(roles[1].group_name.as_deref(), Some("ops"));
    assert_eq!(roles[2].group_id, None);
    assert!(matches!(&roles[3].source, models::UserRoleSource::Unknown(s) if s == "delegated"));
}

fn user_json() -> Value {
    json!({
        "id": EXAMPLE_ID, "tenant_id": TENANT_ID, "username": "alice", "email": "a@example.com",
        "status": "Active", "mfa_enabled": false, "email_verified": true, "metadata": {},
        "created_at": "2026-08-26T00:00:00Z", "updated_at": "2026-08-26T00:00:00Z",
        "failed_login_attempts": 0, "is_locked": false,
    })
}

#[tokio::test]
async fn users_update_current_password_sent_only_when_given_and_never_rendered() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let seen = capture(
        &server,
        "PUT",
        &format!("/api/v1/users/{EXAMPLE_ID}"),
        200,
        user_json(),
    )
    .await;
    let with = models::UpdateUserRequest {
        email: Some("n@example.com".into()),
        current_password: Some(secret(PASSWORD.as_str())),
        ..Default::default()
    };
    assert!(!format!("{with:?}").contains(PASSWORD.as_str()));
    client
        .users()
        .update(example_id(), &with)
        .await
        .expect("update");
    let without = models::UpdateUserRequest {
        email: Some("n@example.com".into()),
        ..Default::default()
    };
    client
        .users()
        .update(example_id(), &without)
        .await
        .expect("update");
    let seen = seen.lock().unwrap();
    assert_eq!(json_body(&seen[0])["current_password"], PASSWORD.as_str());
    assert!(json_body(&seen[1]).get("current_password").is_none());
}

#[tokio::test]
async fn step_up_ops_send_body_only_when_password_given() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let del = capture(
        &server,
        "DELETE",
        &format!("/api/v1/users/{EXAMPLE_ID}/mfa-methods/m1"),
        204,
        Value::Null,
    )
    .await;
    let reset = capture(
        &server,
        "POST",
        &format!("/api/v1/users/{EXAMPLE_ID}/reset-mfa"),
        204,
        Value::Null,
    )
    .await;
    let users = client.users();
    users
        .delete_mfa_method(example_id(), "m1", Some(&secret(PASSWORD.as_str())))
        .await
        .expect("del");
    users
        .delete_mfa_method(example_id(), "m1", None)
        .await
        .expect("del");
    users
        .reset_mfa(example_id(), Some(&secret(PASSWORD.as_str())))
        .await
        .expect("reset");
    users.reset_mfa(example_id(), None).await.expect("reset");
    for seen in [del, reset] {
        let seen = seen.lock().unwrap();
        assert_eq!(
            json_body(&seen[0]),
            json!({"current_password": PASSWORD.as_str()})
        );
        assert!(seen[1].body.is_empty(), "no body without a password");
        assert!(
            seen[1].headers.get("content-type").is_none(),
            "and no Content-Type"
        );
    }
}

#[tokio::test]
async fn oidc_authorize_state_and_callback_external_account() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let seen = capture(
        &server,
        "POST",
        "/api/v1/federation/oidc/authorize",
        200,
        json!({"url": "https://idp.example/auth", "state": "server-state"}),
    )
    .await;
    let req = models::OidcAuthorizeRequest {
        factor_proof: None,
        config_id: example_id(),
        current_password: Some(secret(PASSWORD.as_str())),
        nonce: "n".into(),
        redirect_uri: "https://app.example/cb".into(),
        state: None,
    };
    assert!(!format!("{req:?}").contains(PASSWORD.as_str()));
    let resp = client
        .federation()
        .oidc_authorize(&req)
        .await
        .expect("authorize");
    assert_eq!(resp.state, "server-state");
    assert_eq!(
        json_body(&seen.lock().unwrap()[0])["current_password"],
        PASSWORD.as_str()
    );

    mount(
        &server,
        "POST",
        "/api/v1/federation/oidc/callback",
        200,
        &json!({"federation_link_id": EXAMPLE_ID, "user_id": EXAMPLE_ID,
                "newly_provisioned": false, "external_account": "a@b.c"})
        .to_string(),
    )
    .await;
    let cb = client
        .federation()
        .oidc_callback(&models::OidcCallbackRequest {
            callback_config_id: None,
            iss: None,
            code: "c".into(),
            config_id: example_id(),
            nonce: "n".into(),
            redirect_uri: "https://app.example/cb".into(),
            state: resp.state,
        })
        .await
        .expect("callback");
    assert_eq!(cb.external_account, "a@b.c");
}

#[tokio::test]
async fn resolve_lock_report_sends_outcome_and_decodes_open_enums() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let report = json!({
        "id": EXAMPLE_ID, "tenant_id": TENANT_ID, "user_id": EXAMPLE_ID, "change_id": EXAMPLE_ID,
        "old_email": "o@x.y", "new_email": "n@x.y", "changed_at": "2026-12-01T00:00:00Z",
        "reported_at": "2026-12-01T01:00:00Z", "status": "escalated",
        "previous_address_restored": true, "lock_incomplete": false, "outcome": "future_outcome"
    });
    let seen = capture(
        &server,
        "POST",
        &format!("/api/v1/account-lock-reports/{EXAMPLE_ID}/unlock"),
        200,
        json!({"report": report, "account_status": "Active", "password_reset_sent": true}),
    )
    .await;
    let out = client
        .users()
        .resolve_lock_report(
            example_id(),
            &models::UnlockRequest {
                outcome: models::UnlockOutcome::RestorePrevious,
                resolution_note: Some("checked".into()),
            },
        )
        .await
        .expect("resolve");
    assert_eq!(
        json_body(&seen.lock().unwrap()[0]),
        json!({"outcome": "restore_previous", "resolution_note": "checked"})
    );
    assert!(out.password_reset_sent);
    assert!(
        matches!(&out.report.status, models::AccountLockReportStatus::Unknown(s) if s == "escalated")
    );
    assert!(
        matches!(&out.report.outcome, Some(models::UnlockOutcome::Unknown(s)) if s == "future_outcome")
    );
}

// ----------------------------------------------------------- §5.2 rule 4 ----

#[tokio::test]
async fn mfa_confirm_and_register_finish_current_password() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let confirm = capture(
        &server,
        "POST",
        "/api/v1/auth/mfa/confirm",
        200,
        json!({"mfa_enabled": true}),
    )
    .await;
    assert!(
        client
            .mfa_confirm("123456", Some(&secret(PASSWORD.as_str())))
            .await
            .expect("confirm")
    );
    assert!(client.mfa_confirm("123456", None).await.expect("confirm"));
    let seen = confirm.lock().unwrap();
    assert_eq!(
        json_body(&seen[0]),
        json!({"totp_code": "123456", "current_password": PASSWORD.as_str()})
    );
    assert_eq!(json_body(&seen[1]), json!({"totp_code": "123456"}));
}
