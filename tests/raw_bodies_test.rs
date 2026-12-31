//! CONTRACT §27.8 "Raw bodies": `privacy.download_export` and
//! `tenants.export_audit` hand the caller the body exactly as received.

#![cfg(feature = "rest")]

mod management_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_sdk::client::AxiamClient;
use axiam_sdk::{AuthzKind, AxiamError, Sensitive};
use management_support::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EXPORT: &str = "/api/v1/account/export/";

fn audit_path(tenant: Uuid) -> String {
    format!("/api/v1/organizations/{ORG_ID}/tenants/{tenant}/audit-export")
}

/// Text that stands for personal data: not ASCII, with a trailing newline.
fn personal() -> String {
    format!("{{\"name\":\"Zoë {}\"}}\n", Uuid::new_v4())
}

async fn answer(server: &MockServer, verb: &str, at: &str, status: u16, body: &str) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(
            ResponseTemplate::new(status)
                .set_body_raw(body.as_bytes().to_vec(), "application/x-ndjson"),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn an_export_arrives_byte_for_byte() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let (token, tenant) = (Uuid::new_v4().to_string(), Uuid::new_v4());
    let (export, trail) = (personal(), format!("{}{}", personal(), personal()));
    answer(&server, "GET", &format!("{EXPORT}{token}"), 200, &export).await;
    answer(&server, "POST", &audit_path(tenant), 200, &trail).await;

    let got = client.privacy().download_export(&token).await.unwrap();
    assert!(got == export.as_bytes(), "the personal export differs");
    let got = client.tenants().export_audit(tenant).await.unwrap();
    assert!(got == trail.as_bytes(), "the audit trail differs");
}

#[tokio::test]
async fn an_empty_export_is_an_empty_value() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let tenant = Uuid::new_v4();
    answer(&server, "POST", &audit_path(tenant), 200, "").await;
    assert!(
        client
            .tenants()
            .export_audit(tenant)
            .await
            .unwrap()
            .is_empty()
    );
}

/// The mapping is that of any other operation, the server's message included.
#[tokio::test]
async fn a_refused_export_maps_as_usual() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let (token, tenant) = (Uuid::new_v4().to_string(), Uuid::new_v4());
    let said = format!("reason-{}", Uuid::new_v4());
    let body = json!({ "error": "not_found", "message": said }).to_string();
    answer(&server, "GET", &format!("{EXPORT}{token}"), 404, &body).await;
    answer(&server, "POST", &audit_path(tenant), 404, &body).await;

    for got in [
        client.privacy().download_export(&token).await.map(drop),
        client.tenants().export_audit(tenant).await.map(drop),
    ] {
        let error = got.unwrap_err();
        assert!(error.to_string().contains(&said), "the message was dropped");
        assert!(matches!(
            error,
            AxiamError::Authz {
                kind: AuthzKind::NotFound,
                ..
            }
        ));
    }
}

async fn sent(server: &MockServer, at: &str) -> usize {
    let requests = server.received_requests().await.expect("recording");
    requests.iter().filter(|r| r.url.path() == at).count()
}

/// A `503` is retried for other reads, never for the one-time link.
#[tokio::test]
async fn download_export_is_never_retried() {
    let server = MockServer::start().await;
    let client = logged_in_client_with_retry(&server).await;
    let at = format!("{EXPORT}{}", Uuid::new_v4());
    answer(&server, "GET", &at, 503, "").await;

    let token = at.trim_start_matches(EXPORT);
    let got = client.privacy().download_export(token).await.map(drop);
    assert!(matches!(got, Err(AxiamError::Network { .. })), "{got:?}");
    assert_eq!(sent(&server, &at).await, 1);
}

/// A `401` was answered before the link was spent: one refresh, one replay.
#[tokio::test]
async fn download_export_is_replayed_after_a_refresh() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    mount_refresh(&server).await;
    let at = format!("{EXPORT}{}", Uuid::new_v4());
    let export = personal();
    Mock::given(method("GET"))
        .and(path(at.as_str()))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    answer(&server, "GET", &at, 200, &export).await;

    let token = at.trim_start_matches(EXPORT);
    let got = client.privacy().download_export(token).await.unwrap();
    assert!(got == export.as_bytes(), "the export differs");
    assert_eq!(sent(&server, &at).await, 2);
}

/// A server of its own, for what wiremock cannot do. It keeps connections
/// open, answers an export for `ok` in full, closes the connection without an
/// answer for `drop`, and cuts every other export short of its
/// `Content-Length`. Returns the request lines of the exports it was asked, and
/// the task that listens: aborting it closes the port.
async fn breaking_server() -> (String, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let token = issue_test_access_token();
    let exports = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&exports);
    let listening = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(serve(socket, token.clone(), Arc::clone(&seen)));
        }
    });
    (base, exports, listening)
}

async fn serve(mut socket: tokio::net::TcpStream, token: String, seen: Arc<Mutex<Vec<String>>>) {
    loop {
        let mut request = Vec::new();
        let mut chunk = [0_u8; 4096];
        while !complete(&request) {
            let n = socket.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            request.extend_from_slice(&chunk[..n]);
        }
        let request = String::from_utf8_lossy(&request);
        let line = request.lines().next().unwrap_or_default().to_string();
        let (headers, body) = if line.contains("/oauth2/jwks") {
            (String::new(), jwks_body().to_string())
        } else if line.contains("/api/v1/auth/login") {
            (
                format!(
                    "Set-Cookie: axiam_access={token}; Path=/; HttpOnly\r\n\
                     Set-Cookie: axiam_csrf=c; Path=/\r\n"
                ),
                json!({
                    "user": { "id": Uuid::new_v4(), "username": "a", "email": "a@b.test" },
                    "session_id": Uuid::new_v4(),
                    "expires_in": 900,
                })
                .to_string(),
            )
        } else {
            seen.lock().unwrap().push(line.clone());
            if line.contains("/export/ok") {
                (String::new(), "{}".to_string())
            } else {
                if !line.contains("drop-") && !line.contains("/export/drop") {
                    let cut = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\
                               Connection: close\r\n\r\nshort";
                    let _ = socket.write_all(cut.as_bytes()).await;
                }
                return;
            }
        };
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if socket.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Whether the headers and the whole body of a request have arrived.
fn complete(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    body.len() >= length
}

/// A client of [`breaking_server`], with retry on: the default, and what would
/// repeat a broken `GET`.
async fn signed_in(base: &str) -> AxiamClient {
    let client = AxiamClient::builder()
        .base_url(base)
        .expect("valid base_url")
        .tenant_id(Uuid::parse_str(TENANT_ID).unwrap())
        .org_id(Uuid::parse_str(ORG_ID).unwrap())
        .build()
        .expect("client builds");
    client
        .login("a@b.test", &Uuid::new_v4().to_string())
        .await
        .expect("login");
    client
}

#[tokio::test]
async fn a_truncated_export_is_an_error() {
    let (base, exports, _) = breaking_server().await;
    let client = signed_in(&base).await;

    let got = client.privacy().download_export("t").await.map(drop);
    assert!(matches!(got, Err(AxiamError::Network { .. })), "{got:?}");
    assert_eq!(exports.lock().unwrap().len(), 1, "the link was asked twice");
    let got = client
        .tenants()
        .export_audit(Uuid::new_v4())
        .await
        .map(drop);
    assert!(matches!(got, Err(AxiamError::Network { .. })), "{got:?}");
}

/// The HTTP stack does not repeat the `GET` either, when a connection it reuses
/// is closed after the request reached the server.
#[tokio::test]
async fn a_reused_connection_that_closes_is_not_asked_again() {
    let (base, exports, _) = breaking_server().await;
    let client = signed_in(&base).await;

    client.privacy().download_export("ok").await.unwrap();
    let got = client.privacy().download_export("drop").await.map(drop);
    assert!(matches!(got, Err(AxiamError::Network { .. })), "{got:?}");
    assert_eq!(exports.lock().unwrap().len(), 2, "one request per call");
}

/// Everything an application can print of an error.
fn said(error: &AxiamError) -> String {
    let mut said = format!("{error} {error:?}");
    let mut cause = std::error::Error::source(error);
    while let Some(c) = cause {
        said.push_str(&format!(" {c} {c:?}"));
        cause = c.source();
    }
    said
}

/// The three requests whose URL holds a secret (§12.1 rule 3): the export
/// token in the path, the cancellation and reset tokens in the query.
const SECRET_IN_URL: [&str; 3] = ["download_export", "cancel_delete", "password_reset_context"];

async fn call(client: &AxiamClient, op: &str, token: &str) -> AxiamError {
    match op {
        "download_export" => client.privacy().download_export(token).await.map(drop),
        "cancel_delete" => client.privacy().cancel_delete(token).await,
        _ => client
            .password_reset_context(&Sensitive::new(token.to_string()))
            .await
            .map(drop),
    }
    .unwrap_err()
}

/// No transport error carries the token: refused connection, dropped
/// connection, broken transfer and timeout.
#[tokio::test]
async fn a_transport_error_does_not_carry_the_token() {
    let token = |how: &str| format!("{how}-{}", Uuid::new_v4().simple());
    let (base, _, listening) = breaking_server().await;
    let client = signed_in(&base).await;

    let server = MockServer::start().await;
    let late = logged_in_client_with_timeout(&server, Duration::from_millis(300)).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&server)
        .await;

    let mut errors = Vec::new();
    for op in SECRET_IN_URL {
        for (how, on) in [("cut", &client), ("drop", &client), ("late", &late)] {
            let token = token(how);
            let error = call(on, op, &token).await;
            errors.push((op, token, error));
        }
    }
    // A port that nothing listens on any more.
    listening.abort();
    let _ = listening.await;
    let client = anonymous_client(&base);
    errors.push({
        let token = token("refused");
        let error = client
            .password_reset_context(&Sensitive::new(token.clone()))
            .await
            .map(drop)
            .unwrap_err();
        ("password_reset_context", token, error)
    });

    for (op, token, error) in errors {
        let how = token.split('-').next().unwrap_or_default();
        assert!(matches!(error, AxiamError::Network { .. }), "{op} {how}");
        assert!(
            !said(&error).contains(&token),
            "{op} {how}: the token is shown"
        );
    }
}

/// The two management calls need a session, so their refused connection is
/// that of a client which signed in before the port closed.
#[tokio::test]
async fn a_refused_connection_does_not_carry_the_token() {
    for op in SECRET_IN_URL {
        let (base, _, listening) = breaking_server().await;
        let client = signed_in(&base).await;
        listening.abort();
        let _ = listening.await;
        let token = format!("refused-{}", Uuid::new_v4().simple());
        let error = call(&client, op, &token).await;
        assert!(!said(&error).contains(&token), "{op}: the token is shown");
    }
}

/// `cancel_delete` is a `GET` that spends its token (§16.2): one request after
/// a `503` and after a broken transfer.
#[tokio::test]
async fn cancel_delete_is_never_retried() {
    let server = MockServer::start().await;
    let client = logged_in_client_with_retry(&server).await;
    let at = "/api/v1/auth/account/delete/cancel";
    answer(&server, "GET", at, 503, "").await;
    let error = client.privacy().cancel_delete("t").await.unwrap_err();
    assert!(matches!(error, AxiamError::Network { .. }), "another type");
    assert_eq!(sent(&server, at).await, 1);

    let (base, asked, _) = breaking_server().await;
    let client = signed_in(&base).await;
    for token in ["t", "drop-t"] {
        let before = asked.lock().unwrap().len();
        client.privacy().cancel_delete(token).await.unwrap_err();
        assert_eq!(asked.lock().unwrap().len(), before + 1, "asked twice");
    }
}

/// A discovery document is public: no bearer goes with the request for it.
#[tokio::test]
async fn discovery_carries_no_bearer() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let _ = client.oidc_discover().await;
    let requests = server.received_requests().await.expect("recording");
    let discovery: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path().starts_with("/.well-known/"))
        .collect();
    assert_eq!(discovery.len(), 1);
    assert!(!discovery[0].headers.contains_key("authorization"));
}

/// A redirect's `Location` can hold the token: it reaches no error, another
/// origin is asked nothing, and on the own origin the redirect policy of a
/// `GET` (§34.2 P11) adds its one request and no more.
#[tokio::test]
async fn a_redirected_export_does_not_tell_where_to() {
    let server = MockServer::start().await;
    let other = MockServer::start().await;
    let client = logged_in_client_with_retry(&server).await;

    // Another port, another name for this host, and the own origin.
    let named = server.uri().replace("127.0.0.1", "localhost");
    for (target, followed) in [(other.uri(), 0), (named, 0), (server.uri(), 1)] {
        let token = Uuid::new_v4().simple().to_string();
        let at = format!("{EXPORT}{token}");
        let moved = format!("/moved/{token}");
        Mock::given(method("GET"))
            .and(path(at.as_str()))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{target}{moved}").as_str())
                    // As many servers answer a redirect.
                    .set_body_string(format!("<a href=\"{target}{moved}\">Found</a>")),
            )
            .mount(&server)
            .await;
        answer(&server, "GET", &moved, 503, "").await;

        let error = client.privacy().download_export(&token).await.unwrap_err();
        assert!(matches!(error, AxiamError::Network { .. }), "another type");
        assert!(
            !said(&error).contains(&token),
            "the Location is in the error"
        );
        assert_eq!(sent(&server, &at).await, 1);
        assert_eq!(sent(&server, &moved).await, followed);
    }
    let elsewhere = other.received_requests().await.expect("recording");
    assert!(elsewhere.is_empty(), "the redirect left the origin");
}
