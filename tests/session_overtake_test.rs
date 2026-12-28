//! CONTRACT.md §9 rule 8: a refresh still in flight never brings a session
//! back after a login, a device login, a logout or a close, and §18.1 rule 3:
//! logout and close leave the cookie jar empty.
//!
//! The server is a few lines of hand-written HTTP, so that the refresh
//! response can be held on the wire and released by the test.

#![cfg(feature = "rest")]

mod management_support;

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_sdk::AxiamError;
use axiam_sdk::client::AxiamClient;
use axiam_sdk::management::models::CreateGroupRequest;
use axiam_sdk::rest::account::PasswordResetRequest;
use management_support::{ORG_ID, TENANT_ID, sign_claims};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use uuid::Uuid;

/// The public half of the key `sign_claims` signs with.
const PUBLIC_X: &str = "_r-I_0nRSSV8kvwA93gwhX-hFRiWkaNk5HEud-DjnMk";

/// The bound on a call that must not wait for the held refresh.
const BOUND: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Session {
    access: String,
    jti: Uuid,
}

fn session() -> Session {
    let jti = Uuid::new_v4();
    let access = sign_claims(&json!({
        "sub": Uuid::new_v4().to_string(),
        "tenant_id": TENANT_ID,
        "org_id": ORG_ID,
        "iss": "axiam-test",
        "iat": 0,
        "exp": 9_999_999_999i64,
        "jti": jti.to_string(),
    }));
    Session { access, jti }
}

struct Seen {
    path: String,
    cookie: String,
    authorization: String,
    body: String,
}

struct Script {
    a: Session,
    /// What the held refresh answers with: the old session, rotated.
    a_rotated: Session,
    b: Session,
    refresh_arrived: Notify,
    release_refresh: Notify,
    /// A request the server holds: its arrival, and leave to answer it.
    held: Notify,
    release_held: Notify,
    /// Hold the next authz check and answer it `503`.
    hold_check: AtomicBool,
    /// Answer the next group listing `401` and expire the access cookie.
    expire_access_cookie: AtomicBool,
    /// The status of a logout answer; `0` answers nothing at all.
    logout_status: AtomicU16,
    seen: Mutex<Vec<Seen>>,
}

impl Script {
    fn requests(&self, path: &str) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path == path)
            .count()
    }

    /// `(cookie, authorization, body)` of the last request to `path`.
    fn last(&self, path: &str) -> (String, String, String) {
        let seen = self.seen.lock().unwrap();
        let s = seen
            .iter()
            .rev()
            .find(|s| s.path == path)
            .unwrap_or_else(|| panic!("no request to {path}"));
        (s.cookie.clone(), s.authorization.clone(), s.body.clone())
    }
}

fn cookies(session: &Session, name: &str) -> Vec<String> {
    vec![
        format!("axiam_access={}; Path=/; HttpOnly", session.access),
        format!("axiam_refresh={name}-refresh; Path=/; HttpOnly"),
        format!("axiam_csrf={name}-csrf; Path=/"),
    ]
}

async fn answer(script: Arc<Script>, mut stream: TcpStream) {
    let mut buffer = Vec::new();
    let (head_end, length) = loop {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..at]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (at + 4, length);
        }
    };
    while buffer.len() < head_end + length {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let body = String::from_utf8_lossy(&buffer[head_end..]).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let header = |name: &str| {
        head.lines()
            .find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
            })
            .unwrap_or_default()
    };
    script.seen.lock().unwrap().push(Seen {
        path: path.clone(),
        cookie: header("cookie"),
        authorization: header("authorization"),
        body: body.clone(),
    });

    let user = json!({ "id": Uuid::new_v4(), "username": "u", "email": "u@example.com" });
    let (status, set_cookies, reply): (u16, Vec<String>, Value) = match path.as_str() {
        "/oauth2/jwks" => (
            200,
            vec![],
            json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "test-kid-1",
                             "alg": "EdDSA", "x": PUBLIC_X}]}),
        ),
        "/api/v1/auth/login" => {
            if body.contains("slow") {
                script.held.notify_one();
                script.release_held.notified().await;
            }
            let (s, name) = if body.contains("b@example.com") {
                (&script.b, "b")
            } else {
                (&script.a, "a")
            };
            (
                200,
                cookies(s, name),
                json!({"user": user, "session_id": s.jti, "expires_in": 900}),
            )
        }
        "/api/v1/auth/refresh" => {
            script.refresh_arrived.notify_one();
            script.release_refresh.notified().await;
            (
                200,
                cookies(&script.a_rotated, "a-rotated"),
                json!({"expires_in": 900}),
            )
        }
        "/api/v1/auth/device" => (
            200,
            vec![],
            json!({"access_token": script.b.access, "token_type": "Bearer", "expires_in": 900}),
        ),
        "/api/v1/auth/logout" => match script.logout_status.load(Ordering::SeqCst) {
            0 => return std::future::pending().await,
            status => (status, vec![], json!({})),
        },
        "/api/v1/groups" if script.expire_access_cookie.swap(false, Ordering::SeqCst) => (
            401,
            vec!["axiam_access=; Max-Age=0; Path=/".into()],
            json!({"message": "expired"}),
        ),
        "/api/v1/groups" if script.requests("/api/v1/auth/refresh") == 1 => (
            200,
            vec![],
            json!({"id": Uuid::new_v4(), "name": "n", "description": "d",
                "tenant_id": Uuid::new_v4(), "metadata": {},
                "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"}),
        ),
        "/api/v1/groups" => {
            script.held.notify_one();
            script.release_held.notified().await;
            (401, vec![], json!({"message": "expired"}))
        }
        "/api/v1/authz/check" if script.hold_check.swap(false, Ordering::SeqCst) => {
            script.held.notify_one();
            script.release_held.notified().await;
            (503, vec![], json!({}))
        }
        "/api/v1/authz/check" => (200, vec![], json!({"allowed": true})),
        _ => (200, vec![], json!({})),
    };
    let body = reply.to_string();
    let mut response = format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for c in set_cookies {
        response.push_str(&format!("set-cookie: {c}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(&body);
    // The client may have abandoned the request; that is not a test failure.
    let _ = stream.write_all(response.as_bytes()).await;
}

async fn serve() -> (Arc<Script>, String) {
    let script = Arc::new(Script {
        a: session(),
        a_rotated: session(),
        b: session(),
        refresh_arrived: Notify::new(),
        release_refresh: Notify::new(),
        held: Notify::new(),
        release_held: Notify::new(),
        hold_check: AtomicBool::new(false),
        expire_access_cookie: AtomicBool::new(false),
        logout_status: AtomicU16::new(204),
        seen: Mutex::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let shared = script.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer(shared.clone(), stream));
        }
    });
    (script, url)
}

fn client(url: &str) -> AxiamClient {
    let cert = rcgen::generate_simple_self_signed(vec!["device-001".to_string()]).expect("rcgen");
    AxiamClient::builder()
        .base_url(url)
        .unwrap()
        .tenant_id(Uuid::parse_str(TENANT_ID).unwrap())
        .org_id(Uuid::parse_str(ORG_ID).unwrap())
        .request_timeout(Duration::from_secs(30))
        .with_client_cert(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap()
        .build()
        .unwrap()
}

/// The `Cookie` header of a call that attaches nothing itself, so it shows
/// what the jar holds.
async fn jar_on_a_sessionless_call(script: &Script, client: &AxiamClient) -> String {
    let request = PasswordResetRequest {
        email: "u@example.com".into(),
        ..PasswordResetRequest::default()
    };
    client
        .request_password_reset(&request)
        .await
        .expect("password reset");
    script.last("/api/v1/auth/reset").0
}

/// Sign in as A and put a refresh on the wire, held by the server.
async fn with_refresh_in_flight() -> (
    Arc<Script>,
    AxiamClient,
    tokio::task::JoinHandle<Result<(), AxiamError>>,
) {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    let refreshing = client.clone();
    let refresh = tokio::spawn(async move { refreshing.refresh().await });
    script.refresh_arrived.notified().await;
    (script, client, refresh)
}

/// Run `operation` with the refresh still held, then release the response.
/// Returns whether the operation finished without waiting for the release.
async fn while_held<T: Send + 'static>(
    script: &Script,
    operation: impl Future<Output = T> + Send + 'static,
) -> (bool, T) {
    let mut task = tokio::spawn(operation);
    let early = tokio::time::timeout(BOUND, &mut task).await;
    script.release_refresh.notify_one();
    match early {
        Ok(out) => (true, out.expect("join")),
        Err(_) => (false, task.await.expect("join")),
    }
}

fn check(client: &AxiamClient) -> impl Future<Output = Result<bool, AxiamError>> {
    let client = client.clone();
    async move { client.can("read", Uuid::new_v4(), None).await }
}

fn assert_auth<T: std::fmt::Debug>(result: Result<T, AxiamError>, what: &str) {
    assert!(
        matches!(result, Err(AxiamError::Auth { .. })),
        "{what}: expected AuthError, got {result:?}"
    );
}

#[tokio::test]
async fn refresh_in_flight_then_login_leaves_only_the_new_session() {
    let (script, client, refresh) = with_refresh_in_flight().await;

    let login = client.clone();
    let (early, result) = while_held(&script, async move {
        login
            .login("b@example.com", &Uuid::new_v4().to_string())
            .await
    })
    .await;
    result.expect("login B");
    let overtaken = refresh.await.expect("join");

    check(&client).await.expect("check as B");
    let (cookie, _, _) = script.last("/api/v1/authz/check");
    assert!(
        cookie.contains(&script.b.access) && !cookie.contains(&script.a_rotated.access),
        "REST must act as B: {cookie}"
    );
    assert!(!cookie.contains("a-rotated"), "{cookie}");
    assert!(early, "login waited for the refresh it replaces");
    assert_auth(overtaken, "the overtaken refresh");

    client.logout().await.expect("logout B");
    let (_, _, body) = script.last("/api/v1/auth/logout");
    assert!(
        body.contains(&script.b.jti.to_string()),
        "the token state must be B's: {body}"
    );
}

/// §9 rule 9: the logout waits for the refresh on the wire and signs out what it
/// rotated; the refresh's own caller is told at once.
#[tokio::test]
async fn refresh_in_flight_then_logout_leaves_nobody() {
    let (script, client, refresh) = with_refresh_in_flight().await;

    let logout = client.clone();
    let leaving = tokio::spawn(async move { logout.logout().await });
    assert_auth(refresh.await.expect("join"), "the overtaken refresh");
    assert!(
        !leaving.is_finished(),
        "logout did not wait for the refresh"
    );
    assert_eq!(script.requests("/api/v1/auth/logout"), 0);
    script.release_refresh.notify_one();
    leaving.await.expect("join").expect("logout");
    let (cookie, _, _) = script.last("/api/v1/auth/logout");
    assert!(cookie.contains(&script.a_rotated.access), "{cookie}");

    assert_auth(check(&client).await, "check after logout");
    assert_eq!(script.requests("/api/v1/authz/check"), 0, "no wire call");
    assert_auth(client.refresh().await, "refresh after logout");
    assert_eq!(script.requests("/api/v1/auth/refresh"), 1);

    assert_eq!(jar_on_a_sessionless_call(&script, &client).await, "");
}

#[tokio::test]
async fn refresh_in_flight_then_close_returns_at_once() {
    let (script, client, refresh) = with_refresh_in_flight().await;

    let closing = client.clone();
    let (early, ()) = while_held(&script, async move { closing.close().await }).await;
    assert!(early, "close waited for a hanging refresh");
    assert_auth(refresh.await.expect("join"), "the overtaken refresh");
}

#[tokio::test]
async fn refresh_in_flight_then_device_login_leaves_only_the_device() {
    let (script, client, refresh) = with_refresh_in_flight().await;

    let device = client.clone();
    let (early, result) = while_held(&script, async move {
        device.authenticate_device().await.map(|_| ())
    })
    .await;
    result.expect("device login");
    let overtaken = refresh.await.expect("join");

    check(&client).await.expect("check as the device");
    let (cookie, authorization, _) = script.last("/api/v1/authz/check");
    assert_eq!(cookie, "");
    assert_eq!(authorization, format!("Bearer {}", script.b.access));
    assert!(early, "the device login waited for the refresh it replaces");
    assert_auth(overtaken, "the overtaken refresh");
    assert_eq!(jar_on_a_sessionless_call(&script, &client).await, "");
}

/// Every caller waiting on the overtaken refresh fails; one wire call was made.
#[tokio::test]
async fn every_waiter_of_an_overtaken_refresh_fails() {
    let (script, client, first) = with_refresh_in_flight().await;
    let waiting = client.clone();
    let second = tokio::spawn(async move { waiting.refresh().await });
    // Let the second caller reach the guard.
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    let logout = client.clone();
    let leaving = tokio::spawn(async move { logout.logout().await });
    // Both waiters are told at once, while the call is still on the wire.
    assert_auth(first.await.expect("join"), "leader");
    assert_auth(second.await.expect("join"), "waiter");
    script.release_refresh.notify_one();
    leaving.await.expect("join").expect("logout");

    assert_eq!(script.requests("/api/v1/auth/refresh"), 1);
}

// ---------------------------------------------------------------------------
// A request belongs to the session it was sent under
// ---------------------------------------------------------------------------

fn create_group(client: &AxiamClient) -> tokio::task::JoinHandle<Result<(), AxiamError>> {
    let client = client.clone();
    tokio::spawn(async move {
        let body = CreateGroupRequest {
            name: "n".into(),
            description: "d".into(),
            metadata: None,
        };
        client.groups().create(&body).await.map(|_| ())
    })
}

/// A's `POST` is answered `401` only after B has signed in: no refresh of B's
/// session, and no replay of A's request under it.
#[tokio::test]
async fn a_late_401_is_not_refreshed_or_replayed_under_a_new_login() {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    let post = create_group(&client);
    script.held.notified().await;

    client
        .login("b@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login B");
    script.release_refresh.notify_one();
    script.release_held.notify_one();
    // A replay would be held too.
    script.release_held.notify_one();

    assert_auth(post.await.expect("join"), "A's POST");
    assert_eq!(script.requests("/api/v1/groups"), 1);
    assert_eq!(script.requests("/api/v1/auth/refresh"), 0);
    check(&client).await.expect("B is untouched");
    assert!(
        script
            .last("/api/v1/authz/check")
            .0
            .contains(&script.b.access)
    );
}

/// The same when the request leaves while the other sign-in is still on the
/// wire, still carrying A's cookies.
#[tokio::test]
async fn a_request_sent_during_a_sign_in_is_not_replayed_under_it() {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    let signing_in = client.clone();
    let login = tokio::spawn(async move {
        signing_in
            // The mock holds a body that says "slow".
            .login("b@example.com", &format!("slow-{}", Uuid::new_v4()))
            .await
            .map(|_| ())
    });
    script.held.notified().await;
    let post = create_group(&client);
    script.held.notified().await;

    script.release_refresh.notify_one();
    // `notify_one` wakes the longest waiter: the login first.
    script.release_held.notify_one();
    login.await.expect("join").expect("login B");
    script.release_held.notify_one();
    script.release_held.notify_one();

    assert_auth(post.await.expect("join"), "the POST");
    assert_eq!(script.requests("/api/v1/groups"), 1);
    assert_eq!(script.requests("/api/v1/auth/refresh"), 0);
}

/// Nor does a §16 retry carry a request into the next session.
#[tokio::test]
async fn a_retry_is_not_sent_under_a_new_login() {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    script.hold_check.store(true, Ordering::SeqCst);
    let sending = client.clone();
    let checking = tokio::spawn(async move { check(&sending).await });
    script.held.notified().await;

    client
        .login("b@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login B");
    script.release_held.notify_one();

    assert_auth(checking.await.expect("join"), "A's check");
    assert_eq!(script.requests("/api/v1/authz/check"), 1);
}

// ---------------------------------------------------------------------------
// logout clears the local credentials whatever the server answers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn logout_clears_the_session_whatever_the_server_answers() {
    // 0: the server never answers, so the request times out.
    for status in [204, 401, 500, 0] {
        let (script, url) = serve().await;
        let client = client(&url);
        client
            .login("a@example.com", &Uuid::new_v4().to_string())
            .await
            .expect("login A");
        script.logout_status.store(status, Ordering::SeqCst);

        let result = client.logout().await;
        assert_eq!(result.is_ok(), status == 204, "{status}: {result:?}");

        assert_auth(check(&client).await, &format!("{status}: check"));
        assert_eq!(script.requests("/api/v1/authz/check"), 0, "{status}");
        assert_auth(client.refresh().await, &format!("{status}: refresh"));
        assert_auth(
            create_group(&client).await.expect("join"),
            &format!("{status}: management"),
        );
        assert_eq!(script.requests("/api/v1/groups"), 0, "{status}");
        assert_eq!(
            jar_on_a_sessionless_call(&script, &client).await,
            "",
            "{status}"
        );
    }
}

/// A caller that stops waiting for `logout` is signed out all the same.
#[tokio::test]
async fn a_cancelled_logout_still_clears_the_session() {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    script.logout_status.store(0, Ordering::SeqCst);

    let leaving = client.clone();
    let logout = tokio::spawn(async move { leaving.logout().await });
    while script.requests("/api/v1/auth/logout") == 0 {
        tokio::task::yield_now().await;
    }
    logout.abort();
    let _ = logout.await;
    // The request's own timeout ends the logout; the jar empties then.
    let cleared = tokio::time::timeout(BOUND, async {
        while !jar_on_a_sessionless_call(&script, &client).await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(cleared.is_ok(), "the abandoned logout left the cookies");
    assert_auth(check(&client).await, "check");
}

// ---------------------------------------------------------------------------
// Automatic refresh once the access cookie has expired
// ---------------------------------------------------------------------------

/// The access cookie lives as long as its token. Once it has left the jar, a
/// `401` still refreshes with the refresh cookie and replays.
#[tokio::test]
async fn an_expired_access_cookie_still_refreshes_automatically() {
    let (script, url) = serve().await;
    let client = client(&url);
    client
        .login("a@example.com", &Uuid::new_v4().to_string())
        .await
        .expect("login A");
    script.expire_access_cookie.store(true, Ordering::SeqCst);
    script.release_refresh.notify_one();

    create_group(&client)
        .await
        .expect("join")
        .expect("refreshed and replayed");
    assert_eq!(script.requests("/api/v1/auth/refresh"), 1);
    assert!(
        !script
            .last("/api/v1/auth/refresh")
            .0
            .contains("axiam_access=")
    );
}
