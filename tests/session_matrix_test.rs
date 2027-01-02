//! The session matrix: CONTRACT.md §9 rules 6(d), 8, 9 and 10, §17.1 rule 9
//! and §18.1 rule 3, one test per row, over REST. The test numbers follow the
//! contract's "required tests for session changes".
//!
//! One client, users A then B; the test holds and releases the server's
//! answers, so every order of events is produced rather than hoped for.

#![cfg(feature = "rest")]

mod management_support;
mod matrix_support;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axiam_sdk::client::AxiamClient;
use axiam_sdk::management::manifest::ManifestBuilder;
use axiam_sdk::management::models::CreateGroupRequest;
use axiam_sdk::management::page::PageRequest;
use axiam_sdk::oidc::{
    CibaAwaitParams, CibaClock, CibaInitiateResponse, DeviceLoginParams, OidcConfiguration,
    SsoCompleteHandoffParams, SsoCompleteOauth2Params, SsoCompleteParams, SsoStartParams,
};
use axiam_sdk::rest::account::PasswordResetRequest;
use axiam_sdk::telemetry::TelemetryEvent;
use axiam_sdk::{AxiamError, Sensitive};
use management_support::{ORG_ID, TENANT_ID};
use matrix_support::*;
use serde_json::json;
use tokio::task::JoinHandle;
use uuid::Uuid;

fn assert_auth<T: std::fmt::Debug>(result: Result<T, AxiamError>, what: &str) {
    assert!(
        matches!(result, Err(AxiamError::Auth { .. })),
        "{what}: expected AuthError, got {result:?}"
    );
}

fn check(client: &AxiamClient) -> JoinHandle<Result<bool, AxiamError>> {
    check_of(client, Uuid::new_v4())
}

fn check_of(client: &AxiamClient, resource: Uuid) -> JoinHandle<Result<bool, AxiamError>> {
    let client = client.clone();
    tokio::spawn(async move { client.can("read", resource, None).await })
}

fn refresh(client: &AxiamClient) -> JoinHandle<Result<(), AxiamError>> {
    let client = client.clone();
    tokio::spawn(async move { client.refresh().await })
}

fn logout(client: &AxiamClient) -> JoinHandle<Result<(), AxiamError>> {
    let client = client.clone();
    tokio::spawn(async move { client.logout().await })
}

fn sign_in(client: &AxiamClient) -> JoinHandle<Result<(), AxiamError>> {
    let client = client.clone();
    tokio::spawn(async move {
        client
            .login("u@example.com", &Uuid::new_v4().to_string())
            .await
            .map(|_| ())
    })
}

fn create_group(client: &AxiamClient) -> JoinHandle<Result<(), AxiamError>> {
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

fn group() -> serde_json::Value {
    json!({"id": Uuid::new_v4(), "name": "n", "description": "d",
        "tenant_id": TENANT_ID, "metadata": {},
        "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"})
}

fn allowed() -> Reply {
    Reply::new(200).body(json!({"allowed": true}))
}

/// The client's session is `session`, on the wire: its cookies, its CSRF value
/// and nothing of the others'.
async fn assert_acts_as(server: &mut Server, client: &AxiamClient, session: &Session) {
    let task = check(client);
    let request = server.next(CHECK).await;
    let expected = format!("axiam_access={}", session.access);
    assert!(
        request.cookie.contains(&expected),
        "expected {}'s access cookie, got {}",
        session.name,
        request.cookie
    );
    assert_eq!(request.csrf, format!("{}-csrf", session.name), "CSRF value");
    request.reply(allowed());
    task.await.expect("join").expect("check");
}

/// Nobody is signed in: authenticated calls fail without a request, and the
/// cookie jar is empty.
async fn assert_signed_out(server: &mut Server, client: &AxiamClient) {
    let before = server.count(CHECK);
    assert_auth(check(client).await.expect("join"), "check");
    assert_auth(create_group(client).await.expect("join"), "management");
    assert_auth(client.mfa_enroll().await, "account");
    assert_auth(client.webauthn_register_start().await, "webauthn");
    assert_auth(client.refresh().await, "refresh");
    assert_eq!(server.count(CHECK), before, "no wire call");
    server.assert_quiet();

    // A call that attaches nothing of its own shows what the jar holds.
    let asking = client.clone();
    let task = tokio::spawn(async move {
        let request = PasswordResetRequest {
            email: "u@example.com".into(),
            ..PasswordResetRequest::default()
        };
        asking.request_password_reset(&request).await
    });
    let request = server.next("/api/v1/auth/reset").await;
    assert_eq!(request.cookie, "", "the jar is empty");
    assert_eq!(request.csrf, "");
    request.reply(Reply::new(200));
    task.await.expect("join").expect("reset");
}

/// Run `action` from the telemetry sink, to completion, when `when` matches:
/// an event the SDK emits between two steps, so that a session change lands
/// exactly there. Needs a multi-thread runtime.
type Action = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
struct OnEvent(Arc<Mutex<Option<Armed>>>);

/// What to run, and on which event.
type Armed = (fn(&TelemetryEvent) -> bool, Action);

impl OnEvent {
    fn client(&self, url: &str) -> AxiamClient {
        self.build(builder(url))
    }

    fn build(&self, builder: axiam_sdk::client::AxiamClientBuilder) -> AxiamClient {
        let hook = self.0.clone();
        builder
            .telemetry_hook(move |event: &TelemetryEvent| {
                let action = {
                    let mut slot = hook.lock().unwrap();
                    match slot.as_ref() {
                        Some((when, _)) if when(event) => slot.take().map(|(_, a)| a),
                        _ => None,
                    }
                };
                if let Some(action) = action {
                    action();
                }
            })
            .build()
            .expect("client")
    }

    fn client_with_retry(&self, url: &str) -> AxiamClient {
        self.build(builder(url).retry_enabled(true))
    }

    fn arm(&self, when: fn(&TelemetryEvent) -> bool, action: Action) {
        *self.0.lock().unwrap() = Some((when, action));
    }
}

/// Sign `client` in as `session` from inside a telemetry hook.
fn login_now(
    server: Arc<tokio::sync::Mutex<Server>>,
    client: AxiamClient,
    session: Session,
) -> Action {
    let handle = tokio::runtime::Handle::current();
    Box::new(move || {
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                let mut server = server.lock().await;
                login(&mut server, &client, &session).await;
            });
        });
    })
}

/// Sign `client` out from inside a telemetry hook.
fn logout_now(server: Arc<tokio::sync::Mutex<Server>>, client: AxiamClient) -> Action {
    let handle = tokio::runtime::Handle::current();
    Box::new(move || {
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                let leaving = logout(&client);
                server
                    .lock()
                    .await
                    .next(LOGOUT)
                    .await
                    .reply(Reply::new(204));
                leaving.await.expect("join").expect("logout");
            });
        });
    })
}

// ---------------------------------------------------------------------------
// 1 to 3: a refresh of the earlier session
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_01_refresh_in_flight_then_login() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, rotated, b) = (Session::new("a"), Session::new("a2"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let first = refresh(&client);
    let held = server.next(REFRESH).await;
    let second = refresh(&client);
    settle().await;
    login(&mut server, &client, &b).await;
    held.reply(rotated.refreshed());

    assert_auth(first.await.expect("join"), "leader");
    assert_auth(second.await.expect("join"), "waiter");
    assert_eq!(server.count(REFRESH), 1);
    assert_acts_as(&mut server, &client, &b).await;

    let leaving = logout(&client);
    let request = server.next(LOGOUT).await;
    assert!(
        request.body.contains(&b.jti.to_string()),
        "{}",
        request.body
    );
    assert!(
        !request.cookie.contains(&rotated.access),
        "{}",
        request.cookie
    );
    assert!(!request.cookie.contains("a2-"), "{}", request.cookie);
    request.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");
}

#[tokio::test]
async fn row_02_refresh_created_but_not_sent_then_login() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let a = Session::new("a");
    // The same access token string, so that only the session tells the two
    // apart: B differs in its refresh and CSRF cookies.
    let b = Session {
        name: "b",
        ..a.clone()
    };
    login(&mut server, &client, &a).await;

    let first = refresh(&client);
    let held = server.next(REFRESH).await;
    let queued = refresh(&client);
    settle().await;
    login(&mut server, &client, &b).await;
    held.reply(a.refreshed());

    assert_auth(first.await.expect("join"), "leader");
    assert_auth(queued.await.expect("join"), "queued");
    settle().await;
    assert_eq!(server.count(REFRESH), 1, "nothing was sent with B's cookie");
    server.assert_quiet();
}

#[tokio::test]
async fn row_03_refresh_in_flight_then_logout() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, rotated) = (Session::new("a"), Session::new("a2"));
    login(&mut server, &client, &a).await;

    let refreshing = refresh(&client);
    let held = server.next(REFRESH).await;
    let queued = refresh(&client);
    settle().await;
    let leaving = logout(&client);
    settle().await;
    // Rule 9: the logout waits for the refresh rather than present the same
    // single-use token again.
    server.assert_quiet();
    held.reply(rotated.refreshed());
    let request = server.next(LOGOUT).await;
    assert!(
        request.cookie.contains(&rotated.access),
        "{}",
        request.cookie
    );
    assert_eq!(request.csrf, "a2-csrf");
    request.reply(Reply::new(204));

    leaving.await.expect("join").expect("logout");
    assert_auth(refreshing.await.expect("join"), "leader");
    assert_auth(queued.await.expect("join"), "queued");
    assert_eq!(server.count(REFRESH), 1);
    assert_signed_out(&mut server, &client).await;
}

#[tokio::test]
async fn row_03_refresh_created_but_not_sent_then_close() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, rotated) = (Session::new("a"), Session::new("a2"));
    login(&mut server, &client, &a).await;

    let refreshing = refresh(&client);
    let held = server.next(REFRESH).await;
    let queued = refresh(&client);
    settle().await;
    client.close().await;
    held.reply(rotated.refreshed());

    assert_auth(refreshing.await.expect("join"), "leader");
    assert_auth(queued.await.expect("join"), "queued");
    settle().await;
    assert_eq!(server.count(REFRESH), 1, "nothing is sent after close");
    server.assert_quiet();
}

// ---------------------------------------------------------------------------
// 4 and 5: a request belongs to the session it was sent under
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_04_late_401_of_a_management_call() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let post = create_group(&client);
    let held = server.next(GROUPS).await;
    login(&mut server, &client, &b).await;
    held.reply(Reply::new(401));

    assert_auth(post.await.expect("join"), "A's POST");
    assert_eq!(server.count(GROUPS), 1);
    assert_eq!(server.count(REFRESH), 0);
    assert_acts_as(&mut server, &client, &b).await;
}

#[tokio::test]
async fn row_04_late_401_of_a_check() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let task = check(&client);
    let held = server.next(CHECK).await;
    login(&mut server, &client, &b).await;
    held.reply(Reply::new(401));

    assert_auth(task.await.expect("join"), "A's check");
    assert_eq!(server.count(CHECK), 1);
    assert_eq!(server.count(REFRESH), 0);
}

fn is_replay(event: &TelemetryEvent) -> bool {
    matches!(event, TelemetryEvent::RequestStart { attempt: 1, .. })
}

/// A check's first attempt is 1, its replay after a refresh 2.
fn is_check_replay(event: &TelemetryEvent) -> bool {
    matches!(event, TelemetryEvent::RequestStart { attempt: 2, .. })
}

async fn login_between_refresh_and_replay(
    path: &'static str,
    send: fn(&AxiamClient) -> JoinHandle<Result<(), AxiamError>>,
) {
    let server = Arc::new(tokio::sync::Mutex::new(Server::start().await));
    let url = server.lock().await.url.clone();
    let hook = OnEvent::default();
    let client = hook.client(&url);
    let (a, rotated, b) = (Session::new("a"), Session::new("a2"), Session::new("b"));
    login(&mut *server.lock().await, &client, &a).await;

    hook.arm(
        if path == CHECK {
            is_check_replay
        } else {
            is_replay
        },
        login_now(server.clone(), client.clone(), b.clone()),
    );
    let request = send(&client);
    server.lock().await.next(path).await.reply(Reply::new(401));
    server
        .lock()
        .await
        .next(REFRESH)
        .await
        .reply(rotated.refreshed());

    assert_auth(request.await.expect("join"), "the replay");
    let mut server = server.lock().await;
    assert_eq!(server.count(path), 1, "no replay");
    assert_acts_as(&mut server, &client, &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn row_05_login_between_refresh_and_replay_of_a_management_call() {
    login_between_refresh_and_replay(GROUPS, create_group).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn row_05_login_between_refresh_and_replay_of_a_check() {
    login_between_refresh_and_replay(CHECK, |client| {
        let client = client.clone();
        tokio::spawn(async move { client.can("read", Uuid::new_v4(), None).await.map(|_| ()) })
    })
    .await;
}

/// §9 rule 1 for `check_access` and `batch_check`: a `401` refreshes once and
/// sends the request again.
#[tokio::test]
async fn a_401_on_a_check_refreshes_and_replays_once() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, rotated) = (Session::new("a"), Session::new("a2"));
    login(&mut server, &client, &a).await;

    let task = check(&client);
    server.next(CHECK).await.reply(Reply::new(401));
    server.next(REFRESH).await.reply(rotated.refreshed());
    let replay = server.next(CHECK).await;
    assert!(replay.cookie.contains(&rotated.access), "{}", replay.cookie);
    replay.reply(allowed());
    assert!(task.await.expect("join").expect("check"));

    let batching = client.clone();
    let batch = tokio::spawn(async move { batching.batch_check(Vec::new()).await });
    server
        .next("/api/v1/authz/check/batch")
        .await
        .reply(Reply::new(401));
    server.next(REFRESH).await.reply(a.refreshed());
    server
        .next("/api/v1/authz/check/batch")
        .await
        .reply(Reply::new(401));
    assert_auth(batch.await.expect("join"), "a second 401 is the answer");
    server.assert_quiet();
}

// ---------------------------------------------------------------------------
// 6 and 7: logout
// ---------------------------------------------------------------------------

async fn late_logout_answer(answer: Option<Reply>) {
    let mut server = Server::start().await;
    let client = builder(&server.url)
        .request_timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let leaving = logout(&client);
    let held = server.next(LOGOUT).await;
    login(&mut server, &client, &b).await;
    let held = match answer {
        Some(reply) => {
            held.reply(reply);
            None
        }
        // Never answered: the deadline ends it.
        None => Some(held),
    };
    let _ = leaving.await.expect("join");
    drop(held);
    assert_acts_as(&mut server, &client, &b).await;
}

fn clearing() -> Vec<String> {
    vec![
        "axiam_access=; Max-Age=0; Path=/".into(),
        format!("axiam_refresh=; Max-Age=0; Path={REFRESH}"),
        "axiam_csrf=; Max-Age=0; Path=/".into(),
    ]
}

#[tokio::test]
async fn row_06_late_logout_204_with_set_cookie() {
    late_logout_answer(Some(Reply::new(204).cookies(clearing()))).await;
}

#[tokio::test]
async fn row_06_late_logout_204_without_set_cookie() {
    late_logout_answer(Some(Reply::new(204))).await;
}

#[tokio::test]
async fn row_06_late_logout_500() {
    late_logout_answer(Some(Reply::new(500).cookies(clearing()))).await;
}

#[tokio::test]
async fn row_06_late_logout_timeout() {
    late_logout_answer(None).await;
}

#[tokio::test]
async fn row_07_logout_leaves_nothing_whatever_the_answer() {
    for status in [Some(204), Some(500), None] {
        let mut server = Server::start().await;
        let client = builder(&server.url)
            .request_timeout(Duration::from_secs(5))
            .build()
            .expect("client");
        let (a, rotated) = (Session::new("a"), Session::new("a2"));
        login(&mut server, &client, &a).await;
        // The access cookie has run out.
        let task = check(&client);
        server
            .next(CHECK)
            .await
            .reply(allowed().expiring_the_access_cookie());
        task.await.expect("join").expect("check");

        let leaving = logout(&client);
        server.next(REFRESH).await.reply(rotated.refreshed());
        let held = server.next(LOGOUT).await;
        let held = match status {
            Some(status) => {
                held.reply(Reply::new(status));
                None
            }
            None => Some(held),
        };
        let outcome = leaving.await.expect("join");
        assert_eq!(
            outcome.is_ok(),
            status == Some(204),
            "{status:?}: {outcome:?}"
        );
        drop(held);
        assert_signed_out(&mut server, &client).await;
    }
}

// ---------------------------------------------------------------------------
// 8 and 9: a sign-in that must not, or cannot, take effect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_08_login_in_flight_then_logout() {
    for signed_in_first in [true, false] {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let (a, b) = (Session::new("a"), Session::new("b"));
        if signed_in_first {
            login(&mut server, &client, &a).await;
        }

        let late = sign_in(&client);
        let held = server.next(LOGIN).await;
        let leaving = logout(&client);
        if signed_in_first {
            // It does not wait for the sign-in.
            server.next(LOGOUT).await.reply(Reply::new(204));
        }
        let left = leaving.await.expect("join");
        assert_eq!(left.is_ok(), signed_in_first, "{left:?}");
        held.reply(b.login());

        assert_auth(late.await.expect("join"), "the late login");
        if signed_in_first {
            assert_signed_out(&mut server, &client).await;
        } else {
            // A client that held no session is not "logged out": nothing of
            // the late sign-in reached it.
            assert_auth(create_group(&client).await.expect("join"), "management");
            assert_auth(client.refresh().await, "refresh");
            server.assert_quiet();
            let task = check(&client);
            let request = server.next(CHECK).await;
            assert_eq!(request.cookie, "", "no cookie of the late sign-in");
            request.reply(allowed());
            task.await.expect("join").expect("check");
        }
    }
}

#[tokio::test]
async fn row_08_login_in_flight_then_close() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let b = Session::new("b");

    let late = sign_in(&client);
    let held = server.next(LOGIN).await;
    client.close().await;
    held.reply(b.login());

    let outcome = late.await.expect("join");
    assert!(outcome.is_err(), "the late login: {outcome:?}");
    server.assert_quiet();
}

#[tokio::test]
async fn row_08_mfa_challenge_after_logout_cannot_be_completed() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let a = Session::new("a");
    login(&mut server, &client, &a).await;

    let late = sign_in(&client);
    let held = server.next(LOGIN).await;
    let leaving = logout(&client);
    server.next(LOGOUT).await.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");
    held.reply(
        Reply::new(202).body(json!({"challenge_token": "c", "available_methods": ["totp"]})),
    );

    assert_auth(late.await.expect("join"), "the late challenge");
    assert_auth(client.verify_mfa("123456").await, "no challenge is held");
    server.assert_quiet();
}

#[tokio::test]
async fn row_09_a_login_without_a_session_leaves_the_old_one_whole() {
    let b = Session::new("b");
    let mut bad_token = Session::new("b");
    bad_token.access = "not-a-token".into();
    let answers = [
        Reply::new(200).cookies(b.cookies()).raw("{not json"),
        Reply::new(202)
            .cookies(b.cookies())
            .body(json!({"challenge_token": "c", "available_methods": ["totp"]})),
        bad_token.login(),
    ];
    for answer in answers {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let a = Session::new("a");
        login(&mut server, &client, &a).await;

        let second = sign_in(&client);
        server.next(LOGIN).await.reply(answer);
        let _ = second.await.expect("join");

        assert_acts_as(&mut server, &client, &a).await;
        let rotating = refresh(&client);
        let request = server.next(REFRESH).await;
        assert_eq!(
            request.cookie.matches("a-refresh").count(),
            1,
            "{}",
            request.cookie
        );
        assert!(!request.cookie.contains("b-refresh"), "{}", request.cookie);
        request.reply(a.refreshed());
        rotating.await.expect("join").expect("refresh");
    }
}

// ---------------------------------------------------------------------------
// 10: any other late answer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_10_late_answers_set_no_cookie() {
    type Start = fn(AxiamClient) -> JoinHandle<()>;
    let calls: [(&str, Start); 5] = [
        (CHECK, |c| {
            tokio::spawn(async move {
                let _ = c.can("read", Uuid::new_v4(), None).await;
            })
        }),
        (GROUPS, |c| {
            tokio::spawn(async move {
                let _ = c
                    .groups()
                    .create(&CreateGroupRequest {
                        name: "n".into(),
                        description: "d".into(),
                        metadata: None,
                    })
                    .await;
            })
        }),
        ("/api/v1/auth/mfa/enroll", |c| {
            tokio::spawn(async move {
                let _ = c.mfa_enroll().await;
            })
        }),
        ("/api/v1/auth/webauthn/register/start", |c| {
            tokio::spawn(async move {
                let _ = c.webauthn_register_start().await;
            })
        }),
        ("/api/v1/users/me/federation-links", |c| {
            tokio::spawn(async move {
                let _ = c.list_my_provider_links().await;
            })
        }),
    ];
    for (path, start) in calls {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let (a, rotated, b) = (Session::new("a"), Session::new("a2"), Session::new("b"));
        login(&mut server, &client, &a).await;

        let late = start(client.clone());
        let held = server.next(path).await;
        login(&mut server, &client, &b).await;
        held.reply(Reply::new(200).cookies(rotated.cookies()));
        late.await.expect("join");

        assert_acts_as(&mut server, &client, &b).await;
    }
}

// ---------------------------------------------------------------------------
// 11: the decision memo
// ---------------------------------------------------------------------------

fn memo_client(url: &str) -> AxiamClient {
    builder(url)
        .decision_memo_ttl(Duration::from_secs(5))
        .build()
        .expect("client")
}

#[tokio::test]
async fn row_11_a_check_in_flight_does_not_feed_the_next_user() {
    let mut server = Server::start().await;
    let client = memo_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;
    let resource = Uuid::new_v4();

    let as_a = check_of(&client, resource);
    let held = server.next(CHECK).await;
    login(&mut server, &client, &b).await;
    held.reply(allowed());
    assert!(as_a.await.expect("join").expect("A's own answer"));

    let as_b = check_of(&client, resource);
    server
        .next(CHECK)
        .await
        .reply(Reply::new(200).body(json!({"allowed": false})));
    assert!(!as_b.await.expect("join").expect("B's answer"));
}

#[tokio::test]
async fn row_11_a_refresh_clears_the_memo() {
    let mut server = Server::start().await;
    let client = memo_client(&server.url);
    let (a, rotated) = (Session::new("a"), Session::new("a2"));
    login(&mut server, &client, &a).await;
    let resource = Uuid::new_v4();

    // Asked while the refresh is on the wire, so that only the clearing after
    // it can drop the entry.
    let rotating = refresh(&client);
    let held = server.next(REFRESH).await;
    let first = check_of(&client, resource);
    server.next(CHECK).await.reply(allowed());
    first.await.expect("join").expect("check");
    held.reply(rotated.refreshed());
    rotating.await.expect("join").expect("refresh");

    let again = check_of(&client, resource);
    server.next(CHECK).await.reply(allowed());
    again.await.expect("join").expect("check");
}

// ---------------------------------------------------------------------------
// 12: an operation of several requests
// ---------------------------------------------------------------------------

fn first_page() -> Reply {
    Reply::new(200).body(json!({"items": [group()], "total": 2, "offset": 0, "limit": 1}))
}

#[tokio::test]
async fn row_12_an_auto_paged_listing_stops() {
    for leave in [false, true] {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let (a, b) = (Session::new("a"), Session::new("b"));
        login(&mut server, &client, &a).await;

        let listing = client.clone();
        let all =
            tokio::spawn(async move { listing.groups().list_all(PageRequest::first(1)).await });
        let held = server.next(GROUPS).await;
        if leave {
            let leaving = logout(&client);
            server.next(LOGOUT).await.reply(Reply::new(204));
            leaving.await.expect("join").expect("logout");
        } else {
            login(&mut server, &client, &b).await;
        }
        held.reply(first_page());

        assert_auth(all.await.expect("join"), "the listing");
        assert_eq!(server.count(GROUPS), 1, "no second page");
        server.assert_quiet();
    }
}

#[tokio::test]
async fn row_12_a_manifest_apply_stops() {
    let mut server = Server::start().await;
    let client = builder(&server.url).build().expect("client");
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let applying = client.clone();
    let apply = tokio::spawn(async move {
        let mut builder = ManifestBuilder::new();
        builder.role("viewer", "Viewer", "read only", true);
        let manifest = builder.build();
        applying.manifest().apply(&manifest).await
    });
    let held = server.next("/api/v1/resources").await;
    login(&mut server, &client, &b).await;
    held.reply(Reply::new(200).body(json!({"items": [], "total": 0, "offset": 0, "limit": 200})));

    let outcome = apply.await.expect("join");
    assert!(
        matches!(outcome, Err(AxiamError::Auth { .. })),
        "the apply: {outcome:?}"
    );
    server.assert_quiet();
}

// ---------------------------------------------------------------------------
// 14: a stalled body
// ---------------------------------------------------------------------------

fn short_deadline(url: &str) -> AxiamClient {
    builder(url)
        .request_timeout(Duration::from_secs(5))
        .build()
        .expect("client")
}

#[tokio::test]
async fn row_14_login_has_a_deadline_over_the_body() {
    let mut server = Server::start().await;
    let client = short_deadline(&server.url);
    let late = sign_in(&client);
    server
        .next(LOGIN)
        .await
        .reply(Session::new("a").login().stalled());
    assert!(late.await.expect("join").is_err());
    assert_auth(
        create_group(&client).await.expect("join"),
        "nobody signed in",
    );
}

#[tokio::test]
async fn row_14_refresh_has_a_deadline_and_releases_its_waiters() {
    let mut server = Server::start().await;
    let client = short_deadline(&server.url);
    let a = Session::new("a");
    login(&mut server, &client, &a).await;

    let first = refresh(&client);
    let held = server.next(REFRESH).await;
    let second = refresh(&client);
    settle().await;
    held.reply(a.refreshed().stalled());

    assert!(first.await.expect("join").is_err());
    assert!(second.await.expect("join").is_err());
    assert_eq!(server.count(REFRESH), 1, "one call, one outcome");

    let later = refresh(&client);
    server.next(REFRESH).await.reply(a.refreshed());
    later.await.expect("join").expect("a later refresh");
}

#[tokio::test]
async fn row_14_logout_has_a_deadline_and_still_clears() {
    let mut server = Server::start().await;
    let client = short_deadline(&server.url);
    login(&mut server, &client, &Session::new("a")).await;

    let leaving = logout(&client);
    server.next(LOGOUT).await.reply(Reply::new(500).stalled());
    assert!(leaving.await.expect("join").is_err());
    assert_signed_out(&mut server, &client).await;
}

// ---------------------------------------------------------------------------
// 15: a cancelled caller
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_15_cancelling_the_leader_or_a_waiter_of_a_refresh() {
    for cancel_leader in [true, false] {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let (a, rotated) = (Session::new("a"), Session::new("a2"));
        login(&mut server, &client, &a).await;

        let leader = refresh(&client);
        let held = server.next(REFRESH).await;
        let one = refresh(&client);
        let other = refresh(&client);
        settle().await;
        let (cancelled, kept) = if cancel_leader {
            (leader, [one, other])
        } else {
            (one, [leader, other])
        };
        cancelled.abort();
        assert!(cancelled.await.expect_err("aborted").is_cancelled());
        held.reply(rotated.refreshed());
        for task in kept {
            task.await
                .expect("join")
                .expect("the others get the outcome");
        }
        assert_eq!(server.count(REFRESH), 1);
        assert_acts_as(&mut server, &client, &rotated).await;

        let later = refresh(&client);
        server.next(REFRESH).await.reply(a.refreshed());
        later.await.expect("join").expect("a later refresh");
    }
}

#[tokio::test]
async fn row_15_cancelling_a_login_leaves_the_old_session_whole() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let late = sign_in(&client);
    let held = server.next(LOGIN).await;
    late.abort();
    assert!(late.await.expect_err("aborted").is_cancelled());
    held.reply(b.login());

    assert_acts_as(&mut server, &client, &a).await;
}

#[tokio::test]
async fn row_15_cancelling_a_logout_still_ends_the_session() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    login(&mut server, &client, &Session::new("a")).await;

    let leaving = logout(&client);
    let held = server.next(LOGOUT).await;
    leaving.abort();
    assert!(leaving.await.expect_err("aborted").is_cancelled());
    held.reply(Reply::new(204));

    assert_signed_out(&mut server, &client).await;
}

// ---------------------------------------------------------------------------
// 16: after a failed or overtaken refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn row_16_a_refused_refresh_is_shared_once_and_never_reused() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let a = Session::new("a");
    login(&mut server, &client, &a).await;

    let first = refresh(&client);
    let held = server.next(REFRESH).await;
    let second = refresh(&client);
    settle().await;
    held.reply(Reply::new(401));
    assert_auth(first.await.expect("join"), "leader");
    assert_auth(second.await.expect("join"), "waiter");
    assert_eq!(server.count(REFRESH), 1, "one call, one outcome");

    let later = refresh(&client);
    server.next(REFRESH).await.reply(a.refreshed());
    later.await.expect("join").expect("a fresh refresh");
}

#[tokio::test]
async fn row_16_after_an_overtaken_refresh_the_next_is_the_new_sessions() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut server, &client, &a).await;

    let overtaken = refresh(&client);
    let held = server.next(REFRESH).await;
    login(&mut server, &client, &b).await;
    assert_auth(overtaken.await.expect("join"), "A's refresh");

    // While A's is still on the wire.
    let next = refresh(&client);
    let request = server.next(REFRESH).await;
    assert!(request.cookie.contains("b-refresh"), "{}", request.cookie);
    request.reply(b.refreshed());
    next.await.expect("join").expect("B's refresh");
    held.reply(a.refreshed());
    assert_acts_as(&mut server, &client, &b).await;
}

// ---------------------------------------------------------------------------
// 17: logout with an expired access cookie
// ---------------------------------------------------------------------------

async fn signed_in_with_an_expired_access_cookie() -> (Server, AxiamClient, Session) {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let a = Session::new("a");
    login(&mut server, &client, &a).await;
    let task = check(&client);
    server
        .next(CHECK)
        .await
        .reply(allowed().expiring_the_access_cookie());
    task.await.expect("join").expect("check");
    (server, client, a)
}

#[tokio::test]
async fn row_17_logout_refreshes_once_then_logs_out() {
    let (mut server, client, _a) = signed_in_with_an_expired_access_cookie().await;
    let rotated = Session::new("a2");

    let leaving = logout(&client);
    let renewal = server.next(REFRESH).await;
    assert!(renewal.cookie.contains("a-refresh"), "{}", renewal.cookie);
    assert_eq!(renewal.csrf, "a-csrf");
    assert!(renewal.body.contains(TENANT_ID), "{}", renewal.body);
    renewal.reply(rotated.refreshed());
    let request = server.next(LOGOUT).await;
    assert!(
        request.cookie.contains(&rotated.access),
        "{}",
        request.cookie
    );
    assert_eq!(request.csrf, "a2-csrf");
    assert!(request.body.contains(&rotated.jti.to_string()));
    request.reply(Reply::new(204));

    leaving.await.expect("join").expect("logout");
    assert_signed_out(&mut server, &client).await;
}

#[tokio::test]
async fn row_17_a_refused_refresh_is_a_failure_and_no_logout_is_sent() {
    let (mut server, client, _a) = signed_in_with_an_expired_access_cookie().await;
    let leaving = logout(&client);
    server.next(REFRESH).await.reply(Reply::new(401));
    assert_auth(leaving.await.expect("join"), "the refused refresh");
    assert_eq!(server.count(LOGOUT), 0);
    assert_signed_out(&mut server, &client).await;
}

#[tokio::test]
async fn row_17_a_failed_refresh_is_reported() {
    let (mut server, client, _a) = signed_in_with_an_expired_access_cookie().await;
    let leaving = logout(&client);
    server.next(REFRESH).await.reply(Reply::new(500));
    let outcome = leaving.await.expect("join");
    assert!(
        matches!(outcome, Err(AxiamError::Network { .. })),
        "{outcome:?}"
    );
    assert_signed_out(&mut server, &client).await;
}

#[tokio::test]
async fn row_17_a_logout_answered_401_is_refreshed_once() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, rotated) = (Session::new("a"), Session::new("a2"));
    login(&mut server, &client, &a).await;

    let leaving = logout(&client);
    server.next(LOGOUT).await.reply(Reply::new(401));
    server.next(REFRESH).await.reply(rotated.refreshed());
    server.next(LOGOUT).await.reply(Reply::new(401));
    assert_auth(leaving.await.expect("join"), "the second 401");
    assert_signed_out(&mut server, &client).await;
}

#[tokio::test]
async fn row_17_only_a_204_is_success() {
    for status in [200, 202] {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        login(&mut server, &client, &Session::new("a")).await;

        let leaving = logout(&client);
        server.next(LOGOUT).await.reply(Reply::new(status));
        assert!(leaving.await.expect("join").is_err(), "{status}");
        assert_signed_out(&mut server, &client).await;
    }
}

/// A refresh on the wire when `logout` runs, answered with `failure`: the
/// sign-out is still tried, once, with the access token the client held.
async fn logout_after_a_failed_refresh_in_flight(
    failure: Reply,
    answer: u16,
) -> Result<(), AxiamError> {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let a = Session::new("a");
    login(&mut server, &client, &a).await;

    let rotating = refresh(&client);
    let held = server.next(REFRESH).await;
    let leaving = logout(&client);
    settle().await;
    held.reply(failure);

    let request = server.next(LOGOUT).await;
    assert!(request.cookie.contains(&a.access), "{}", request.cookie);
    request.reply(Reply::new(answer));
    let outcome = leaving.await.expect("join");
    assert_auth(rotating.await.expect("join"), "the refresh");
    assert_eq!(server.count(REFRESH), 1, "no second refresh");
    assert_eq!(server.count(LOGOUT), 1);
    outcome
}

#[tokio::test]
async fn row_17_logout_is_tried_after_a_refresh_in_flight_fails() {
    for failure in [Reply::new(401), Reply::new(500), Reply::hanging_up()] {
        logout_after_a_failed_refresh_in_flight(failure, 204)
            .await
            .expect("the server ended the session");
    }
}

#[tokio::test]
async fn row_17_a_refused_logout_after_a_failed_refresh_reports_the_refresh() {
    let outcome = logout_after_a_failed_refresh_in_flight(Reply::new(500), 401).await;
    assert!(
        matches!(outcome, Err(AxiamError::Network { .. })),
        "{outcome:?}"
    );
    let outcome = logout_after_a_failed_refresh_in_flight(Reply::new(401), 401).await;
    assert_auth(outcome, "the refused refresh");
}

/// A refresh answered `200` that leaves no usable access cookie is no refusal:
/// the server may hold the session, so the sign-out goes out.
#[tokio::test]
async fn row_17_an_unusable_refresh_answer_is_not_a_refusal() {
    let (mut server, client, _a) = signed_in_with_an_expired_access_cookie().await;
    let leaving = logout(&client);
    server
        .next(REFRESH)
        .await
        .reply(Reply::new(200).body(json!({"expires_in": 900})));
    let outcome = leaving.await.expect("join");
    assert_auth(outcome, "not reported as signed out");
    assert_signed_out(&mut server, &client).await;
}

// ---------------------------------------------------------------------------
// Sign-ins are ordered by when they were started
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_earlier_sign_in_that_completes_last_is_not_adopted() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let (a, b) = (Session::new("a"), Session::new("b"));

    let first = sign_in(&client);
    let first_held = server.next(LOGIN).await;
    let second = sign_in(&client);
    server.next(LOGIN).await.reply(b.login());
    second.await.expect("join").expect("the later sign-in");

    first_held.reply(a.login());
    assert_auth(first.await.expect("join"), "the overtaken sign-in");

    let reading = check(&client);
    let request = server.next(CHECK).await;
    assert!(request.cookie.contains(&b.access), "{}", request.cookie);
    assert!(!request.cookie.contains(&a.access), "{}", request.cookie);
    request.reply(allowed());
    reading.await.expect("join").expect("check");
}

#[tokio::test]
async fn a_later_sign_in_that_fails_does_not_stop_an_earlier_one() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);

    let first = sign_in(&client);
    let first_held = server.next(LOGIN).await;
    let second = sign_in(&client);
    server.next(LOGIN).await.reply(Reply::new(401));
    assert!(second.await.expect("join").is_err());

    first_held.reply(Session::new("a").login());
    first.await.expect("join").expect("the earlier sign-in");
}

// ---------------------------------------------------------------------------
// 18: a waiting §16 retry
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Login,
    Logout,
    Close,
}

fn is_retry(event: &TelemetryEvent) -> bool {
    matches!(event, TelemetryEvent::Retry { .. })
}

/// A's read is answered `503`; while the policy waits, the session changes.
async fn a_waiting_retry_is_abandoned(path: &'static str, change: Change) {
    let server = Arc::new(tokio::sync::Mutex::new(Server::start().await));
    let url = server.lock().await.url.clone();
    let hook = OnEvent::default();
    let client = hook.client_with_retry(&url);
    let (a, b) = (Session::new("a"), Session::new("b"));
    login(&mut *server.lock().await, &client, &a).await;

    let action = match change {
        Change::Login => login_now(server.clone(), client.clone(), b.clone()),
        Change::Logout => logout_now(server.clone(), client.clone()),
        Change::Close => {
            let (handle, client) = (tokio::runtime::Handle::current(), client.clone());
            Box::new(move || {
                tokio::task::block_in_place(|| handle.block_on(client.close()));
            })
        }
    };
    hook.arm(is_retry, action);
    let reading = client.clone();
    let task = tokio::spawn(async move {
        if path == CHECK {
            reading.can("read", Uuid::new_v4(), None).await.map(|_| ())
        } else {
            reading
                .groups()
                .list(PageRequest::first(1))
                .await
                .map(|_| ())
        }
    });
    server.lock().await.next(path).await.reply(Reply::new(503));

    assert_auth(task.await.expect("join"), "the abandoned retry");
    let mut server = server.lock().await;
    assert_eq!(server.count(path), 1, "no further request");
    server.assert_quiet();
}

#[tokio::test(flavor = "multi_thread")]
async fn row_18_a_waiting_retry_of_a_check() {
    for change in [Change::Login, Change::Logout, Change::Close] {
        a_waiting_retry_is_abandoned(CHECK, change).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn row_18_a_waiting_retry_of_a_management_read() {
    for change in [Change::Login, Change::Logout, Change::Close] {
        a_waiting_retry_is_abandoned(GROUPS, change).await;
    }
}

// ---------------------------------------------------------------------------
// 13: after any kind of sign-in of a slug-configured client, a later refresh
// is possible, also once the access cookie has run out
// ---------------------------------------------------------------------------

type SignIn = JoinHandle<Result<(), AxiamError>>;

/// Run `$call` on a clone of `$client`.
macro_rules! signing_in {
    ($client:expr, $c:ident, $call:expr) => {{
        let $c = $client.clone();
        let task: SignIn = tokio::spawn(async move { $call.await.map(|_| ()) });
        task
    }};
}

async fn assert_refreshable(server: &mut Server, client: &AxiamClient, session: &Session) {
    let task = create_group(client);
    server
        .next(GROUPS)
        .await
        .reply(Reply::new(401).expiring_the_access_cookie());
    let refresh = server.next(REFRESH).await;
    assert!(refresh.body.contains(TENANT_ID), "tenant: {}", refresh.body);
    assert!(
        refresh.body.contains(ORG_ID),
        "organization: {}",
        refresh.body
    );
    assert!(
        refresh
            .cookie
            .contains(&format!("{}-refresh", session.name)),
        "the new session's refresh cookie"
    );
    refresh.reply(session.refreshed());
    server
        .next(GROUPS)
        .await
        .reply(Reply::new(201).body(group()));
    task.await.expect("join").expect("replayed");
}

/// Serve the one request that completes `task`'s sign-in, then require a
/// refresh to be possible.
async fn completes_at(
    path: &str,
    body: serde_json::Value,
    start: impl FnOnce(&AxiamClient) -> SignIn,
) {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let session = Session::new("a");
    let task = start(&client);
    server
        .next(path)
        .await
        .reply(Reply::new(200).cookies(session.cookies()).body(body));
    task.await.expect("join").expect("sign-in");
    assert_refreshable(&mut server, &client, &session).await;
}

fn login_body() -> serde_json::Value {
    Session::new("a").login_body()
}

fn sso_body() -> serde_json::Value {
    json!({"user_id": Uuid::new_v4(), "session_id": Uuid::new_v4(),
        "expires_in": 900, "redirect_uri": "https://app.example.com/x"})
}

fn passkey_body() -> serde_json::Value {
    json!({"access_token": "a", "refresh_token": "r",
        "session_id": Uuid::new_v4(), "expires_in": 900})
}

fn secret(value: &str) -> Sensitive<String> {
    Sensitive::new(value.to_string())
}

#[tokio::test]
async fn row_13_password_login() {
    completes_at("/api/v1/auth/login", login_body(), |client| {
        signing_in!(
            client,
            c,
            c.login("u@example.com", &Uuid::new_v4().to_string())
        )
    })
    .await;
}

#[tokio::test]
async fn row_13_mfa_verification() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let session = Session::new("a");
    let task = signing_in!(
        client,
        c,
        c.login("u@example.com", &Uuid::new_v4().to_string())
    );
    server.next(LOGIN).await.reply(
        Reply::new(202).body(json!({"mfa_required": true, "challenge_token": "c",
            "available_methods": ["totp"]})),
    );
    task.await.expect("join").expect("challenge");
    let task = signing_in!(client, c, c.verify_mfa("123456"));
    server
        .next("/api/v1/auth/mfa/verify")
        .await
        .reply(session.login());
    task.await.expect("join").expect("verify");
    assert_refreshable(&mut server, &client, &session).await;
}

#[tokio::test]
async fn row_13_forced_enrolment_completion() {
    completes_at("/api/v1/auth/mfa/setup/confirm", login_body(), |client| {
        signing_in!(client, c, c.mfa_setup_confirm(&secret("s"), "123456"))
    })
    .await;
}

#[tokio::test]
async fn row_13_passkey_second_factor() {
    completes_at(
        "/api/v1/auth/webauthn/authenticate/finish",
        passkey_body(),
        |client| {
            signing_in!(
                client,
                c,
                c.webauthn_authenticate_finish(&secret("s"), json!({}))
            )
        },
    )
    .await;
}

#[tokio::test]
async fn row_13_discoverable_passkey() {
    completes_at(
        "/api/v1/auth/webauthn/authenticate/discoverable/finish",
        passkey_body(),
        |client| {
            signing_in!(
                client,
                c,
                c.webauthn_discoverable_finish(&secret("s"), json!({}))
            )
        },
    )
    .await;
}

#[tokio::test]
async fn row_13_forced_passkey_registration() {
    completes_at(
        "/api/v1/auth/webauthn/setup/register/finish",
        login_body(),
        |client| {
            signing_in!(
                client,
                c,
                c.webauthn_setup_register_finish(&secret("t"), &secret("s"), "key", json!({}))
            )
        },
    )
    .await;
}

#[tokio::test]
async fn row_13_federation_sso() {
    completes_at(
        "/api/v1/auth/federation/oidc/callback",
        sso_body(),
        |client| {
            signing_in!(
                client,
                c,
                c.sso_complete(SsoCompleteParams {
                    state: "s".into(),
                    code: "c".into(),
                })
            )
        },
    )
    .await;
}

#[tokio::test]
async fn row_13_oauth2_sso() {
    completes_at(
        "/api/v1/auth/federation/oauth2/callback",
        sso_body(),
        |client| {
            signing_in!(
                client,
                c,
                c.sso_complete_oauth2(SsoCompleteOauth2Params {
                    state: "s".into(),
                    code: "c".into(),
                })
            )
        },
    )
    .await;
}

#[tokio::test]
async fn row_13_sso_handoff() {
    completes_at("/api/v1/auth/federation/handoff", sso_body(), |client| {
        signing_in!(
            client,
            c,
            c.sso_complete_handoff(SsoCompleteHandoffParams { code: "c".into() })
        )
    })
    .await;
}

#[cfg(feature = "opaque")]
const OPAQUE_START: &str = "/api/v1/auth/opaque/login/start";

/// The password of an [`OpaqueAccount`].
#[cfg(feature = "opaque")]
static PASSWORD: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| Uuid::new_v4().to_string());

/// The server's half of OPAQUE for an account whose password is [`PASSWORD`].
#[cfg(feature = "opaque")]
struct OpaqueAccount {
    setup: String,
    record: String,
}

#[cfg(feature = "opaque")]
impl OpaqueAccount {
    async fn enrol(server: &mut Server, client: &AxiamClient) -> Self {
        let enrolling = client.clone();
        let task = tokio::spawn(async move { enrolling.opaque_enrollment(&PASSWORD).await });
        let request = server.next("/api/v1/auth/opaque/register/start").await;
        let (setup, response) = axiam_opaque::testing::server_registration_start(&Self::field(
            &request,
            "registration_request",
        ));
        request.reply(Reply::new(200).body(json!({"opaque_session": "r",
            "registration_response": response, "suite": "ristretto255_sha512",
            "ksf": "argon2id", "memory_kib": 8192, "iterations": 1, "parallelism": 1})));
        let record = task
            .await
            .expect("join")
            .expect("enrol")
            .registration_record;
        Self { setup, record }
    }

    fn login_start(&self, request: &Request, mode: &str) -> Reply {
        let ke1 = Self::field(request, "ke1");
        let ke2 = axiam_opaque::testing::server_login_start(&self.setup, &self.record, &ke1);
        Reply::new(200).body(json!({"opaque_session": "l", "ke2": ke2, "mode": mode,
            "suite": "ristretto255_sha512",
            "ksf": "argon2id", "memory_kib": 8192, "iterations": 1, "parallelism": 1}))
    }

    fn field(request: &Request, name: &str) -> String {
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap()[name]
            .as_str()
            .unwrap()
            .to_string()
    }
}

#[cfg(feature = "opaque")]
#[tokio::test]
async fn row_13_opaque_login() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let session = Session::new("a");
    let account = OpaqueAccount::enrol(&mut server, &client).await;

    let task = signing_in!(client, c, c.login_opaque("alice", &PASSWORD));
    let request = server.next("/api/v1/auth/opaque/login/start").await;
    let answer = account.login_start(&request, "required");
    request.reply(answer);
    server
        .next("/api/v1/auth/opaque/login/finish")
        .await
        .reply(session.login());
    task.await.expect("join").expect("sign-in");
    assert_refreshable(&mut server, &client, &session).await;
}

// ---------------------------------------------------------------------------
// 18, polling loops: they end on login, logout and close (§9 rule 10)
// ---------------------------------------------------------------------------

fn polling_client(url: &str) -> AxiamClient {
    AxiamClient::builder()
        .base_url(url)
        .expect("base_url")
        .tenant_id(Uuid::parse_str(TENANT_ID).expect("uuid"))
        .org_slug("acme-org")
        .oidc_client_id("app")
        .oidc_client_secret("secret".to_string())
        .retry_enabled(false)
        .build()
        .expect("client")
}

fn provider(url: &str) -> OidcConfiguration {
    serde_json::from_value(json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/oauth2/authorize"),
        "token_endpoint": format!("{url}/oauth2/token"),
        "device_authorization_endpoint": format!("{url}/oauth2/device_authorization"),
        "jwks_uri": format!("{url}/oauth2/jwks"),
        "userinfo_endpoint": format!("{url}/oauth2/userinfo"),
        "revocation_endpoint": format!("{url}/oauth2/revoke"),
        "introspection_endpoint": format!("{url}/oauth2/introspect"),
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "claims_supported": ["sub"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    }))
    .expect("discovery document")
}

fn change_of(
    change: Change,
    server: Arc<tokio::sync::Mutex<Server>>,
    client: AxiamClient,
) -> Action {
    match change {
        Change::Login => login_now(server, client, Session::new("b")),
        Change::Logout => logout_now(server, client),
        Change::Close => {
            let handle = tokio::runtime::Handle::current();
            Box::new(move || {
                tokio::task::block_in_place(|| handle.block_on(client.close()));
            })
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn row_18_a_device_grant_stops_polling() {
    for change in [Change::Login, Change::Logout, Change::Close] {
        let mut server = Server::start().await;
        let client = polling_client(&server.url);
        login(&mut server, &client, &Session::new("a")).await;
        let configuration = provider(&server.url);
        let server = Arc::new(tokio::sync::Mutex::new(server));
        let action = change_of(change, server.clone(), client.clone());
        let polling = client.clone();
        let call = tokio::spawn(async move {
            polling
                .device_login(
                    DeviceLoginParams {
                        configuration: Some(configuration),
                        ..Default::default()
                    },
                    move |_| action(),
                )
                .await
        });
        server
            .lock()
            .await
            .next("/oauth2/device_authorization")
            .await
            .reply(Reply::new(200).body(json!({
                "device_code": "d", "user_code": "U", "expires_in": 60, "interval": 1,
                "verification_uri": "https://example.com/device",
            })));

        stopped(change, call.await.expect("join"), "device_login");
        assert_eq!(server.lock().await.count("/oauth2/token"), 0, "{change:?}");
    }
}

/// A closed client answers with its own error (§18.1 rule 4).
fn stopped<T: std::fmt::Debug>(change: Change, result: Result<T, AxiamError>, what: &str) {
    match change {
        Change::Close => assert!(result.is_err(), "{what}: {result:?}"),
        _ => assert_auth(result, what),
    }
}

/// A clock whose first wait makes `change` happen.
struct ChangingClock(Mutex<Option<Action>>);

impl CibaClock for ChangingClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, _: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let action = self.0.lock().unwrap().take();
        Box::pin(async move {
            action.expect("the request was polled after the change")();
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn row_18_a_ciba_await_stops_polling() {
    for change in [Change::Login, Change::Logout, Change::Close] {
        let mut server = Server::start().await;
        let client = polling_client(&server.url);
        login(&mut server, &client, &Session::new("a")).await;
        let configuration = provider(&server.url);
        let server = Arc::new(tokio::sync::Mutex::new(server));
        let clock = ChangingClock(Mutex::new(Some(change_of(
            change,
            server.clone(),
            client.clone(),
        ))));

        let result = client
            .ciba_await(
                &CibaInitiateResponse {
                    auth_req_id: Sensitive::new("r".into()),
                    expires_in: 600,
                    interval: 1,
                    received_at: Instant::now(),
                },
                CibaAwaitParams {
                    tenant_id: None,
                    configuration: Some(configuration),
                    clock: Some(Arc::new(clock)),
                },
            )
            .await;

        stopped(change, result, "ciba_await");
        assert_eq!(server.lock().await.count("/oauth2/token"), 0, "{change:?}");
    }
}

/// The poll's request is on the wire when the session changes: its tokens are
/// not handed out, for the grant was asked for by the session that is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_answered_after_a_change_of_session_is_abandoned() {
    for ciba in [false, true] {
        let mut server = Server::start().await;
        let client = polling_client(&server.url);
        login(&mut server, &client, &Session::new("a")).await;
        let configuration = provider(&server.url);
        let polling = client.clone();
        let call = tokio::spawn(async move {
            if ciba {
                polling
                    .ciba_await(
                        &CibaInitiateResponse {
                            auth_req_id: Sensitive::new("r".into()),
                            expires_in: 600,
                            interval: 1,
                            received_at: Instant::now(),
                        },
                        CibaAwaitParams {
                            tenant_id: None,
                            configuration: Some(configuration),
                            clock: None,
                        },
                    )
                    .await
                    .map(drop)
            } else {
                polling
                    .device_login(
                        DeviceLoginParams {
                            configuration: Some(configuration),
                            ..Default::default()
                        },
                        |_| {},
                    )
                    .await
                    .map(drop)
            }
        });
        if !ciba {
            server
                .next("/oauth2/device_authorization")
                .await
                .reply(Reply::new(200).body(json!({
                    "device_code": "d", "user_code": "U", "expires_in": 60, "interval": 1,
                    "verification_uri": "https://example.com/device",
                })));
        }
        let poll = server.next("/oauth2/token").await;
        login(&mut server, &client, &Session::new("b")).await;
        poll.reply(Reply::new(200).body(json!({
            "access_token": "of-a", "token_type": "Bearer", "expires_in": 900,
        })));

        assert_auth(
            call.await.expect("join"),
            "the poll of the replaced session",
        );
        assert_eq!(server.count("/oauth2/token"), 1);
    }
}

// ---------------------------------------------------------------------------
// A federation sign-in's browser-binding cookie
// ---------------------------------------------------------------------------

/// The server sets it at the start and demands it at the completion (§12.1); a
/// sign-in in between must not lose it.
#[tokio::test]
async fn a_sign_ins_browser_binding_cookie_reaches_its_completion() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);

    let starting = client.clone();
    let start = tokio::spawn(async move {
        starting
            .sso_start(SsoStartParams {
                federation_config_id: Uuid::new_v4().to_string(),
                redirect_uri: "https://app.example.com/cb".into(),
                ..Default::default()
            })
            .await
    });
    server
        .next("/api/v1/auth/federation/oidc/start")
        .await
        .reply(
            Reply::new(200)
                .cookies(vec!["axiam_fed_bind=bound; Path=/; HttpOnly".into()])
                .body(json!({"authorize_url": "https://idp.example.com/a", "state": "s", "expires_in_secs": 600})),
        );
    start.await.expect("join").expect("sso_start");
    login(&mut server, &client, &Session::new("a")).await;

    let completing = client.clone();
    let done = tokio::spawn(async move {
        completing
            .sso_complete(SsoCompleteParams {
                state: "s".into(),
                code: "c".into(),
            })
            .await
    });
    let request = server.next("/api/v1/auth/federation/oidc/callback").await;
    assert!(
        request
            .cookie
            .split("; ")
            .any(|c| c == "axiam_fed_bind=bound"),
        "the binding cookie was not sent"
    );
    request.reply(Reply::new(401));
    assert_auth(done.await.expect("join"), "sso_complete");
}

/// §9 rule 9: a logout clears every cookie, the federation binding cookie too.
#[tokio::test]
async fn a_logout_drops_the_binding_cookie() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);

    let starting = client.clone();
    let start = tokio::spawn(async move {
        starting
            .sso_start(SsoStartParams {
                federation_config_id: Uuid::new_v4().to_string(),
                redirect_uri: "https://app.example.com/cb".into(),
                ..Default::default()
            })
            .await
    });
    server
        .next("/api/v1/auth/federation/oidc/start")
        .await
        .reply(
            Reply::new(200)
                .cookies(vec!["axiam_fed_bind=bound; Path=/; HttpOnly".into()])
                .body(json!({"authorize_url": "https://idp.example.com/a", "state": "s", "expires_in_secs": 600})),
        );
    start.await.expect("join").expect("sso_start");
    login(&mut server, &client, &Session::new("a")).await;
    let leaving = logout(&client);
    server.next(LOGOUT).await.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");

    let completing = client.clone();
    let done = tokio::spawn(async move {
        completing
            .sso_complete(SsoCompleteParams {
                state: "s".into(),
                code: "c".into(),
            })
            .await
    });
    let request = server.next("/api/v1/auth/federation/oidc/callback").await;
    assert!(
        !request.cookie.contains("axiam_fed_bind="),
        "the binding cookie outlived the logout: {}",
        request.cookie
    );
    request.reply(Reply::new(401));
    assert_auth(done.await.expect("join"), "sso_complete");
}

// ---------------------------------------------------------------------------
// 24 and 25 (contract 1.77): refresh, sign-in and logout that overlap
// ---------------------------------------------------------------------------

const KINDS: [&str; 10] = [
    "password",
    "mfa",
    "mfa setup",
    "passkey",
    "discoverable passkey",
    "forced passkey",
    "sso oidc",
    "sso oauth2",
    "sso handoff",
    "opaque",
];

/// Start a sign-in of this kind. `mfa` answers the challenge of a login before.
fn start_kind(client: &AxiamClient, kind: &str) -> SignIn {
    let (state, code) = ("s".to_string(), "c".to_string());
    match kind {
        "password" => sign_in(client),
        "mfa" => signing_in!(client, c, c.verify_mfa("123456")),
        "mfa setup" => signing_in!(client, c, c.mfa_setup_confirm(&secret("s"), "123456")),
        "passkey" => signing_in!(
            client,
            c,
            c.webauthn_authenticate_finish(&secret("s"), json!({}))
        ),
        "discoverable passkey" => signing_in!(
            client,
            c,
            c.webauthn_discoverable_finish(&secret("s"), json!({}))
        ),
        "forced passkey" => signing_in!(
            client,
            c,
            c.webauthn_setup_register_finish(&secret("t"), &secret("s"), "key", json!({}))
        ),
        "sso oidc" => signing_in!(client, c, c.sso_complete(SsoCompleteParams { state, code })),
        "sso oauth2" => signing_in!(
            client,
            c,
            c.sso_complete_oauth2(SsoCompleteOauth2Params { state, code })
        ),
        "sso handoff" => signing_in!(
            client,
            c,
            c.sso_complete_handoff(SsoCompleteHandoffParams { code })
        ),
        #[cfg(feature = "opaque")]
        "opaque" => signing_in!(client, c, c.login_opaque("alice", &PASSWORD)),
        other => unreachable!("{other}"),
    }
}

/// Sign `client` in as `session` by this kind.
async fn sign_in_by(server: &mut Server, client: &AxiamClient, kind: &str, session: &Session) {
    if kind == "mfa" {
        let task = sign_in(client);
        server.next(LOGIN).await.reply(
            Reply::new(202).body(json!({"mfa_required": true, "challenge_token": "c",
                "available_methods": ["totp"]})),
        );
        task.await.expect("join").expect("challenge");
    }
    #[cfg(feature = "opaque")]
    let account = match kind {
        "opaque" => Some(OpaqueAccount::enrol(server, client).await),
        _ => None,
    };
    let task = start_kind(client, kind);
    #[cfg(feature = "opaque")]
    if let Some(account) = account {
        let request = server.next(OPAQUE_START).await;
        let answer = account.login_start(&request, "required");
        request.reply(answer);
    }
    let (path, body) = match kind {
        "password" => (LOGIN, session.login_body()),
        "mfa" => ("/api/v1/auth/mfa/verify", session.login_body()),
        "mfa setup" => ("/api/v1/auth/mfa/setup/confirm", session.login_body()),
        "passkey" => ("/api/v1/auth/webauthn/authenticate/finish", passkey_body()),
        "discoverable passkey" => (
            "/api/v1/auth/webauthn/authenticate/discoverable/finish",
            passkey_body(),
        ),
        "forced passkey" => (
            "/api/v1/auth/webauthn/setup/register/finish",
            session.login_body(),
        ),
        "sso oidc" => ("/api/v1/auth/federation/oidc/callback", sso_body()),
        "sso oauth2" => ("/api/v1/auth/federation/oauth2/callback", sso_body()),
        "sso handoff" => ("/api/v1/auth/federation/handoff", sso_body()),
        "opaque" => ("/api/v1/auth/opaque/login/finish", session.login_body()),
        other => unreachable!("{other}"),
    };
    server
        .next(path)
        .await
        .reply(Reply::new(200).cookies(session.cookies()).body(body));
    task.await.expect("join").expect(kind);
}

fn kinds() -> impl Iterator<Item = &'static str> {
    KINDS
        .into_iter()
        .filter(|kind| cfg!(feature = "opaque") || *kind != "opaque")
}

/// `authenticate_device` is no B here: a logout of its token sends nothing
/// (row 23).
#[tokio::test]
async fn row_24_a_logout_names_the_session_that_is_current() {
    for kind in kinds() {
        for answered_first in [true, false] {
            let mut server = Server::start().await;
            let client = slug_client(&server.url);
            let (a, rotated, b) = (Session::new("a"), Session::new("a2"), Session::new("b"));
            login(&mut server, &client, &a).await;
            let refreshing = refresh(&client);
            let refresh_of_a = server.next(REFRESH).await;
            sign_in_by(&mut server, &client, kind, &b).await;

            let leaving = logout(&client);
            let (request, held) = if answered_first {
                settle().await;
                refresh_of_a.reply(rotated.refreshed());
                (server.next(LOGOUT).await, None)
            } else {
                (server.next(LOGOUT).await, Some(refresh_of_a))
            };
            assert!(request.cookie.contains(&b.access), "{kind}");
            assert!(!request.cookie.contains("a2-"), "{kind}");
            assert_eq!(request.csrf, "b-csrf", "{kind}");
            assert!(request.body.contains(&b.jti.to_string()), "{kind}");
            request.reply(Reply::new(204));
            leaving.await.expect("join").expect(kind);
            if let Some(refresh_of_a) = held {
                refresh_of_a.reply(rotated.refreshed());
            }

            assert_auth(refreshing.await.expect("join"), kind);
            assert_eq!(server.count(LOGOUT), 1, "{kind}");
            assert_eq!(server.count(REFRESH), 1, "{kind}");
            assert_signed_out(&mut server, &client).await;
        }
    }
}

/// What overtakes a sign-in between two of its requests.
#[cfg(feature = "opaque")]
#[derive(Clone, Copy, Debug)]
enum Overtaking {
    Logout,
    Close,
    SignIn,
}

#[cfg(feature = "opaque")]
impl Overtaking {
    const ALL: [Self; 3] = [Self::Logout, Self::Close, Self::SignIn];

    async fn run(self, server: &mut Server, client: &AxiamClient, b: &Session) {
        match self {
            Self::Logout => {
                let leaving = logout(client);
                server.next(LOGOUT).await.reply(Reply::new(204));
                leaving.await.expect("join").expect("logout");
            }
            Self::Close => client.close().await,
            Self::SignIn => login(server, client, b).await,
        }
    }

    async fn assert_kept(self, server: &mut Server, client: &AxiamClient, b: &Session) {
        match self {
            Self::Logout => assert_signed_out(server, client).await,
            Self::Close => assert!(client.can("read", Uuid::new_v4(), None).await.is_err()),
            Self::SignIn => assert_acts_as(server, client, b).await,
        }
    }
}

#[cfg(feature = "opaque")]
#[tokio::test]
async fn row_25_an_overtaken_opaque_login_sends_nothing_more() {
    // The fallback sends the password, after an exchange that failed.
    for fallback in [false, true] {
        for change in Overtaking::ALL {
            let what = format!("{change:?}, fallback: {fallback}");
            let mut server = Server::start().await;
            let client = slug_client(&server.url);
            let b = Session::new("b");
            login(&mut server, &client, &Session::new("a")).await;
            let account = OpaqueAccount::enrol(&mut server, &client).await;
            let other = Uuid::new_v4().to_string();
            let password = if fallback { &other } else { &*PASSWORD }.clone();
            let task = signing_in!(client, c, c.login_opaque("alice", &password));
            let start = server.next(OPAQUE_START).await;
            change.run(&mut server, &client, &b).await;
            let passwords = server.count(LOGIN);
            let answer = account.login_start(&start, "optional");
            start.reply(answer);

            let result = tokio::select! {
                result = task => result.expect("join"),
                request = server.any() => panic!("{what}: {} was sent", request.path),
            };
            assert_auth(result, &what);
            assert_eq!(server.count(LOGIN), passwords, "{what}");
            change.assert_kept(&mut server, &client, &b).await;
        }
    }
}

/// The password fallback keeps the place of the `login_opaque` it belongs to:
/// a sign-in started after it wins, also when that one is adopted first.
#[cfg(feature = "opaque")]
#[tokio::test]
async fn row_25_the_password_fallback_keeps_its_place() {
    let mut server = Server::start().await;
    let client = slug_client(&server.url);
    let b = Session::new("b");
    let account = OpaqueAccount::enrol(&mut server, &client).await;
    let earlier = signing_in!(
        client,
        c,
        c.login_opaque("alice", &Uuid::new_v4().to_string())
    );
    let start = server.next(OPAQUE_START).await;
    let later = sign_in(&client);
    let later_held = server.next(LOGIN).await;
    let answer = account.login_start(&start, "optional");
    start.reply(answer);
    let fallback = server.next(LOGIN).await;
    later_held.reply(b.login());
    later.await.expect("join").expect("the later sign-in");
    fallback.reply(Session::new("a").login());

    assert_auth(earlier.await.expect("join"), "the earlier sign-in");
    assert_acts_as(&mut server, &client, &b).await;
}

/// The one further request of the other sign-ins is for the keys that verify
/// the new token. The halves of a WebAuthn or SSO sign-in are calls of the
/// application: each finish starts when it is called (§9 rule 10).
#[tokio::test]
async fn row_25_an_overtaken_sign_in_fetches_no_keys() {
    for close in [false, true] {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        let task = start_kind(&client, "sso oidc");
        let held = server.next("/api/v1/auth/federation/oidc/callback").await;
        if close {
            client.close().await;
        } else {
            // Nobody is signed in yet, so it has nothing to send.
            assert_auth(client.logout().await, "logout");
        }
        held.reply(
            Reply::new(200)
                .cookies(Session::new("a").cookies())
                .body(sso_body()),
        );
        assert_auth(task.await.expect("join"), "sso_complete");
        assert_eq!(server.count(JWKS), 0, "close: {close}");
    }
}

#[tokio::test]
async fn row_25_a_closed_client_sends_no_sign_in() {
    for kind in kinds() {
        let mut server = Server::start().await;
        let client = slug_client(&server.url);
        client.close().await;
        let result = tokio::select! {
            result = start_kind(&client, kind) => result.expect("join"),
            request = server.any() => panic!("{kind}: {} was sent", request.path),
        };
        assert!(
            matches!(result, Err(AxiamError::Network { .. })),
            "{kind}: {result:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// §9 rule 10: a sign-in carries nothing of the session before it
// ---------------------------------------------------------------------------

/// A client signed in as A, holding the federation binding cookie as well.
async fn signed_in_with_binding(server: &mut Server) -> AxiamClient {
    let client = slug_client(&server.url);
    let a = Session::new("a");
    let mut cookies = a.cookies();
    cookies.push("axiam_fed_bind=bind-1; Path=/; HttpOnly".to_string());
    let task = sign_in(&client);
    server
        .next(LOGIN)
        .await
        .reply(Reply::new(200).cookies(cookies).body(a.login_body()));
    task.await.expect("join").expect("login");
    client
}

#[track_caller]
fn assert_bare(request: &Request) {
    assert_eq!(request.cookie, "axiam_fed_bind=bind-1", "{}", request.path);
    assert_eq!(request.csrf, "", "{}", request.path);
    assert_eq!(request.authorization, "", "{}", request.path);
}

#[tokio::test]
async fn a_sign_in_sends_nothing_of_the_previous_session() {
    type Start = fn(&AxiamClient) -> SignIn;
    let cases: [(&str, Start); 9] = [
        (LOGIN, |client| {
            signing_in!(
                client,
                c,
                c.login("u@example.com", &Uuid::new_v4().to_string())
            )
        }),
        ("/api/v1/auth/mfa/setup/confirm", |client| {
            signing_in!(client, c, c.mfa_setup_confirm(&secret("s"), "123456"))
        }),
        ("/api/v1/auth/webauthn/authenticate/finish", |client| {
            signing_in!(
                client,
                c,
                c.webauthn_authenticate_finish(&secret("s"), json!({}))
            )
        }),
        (
            "/api/v1/auth/webauthn/authenticate/discoverable/finish",
            |client| {
                signing_in!(
                    client,
                    c,
                    c.webauthn_discoverable_finish(&secret("s"), json!({}))
                )
            },
        ),
        ("/api/v1/auth/webauthn/setup/register/finish", |client| {
            signing_in!(
                client,
                c,
                c.webauthn_setup_register_finish(&secret("t"), &secret("s"), "key", json!({}))
            )
        }),
        ("/api/v1/auth/federation/oidc/callback", |client| {
            signing_in!(
                client,
                c,
                c.sso_complete(SsoCompleteParams {
                    state: "s".into(),
                    code: "c".into(),
                })
            )
        }),
        ("/api/v1/auth/federation/oauth2/callback", |client| {
            signing_in!(
                client,
                c,
                c.sso_complete_oauth2(SsoCompleteOauth2Params {
                    state: "s".into(),
                    code: "c".into(),
                })
            )
        }),
        ("/api/v1/auth/federation/handoff", |client| {
            signing_in!(
                client,
                c,
                c.sso_complete_handoff(SsoCompleteHandoffParams { code: "c".into() })
            )
        }),
        // The MFA verification that follows a challenge.
        ("/api/v1/auth/mfa/verify", |client| {
            signing_in!(client, c, c.verify_mfa("123456"))
        }),
    ];
    for (path, start) in cases {
        let mut server = Server::start().await;
        let client = signed_in_with_binding(&mut server).await;
        if path == "/api/v1/auth/mfa/verify" {
            let task = sign_in(&client);
            let request = server.next(LOGIN).await;
            assert_bare(&request);
            request.reply(
                Reply::new(202).body(json!({"mfa_required": true, "challenge_token": "c",
                    "available_methods": ["totp"]})),
            );
            task.await.expect("join").expect("challenge");
        }
        let task = start(&client);
        let request = server.next(path).await;
        assert_bare(&request);
        request.reply(Reply::new(401));
        assert!(task.await.expect("join").is_err(), "{path}");
    }
}

#[cfg(feature = "opaque")]
#[tokio::test]
async fn opaque_login_is_bare_and_surfaces_the_mfa_setup_branch() {
    let mut server = Server::start().await;
    let client = signed_in_with_binding(&mut server).await;
    let account = OpaqueAccount::enrol(&mut server, &client).await;

    let asking = client.clone();
    let task = tokio::spawn(async move { asking.login_opaque("alice", &PASSWORD).await });
    let request = server.next("/api/v1/auth/opaque/login/start").await;
    assert_bare(&request);
    let answer = account.login_start(&request, "required");
    request.reply(answer);
    let request = server.next("/api/v1/auth/opaque/login/finish").await;
    assert_bare(&request);
    request
        .reply(Reply::new(403).body(json!({"mfa_setup_required": true, "setup_token": "setup-1"})));
    let result = task.await.expect("join").expect("the pending setup");
    assert!(result.mfa_setup_required, "the setup is pending");
}

#[tokio::test]
async fn a_late_challenge_is_refused() {
    let replies: [fn() -> Reply; 2] = [
        || Reply::new(202).body(json!({"challenge_token": "c", "available_methods": ["totp"]})),
        || Reply::new(403).body(json!({"mfa_setup_required": true, "setup_token": "setup-1"})),
    ];
    for reply in replies {
        for logged_out in [true, false] {
            let mut server = Server::start().await;
            let client = slug_client(&server.url);
            login(&mut server, &client, &Session::new("a")).await;

            let late = sign_in(&client);
            let held = server.next(LOGIN).await;
            if logged_out {
                let leaving = logout(&client);
                server.next(LOGOUT).await.reply(Reply::new(204));
                leaving.await.expect("join").expect("logout");
            } else {
                login(&mut server, &client, &Session::new("b")).await;
            }
            held.reply(reply());
            assert_auth(late.await.expect("join"), "the late answer");
        }
    }
}
