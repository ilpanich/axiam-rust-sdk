//! The session matrix over gRPC. A gRPC client has no sign-in of its own: the
//! application stores tokens in the `TokenManager` it gave the client, so
//! `set_tokens` is the login and `clear` the logout. The test holds every
//! answer and every refresh; nothing sleeps.

#![cfg(feature = "grpc")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axiam_sdk::grpc::r#gen::authorization_service_server::{
    AuthorizationService, AuthorizationServiceServer,
};
use axiam_sdk::grpc::r#gen::{
    BatchCheckAccessRequest as WireBatchRequest, BatchCheckAccessResponse as WireBatchResponse,
    CheckAccessRequest as WireRequest, CheckAccessResponse as WireResponse,
};
use axiam_sdk::grpc::{
    AuthzGrpcClient, CheckAccessRequest, GrpcChannelConfig, RefreshFn, build_channel,
};
use axiam_sdk::token::TokenManager;
use axiam_sdk::token::refresh_guard::RefreshedTokens;
use axiam_sdk::{AxiamError, Sensitive};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// One check the server holds until the test answers it.
struct Call {
    authorization: String,
    answer: oneshot::Sender<Result<(), Status>>,
}

struct Held(mpsc::UnboundedSender<Call>);

#[tonic::async_trait]
impl AuthorizationService for Held {
    async fn check_access(
        &self,
        request: Request<WireRequest>,
    ) -> Result<Response<WireResponse>, Status> {
        let (answer, wait) = oneshot::channel();
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let _ = self.0.send(Call {
            authorization,
            answer,
        });
        wait.await
            .unwrap_or_else(|_| Err(Status::internal("test ended")))?;
        Ok(Response::new(WireResponse {
            allowed: true,
            #[allow(deprecated)]
            deny_reason: String::new(),
            reason_code: String::new(),
            reason: None,
        }))
    }

    async fn batch_check_access(
        &self,
        _request: Request<WireBatchRequest>,
    ) -> Result<Response<WireBatchResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

/// One refresh the test holds: the refresh token it was given, and its answer.
struct Refresh {
    token: String,
    answer: oneshot::Sender<Result<&'static str, AxiamError>>,
}

fn held_refresh() -> (RefreshFn, mpsc::UnboundedReceiver<Refresh>) {
    let (send, receive) = mpsc::unbounded_channel();
    let refresh: RefreshFn = Arc::new(move |token: String| {
        let send = send.clone();
        Box::pin(async move {
            let (answer, wait) = oneshot::channel();
            let _ = send.send(Refresh { token, answer });
            let access = wait.await.expect("answered")?;
            Ok(RefreshedTokens {
                access: Sensitive::new(access.to_string()),
                refresh: Some(Sensitive::new(format!("{access}-refresh"))),
                exp: None,
                tenant_id: None,
            })
        })
    });
    (refresh, receive)
}

struct Rig {
    client: Arc<AuthzGrpcClient>,
    tokens: Arc<TokenManager>,
    calls: mpsc::UnboundedReceiver<Call>,
    refreshes: mpsc::UnboundedReceiver<Refresh>,
    tenant: Uuid,
}

async fn rig() -> Rig {
    let (send, calls) = mpsc::unbounded_channel();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let incoming = TcpIncoming::bind(addr).expect("bind");
    let addr = incoming.local_addr().expect("addr");
    tokio::spawn(async move {
        Server::builder()
            .add_service(AuthorizationServiceServer::new(Held(send)))
            .serve_with_incoming(incoming)
            .await
    });
    let tokens = Arc::new(TokenManager::new());
    let tenant = Uuid::new_v4();
    let channel =
        build_channel(&format!("http://{addr}"), &GrpcChannelConfig::default()).expect("channel");
    let (refresh, refreshes) = held_refresh();
    let client = Arc::new(AuthzGrpcClient::new(
        channel,
        tokens.clone(),
        tenant,
        refresh,
    ));
    sign_in(&tokens, "a").await;
    Rig {
        client,
        tokens,
        calls,
        refreshes,
        tenant,
    }
}

async fn sign_in(tokens: &TokenManager, who: &str) {
    tokens
        .set_tokens(
            Sensitive::new(who.to_string()),
            Some(Sensitive::new(format!("{who}-refresh"))),
            None,
            None,
        )
        .await;
}

impl Rig {
    fn check(&self) -> JoinHandle<Result<(), AxiamError>> {
        let client = self.client.clone();
        let request = CheckAccessRequest {
            tenant_id: self.tenant,
            subject_id: Uuid::new_v4(),
            action: "read".into(),
            resource_id: Uuid::new_v4(),
            scope: None,
        };
        tokio::spawn(async move { client.check_access(request).await.map(|_| ()) })
    }

    async fn call(&mut self) -> Call {
        tokio::time::timeout(Duration::from_secs(10), self.calls.recv())
            .await
            .expect("a check arrives")
            .expect("server is running")
    }

    async fn refresh(&mut self) -> Refresh {
        tokio::time::timeout(Duration::from_secs(10), self.refreshes.recv())
            .await
            .expect("a refresh is made")
            .expect("client is alive")
    }

    fn token(&self) -> Option<String> {
        self.tokens
            .cached_access_token()
            .map(|t| t.expose().clone())
    }

    fn assert_quiet(&mut self) {
        assert!(self.calls.try_recv().is_err(), "a further check was sent");
        assert!(self.refreshes.try_recv().is_err(), "a further refresh");
    }
}

fn unauthenticated() -> Result<(), Status> {
    Err(Status::unauthenticated("token expired"))
}

fn assert_auth<T: std::fmt::Debug>(result: Result<T, AxiamError>, what: &str) {
    assert!(
        matches!(result, Err(AxiamError::Auth { .. })),
        "{what}: expected AuthError, got {result:?}"
    );
}

/// Let every task that can run run until it blocks.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// A check refused, its refresh on the wire and held.
async fn held(rig: &mut Rig) -> (JoinHandle<Result<(), AxiamError>>, Refresh) {
    let task = rig.check();
    rig.call().await.answer.send(unauthenticated()).unwrap();
    (task, rig.refresh().await)
}

#[tokio::test]
async fn row_01_refresh_in_flight_then_login() {
    let mut rig = rig().await;
    let (task, refresh) = held(&mut rig).await;
    sign_in(&rig.tokens, "b").await;
    let _ = refresh.answer.send(Ok("a2"));
    assert_auth(task.await.unwrap(), "the waiter");
    assert_eq!(rig.token().as_deref(), Some("b"));
    rig.assert_quiet();
}

#[tokio::test]
async fn row_02_refresh_created_but_not_sent_then_login() {
    let rig = rig().await;
    let tokens = rig.tokens.clone();
    // The future exists, has not been polled, and names A's token.
    let pending = tokens.refresh_if_needed("a", |token| async move {
        panic!("a refresh with {token} must not be sent");
    });
    sign_in(&rig.tokens, "a").await;
    // Same access token, another session: nothing to refresh for it either.
    let result = pending.await;
    assert_eq!(result.map(|t| t.expose().clone()).ok(), None);
}

#[tokio::test]
async fn row_03_refresh_in_flight_then_logout() {
    let mut rig = rig().await;
    let (task, refresh) = held(&mut rig).await;
    let tokens = rig.tokens.clone();
    let signing_out = tokio::spawn(async move { tokens.clear().await });
    settle().await;
    let _ = refresh.answer.send(Ok("a2"));
    signing_out.await.unwrap();
    assert_auth(task.await.unwrap(), "the waiter");
    assert_eq!(rig.token(), None);
    rig.assert_quiet();
}

#[tokio::test]
async fn row_04_late_unauthenticated_after_login() {
    let mut rig = rig().await;
    let task = rig.check();
    let call = rig.call().await;
    assert_eq!(call.authorization, "Bearer a");
    sign_in(&rig.tokens, "b").await;
    call.answer.send(unauthenticated()).unwrap();
    assert_auth(task.await.unwrap(), "A's check");
    rig.assert_quiet();
}

#[tokio::test]
async fn row_15_cancelling_the_leader_leaves_the_refresh_to_finish() {
    let mut rig = rig().await;
    let (leader, refresh) = held(&mut rig).await;
    let waiter = rig.check();
    rig.call().await.answer.send(unauthenticated()).unwrap();
    settle().await;
    leader.abort();
    let _ = leader.await;
    refresh.answer.send(Ok("a2")).expect("still on the wire");
    let replay = rig.call().await;
    assert_eq!(replay.authorization, "Bearer a2");
    replay.answer.send(Ok(())).unwrap();
    waiter.await.unwrap().expect("waiter");
    rig.assert_quiet();
}

#[tokio::test]
async fn row_16_a_refused_refresh_is_shared_once_and_never_reused() {
    let mut rig = rig().await;
    let (leader, refresh) = held(&mut rig).await;
    let waiter = rig.check();
    rig.call().await.answer.send(unauthenticated()).unwrap();
    settle().await;
    assert!(
        refresh
            .answer
            .send(Err(AxiamError::auth("refresh refused")))
            .is_ok()
    );
    assert_auth(leader.await.unwrap(), "leader");
    let waited = tokio::select! {
        _ = rig.refreshes.recv() => panic!("the waiter made a second refresh"),
        result = waiter => result.unwrap(),
    };
    assert_auth(waited, "waiter");
    rig.assert_quiet();
    // A later caller makes its own.
    let later = rig.check();
    rig.call().await.answer.send(unauthenticated()).unwrap();
    let again = rig.refresh().await;
    assert!(again.answer.send(Ok("a2")).is_ok());
    rig.call().await.answer.send(Ok(())).unwrap();
    later.await.unwrap().expect("later");
}

/// Tokens stored for another user replace the whole session: the earlier
/// user's refresh token is not kept beside them.
#[tokio::test]
async fn a_login_without_a_refresh_token_keeps_nothing_of_the_old_one() {
    let mut rig = rig().await;
    rig.tokens
        .set_tokens(Sensitive::new("device".into()), None, None, None)
        .await;
    let task = rig.check();
    rig.call().await.answer.send(unauthenticated()).unwrap();
    let refreshed = tokio::select! {
        refresh = rig.refreshes.recv() => refresh.map(|r| r.token),
        result = task => {
            assert_auth(result.unwrap(), "the device's check");
            None
        }
    };
    assert_eq!(refreshed, None, "A's refresh token was spent for another");
}

/// §9 rule 2: a refusal of a token that was refreshed meanwhile is replayed
/// with the new one; its single-use refresh token is not spent a second time.
#[tokio::test]
async fn a_late_unauthenticated_after_a_refresh_does_not_refresh_again() {
    let mut rig = rig().await;
    let late = rig.check();
    let late_call = rig.call().await;
    let (first, refresh) = held(&mut rig).await;
    assert!(refresh.answer.send(Ok("a2")).is_ok());
    rig.call().await.answer.send(Ok(())).unwrap();
    first.await.unwrap().expect("first");

    late_call.answer.send(unauthenticated()).unwrap();
    let replay = tokio::select! {
        _ = rig.refreshes.recv() => panic!("a second refresh was made"),
        call = rig.calls.recv() => call.expect("a replay"),
    };
    assert_eq!(replay.authorization, "Bearer a2");
    replay.answer.send(Ok(())).unwrap();
    late.await.unwrap().expect("late");
    rig.assert_quiet();
}
