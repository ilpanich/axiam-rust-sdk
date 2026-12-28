//! A gRPC client built from the `AxiamClient` shares its session and its one
//! refresh (CONTRACT.md §9 rules 1, 8 and 9). The test holds every answer of
//! both servers; nothing sleeps.

#![cfg(all(feature = "rest", feature = "grpc"))]

mod management_support;
#[allow(dead_code)]
mod matrix_support;

use std::net::SocketAddr;
use std::time::Duration;

use axiam_sdk::AxiamError;
use axiam_sdk::client::AxiamClient;
use axiam_sdk::grpc::r#gen::authorization_service_server::{
    AuthorizationService, AuthorizationServiceServer,
};
use axiam_sdk::grpc::r#gen::token_service_server::{TokenService, TokenServiceServer};
use axiam_sdk::grpc::r#gen::user_info_service_server::{UserInfoService, UserInfoServiceServer};
use axiam_sdk::grpc::r#gen::{
    BatchCheckAccessRequest as WireBatchRequest, BatchCheckAccessResponse as WireBatchResponse,
    CheckAccessRequest as WireRequest, CheckAccessResponse as WireResponse,
};
use axiam_sdk::grpc::r#gen::{GetUserInfoRequest, GetUserInfoResponse};
use axiam_sdk::grpc::r#gen::{
    IntrospectTokenRequest, IntrospectTokenResponse, ValidateTokenRequest, ValidateTokenResponse,
};
use axiam_sdk::grpc::{
    AuthzGrpcClient, CheckAccessRequest, GrpcChannelConfig, TokenGrpcClient, UserInfoGrpcClient,
    build_channel,
};
use matrix_support::*;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::transport::Server as GrpcServer;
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

/// Answers with the caller's `authorization` as the subject.
struct Who;

#[tonic::async_trait]
impl UserInfoService for Who {
    async fn get_user_info(
        &self,
        request: Request<GetUserInfoRequest>,
    ) -> Result<Response<GetUserInfoResponse>, Status> {
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        Ok(Response::new(GetUserInfoResponse {
            sub: authorization.to_string(),
            ..Default::default()
        }))
    }
}

struct Rig {
    rest: Server,
    client: AxiamClient,
    grpc: AuthzGrpcClient,
    calls: mpsc::UnboundedReceiver<Call>,
    userinfo: UserInfoGrpcClient,
    a: Session,
}

async fn rig() -> Rig {
    let (send, calls) = mpsc::unbounded_channel();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let incoming = TcpIncoming::bind(addr).expect("bind");
    let addr = incoming.local_addr().expect("addr");
    tokio::spawn(async move {
        GrpcServer::builder()
            .add_service(AuthorizationServiceServer::new(Held(send)))
            .add_service(UserInfoServiceServer::new(Who))
            .serve_with_incoming(incoming)
            .await
    });
    let mut rest = Server::start().await;
    let client = slug_client(&rest.url);
    let channel =
        build_channel(&format!("http://{addr}"), &GrpcChannelConfig::default()).expect("channel");
    let userinfo = UserInfoGrpcClient::from_client(channel.clone(), &client, Uuid::new_v4());
    let grpc = AuthzGrpcClient::from_client(channel, &client, Uuid::new_v4());
    let a = Session::new("a");
    login(&mut rest, &client, &a).await;
    Rig {
        rest,
        client,
        grpc,
        calls,
        userinfo,
        a,
    }
}

impl Rig {
    fn check(&self) -> JoinHandle<Result<(), AxiamError>> {
        let client = self.grpc.clone();
        let request = CheckAccessRequest {
            tenant_id: client.tenant_id(),
            subject_id: Uuid::new_v4(),
            action: "read".into(),
            resource_id: Uuid::new_v4(),
            scope: None,
        };
        tokio::spawn(async move { client.check_access(request).await.map(|_| ()) })
    }

    async fn call(&mut self, session: &Session) -> Call {
        let call = tokio::time::timeout(Duration::from_secs(10), self.calls.recv())
            .await
            .expect("a check arrives")
            .expect("server is running");
        assert_eq!(call.authorization, format!("Bearer {}", session.access));
        call
    }
}

fn unauthenticated() -> Result<(), Status> {
    Err(Status::unauthenticated("token expired"))
}

#[tokio::test]
async fn an_unauthenticated_call_is_refreshed_by_the_client_and_replayed_once() {
    let mut rig = rig().await;
    let (a, a2) = (rig.a.clone(), Session::new("a2"));
    let checking = rig.check();
    rig.call(&a).await.answer.send(unauthenticated()).unwrap();
    let request = rig.rest.next(REFRESH).await;
    assert!(request.cookie.contains("a-refresh"), "{}", request.cookie);
    assert_eq!(request.csrf, "a-csrf");
    request.reply(a2.refreshed());
    rig.call(&a2).await.answer.send(Ok(())).unwrap();
    checking.await.expect("join").expect("check");
    assert_eq!(rig.rest.count(REFRESH), 1);
}

#[tokio::test]
async fn a_rest_and_a_grpc_refresh_are_one() {
    let mut rig = rig().await;
    let (a, a2) = (rig.a.clone(), Session::new("a2"));
    let client = rig.client.clone();
    let renewing = tokio::spawn(async move { client.refresh().await });
    let request = rig.rest.next(REFRESH).await;
    let checking = rig.check();
    rig.call(&a).await.answer.send(unauthenticated()).unwrap();
    settle().await;
    request.reply(a2.refreshed());
    rig.call(&a2).await.answer.send(Ok(())).unwrap();
    checking.await.expect("join").expect("check");
    renewing.await.expect("join").expect("refresh");
    assert_eq!(rig.rest.count(REFRESH), 1, "one refresh token, spent once");
}

#[tokio::test]
async fn logout_ends_the_grpc_client_too() {
    let mut rig = rig().await;
    let client = rig.client.clone();
    let leaving = tokio::spawn(async move { client.logout().await });
    rig.rest.next(LOGOUT).await.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");

    let outcome = rig.check().await.expect("join");
    assert!(
        matches!(outcome, Err(AxiamError::Auth { .. })),
        "{outcome:?}"
    );
    assert!(rig.calls.try_recv().is_err(), "nothing was sent");
    rig.rest.assert_quiet();
}

#[tokio::test]
async fn a_logout_presents_what_a_grpc_refresh_in_flight_rotated() {
    let mut rig = rig().await;
    let (a, a2) = (rig.a.clone(), Session::new("a2"));
    let checking = rig.check();
    rig.call(&a).await.answer.send(unauthenticated()).unwrap();
    let request = rig.rest.next(REFRESH).await;
    let client = rig.client.clone();
    let leaving = tokio::spawn(async move { client.logout().await });
    settle().await;
    request.reply(a2.refreshed());
    let request = rig.rest.next(LOGOUT).await;
    assert!(request.cookie.contains(&a2.access), "{}", request.cookie);
    request.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");
    let outcome = checking.await.expect("join");
    assert!(
        matches!(outcome, Err(AxiamError::Auth { .. })),
        "{outcome:?}"
    );
    assert!(rig.calls.try_recv().is_err(), "not replayed");
}

#[tokio::test]
async fn the_user_info_client_shares_the_session_too() {
    let mut rig = rig().await;
    let info = rig.userinfo.get_user_info().await.expect("user info");
    assert_eq!(info.sub, format!("Bearer {}", rig.a.access));
    let client = rig.client.clone();
    let leaving = tokio::spawn(async move { client.logout().await });
    rig.rest.next(LOGOUT).await.reply(Reply::new(204));
    leaving.await.expect("join").expect("logout");
    let outcome = rig.userinfo.get_user_info().await;
    assert!(
        matches!(outcome, Err(AxiamError::Auth { .. })),
        "{outcome:?}"
    );
}

/// Refuses the first call, then answers; records each caller's token.
struct Tokens(mpsc::UnboundedSender<String>, std::sync::atomic::AtomicBool);

#[tonic::async_trait]
impl TokenService for Tokens {
    async fn validate_token(
        &self,
        request: Request<ValidateTokenRequest>,
    ) -> Result<Response<ValidateTokenResponse>, Status> {
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let _ = self.0.send(authorization.to_string());
        if !self.1.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(Status::unauthenticated("token expired"));
        }
        Ok(Response::new(ValidateTokenResponse {
            valid: true,
            ..Default::default()
        }))
    }

    async fn introspect_token(
        &self,
        _request: Request<IntrospectTokenRequest>,
    ) -> Result<Response<IntrospectTokenResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

#[tokio::test]
async fn the_token_client_shares_the_session_and_its_refresh() {
    let (send, mut calls) = mpsc::unbounded_channel();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let incoming = TcpIncoming::bind(addr).expect("bind");
    let addr = incoming.local_addr().expect("addr");
    tokio::spawn(async move {
        GrpcServer::builder()
            .add_service(TokenServiceServer::new(Tokens(send, Default::default())))
            .serve_with_incoming(incoming)
            .await
    });
    let mut rest = Server::start().await;
    let client = slug_client(&rest.url);
    let channel =
        build_channel(&format!("http://{addr}"), &GrpcChannelConfig::default()).expect("channel");
    let tokens = TokenGrpcClient::from_client(channel, &client, Uuid::new_v4());
    let (a, a2) = (Session::new("a"), Session::new("a2"));
    login(&mut rest, &client, &a).await;

    let validating = tokio::spawn(async move {
        tokens
            .validate_token(&axiam_sdk::Sensitive::new("inspected".into()))
            .await
    });
    assert_eq!(calls.recv().await, Some(format!("Bearer {}", a.access)));
    let request = rest.next(REFRESH).await;
    request.reply(a2.refreshed());
    assert_eq!(calls.recv().await, Some(format!("Bearer {}", a2.access)));
    assert!(validating.await.expect("join").expect("validated").valid);
    assert_eq!(rest.count(REFRESH), 1);
}
