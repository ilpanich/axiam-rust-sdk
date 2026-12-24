//! A refresh the application supplies (`refresh_if_needed`, or the gRPC
//! `RefreshFn`) runs to its end when the session changes under it, and
//! `TokenManager::clear` waits for it: the server has already rotated the
//! single-use refresh token, so a sign-out made without the new one ends
//! nothing (CONTRACT.md §9 rules 8 and 9).

#![cfg(feature = "rest")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_sdk::token::TokenManager;
use axiam_sdk::token::refresh_guard::RefreshedTokens;
use axiam_sdk::{AxiamError, Sensitive};
use tokio::sync::oneshot;

/// The server's side of one session: only the newest refresh token is good.
struct Server {
    live: Mutex<Option<String>>,
}

impl Server {
    fn rotate(&self, presented: &str) -> Result<String, AxiamError> {
        let mut live = self.live.lock().unwrap();
        if live.as_deref() != Some(presented) {
            return Err(AxiamError::auth("spent refresh token"));
        }
        let next = format!("{presented}+");
        *live = Some(next.clone());
        Ok(next)
    }

    /// The sign-out: it ends the session only for the token the server holds.
    fn logout(&self, presented: &str) -> bool {
        let mut live = self.live.lock().unwrap();
        let held = live.as_deref() == Some(presented);
        if held {
            *live = None;
        }
        held
    }
}

/// An application: the server, and the refresh token its own cookie store holds.
#[derive(Clone)]
struct App {
    server: Arc<Server>,
    stored: Arc<Mutex<String>>,
    tokens: Arc<TokenManager>,
}

impl App {
    async fn signed_in() -> Self {
        let app = App {
            server: Arc::new(Server {
                live: Mutex::new(Some("r".into())),
            }),
            stored: Arc::new(Mutex::new("r".into())),
            tokens: Arc::new(TokenManager::new()),
        };
        app.tokens
            .set_tokens(
                Sensitive::new("a".into()),
                Some(Sensitive::new("r".into())),
                None,
                None,
            )
            .await;
        app
    }

    /// The refresh request: the server rotates at once, the answer arrives
    /// when `answer` is sent.
    async fn refresh(
        self,
        presented: String,
        sent: oneshot::Sender<()>,
        answer: oneshot::Receiver<()>,
    ) -> Result<RefreshedTokens, AxiamError> {
        let next = self.server.rotate(&presented)?;
        let _ = sent.send(());
        let _ = answer.await;
        *self.stored.lock().unwrap() = next.clone();
        Ok(RefreshedTokens {
            access: Sensitive::new("a2".into()),
            refresh: Some(Sensitive::new(next)),
            exp: None,
            tenant_id: None,
        })
    }

    /// A caller of `refresh_if_needed`, in a task of its own.
    fn refreshing(
        &self,
        sent: oneshot::Sender<()>,
        answer: oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<Result<Sensitive<String>, AxiamError>> {
        let app = self.clone();
        tokio::spawn(async move {
            let tokens = app.tokens.clone();
            tokens
                .refresh_if_needed("a", |token| app.refresh(token, sent, answer))
                .await
        })
    }

    /// The application's sign-out: was the server's session ended?
    fn sign_out(&self) -> tokio::task::JoinHandle<bool> {
        let app = self.clone();
        tokio::spawn(async move {
            app.tokens.clear().await;
            let stored = app.stored.lock().unwrap().clone();
            app.server.logout(&stored)
        })
    }
}

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_sign_out_during_refresh_if_needed_ends_the_session_the_server_holds() {
    let app = App::signed_in().await;
    let (sent, on_the_wire) = oneshot::channel();
    let (answer, wait) = oneshot::channel();
    let refreshing = app.refreshing(sent, wait);
    on_the_wire.await.expect("the refresh is sent");

    let signing_out = app.sign_out();
    settle().await;
    let _ = answer.send(());

    assert!(
        signing_out.await.unwrap(),
        "the server's session is still alive"
    );
    assert!(matches!(
        refreshing.await.unwrap(),
        Err(AxiamError::Auth { .. })
    ));
    assert!(app.tokens.cached_access_token().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_stalled_refresh_holds_neither_its_caller_nor_the_sign_out() {
    let app = App::signed_in().await;
    let started = tokio::time::Instant::now();
    let (sent, on_the_wire) = oneshot::channel();
    let (answer, wait) = oneshot::channel::<()>();
    let refreshing = app.refreshing(sent, wait);
    on_the_wire.await.expect("the refresh is sent");

    let done = tokio::time::timeout(Duration::from_secs(600), async {
        app.tokens.clear().await;
        refreshing.await.unwrap()
    })
    .await
    .expect("nobody is left waiting");

    assert!(done.is_err());
    assert!(started.elapsed() <= Duration::from_secs(31));
    drop(answer);
}

#[tokio::test(start_paused = true)]
async fn clear_inside_the_refresh_does_not_wait_for_itself() {
    let app = App::signed_in().await;
    let started = tokio::time::Instant::now();
    let tokens = app.tokens.clone();
    let result = app
        .tokens
        .refresh_if_needed("a", move |_| async move {
            tokens.clear().await;
            Err(AxiamError::auth("refused"))
        })
        .await;
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[cfg(feature = "grpc")]
mod grpc {
    use super::*;
    use std::net::SocketAddr;

    use axiam_sdk::grpc::r#gen::authorization_service_server::{
        AuthorizationService, AuthorizationServiceServer,
    };
    use axiam_sdk::grpc::r#gen::{
        BatchCheckAccessRequest, BatchCheckAccessResponse, CheckAccessRequest as WireRequest,
        CheckAccessResponse,
    };
    use axiam_sdk::grpc::{
        AuthzGrpcClient, CheckAccessRequest, GrpcChannelConfig, RefreshFn, build_channel,
    };
    use tonic::transport::Server as GrpcServer;
    use tonic::transport::server::TcpIncoming;
    use tonic::{Request, Response, Status};
    use uuid::Uuid;

    struct Expired;

    #[tonic::async_trait]
    impl AuthorizationService for Expired {
        async fn check_access(
            &self,
            _: Request<WireRequest>,
        ) -> Result<Response<CheckAccessResponse>, Status> {
            Err(Status::unauthenticated("token expired"))
        }

        async fn batch_check_access(
            &self,
            _: Request<BatchCheckAccessRequest>,
        ) -> Result<Response<BatchCheckAccessResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }
    }

    #[tokio::test]
    async fn a_sign_out_during_a_grpc_refresh_ends_the_session_the_server_holds() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let incoming = TcpIncoming::bind(addr).expect("bind");
        let addr = incoming.local_addr().expect("addr");
        tokio::spawn(
            GrpcServer::builder()
                .add_service(AuthorizationServiceServer::new(Expired))
                .serve_with_incoming(incoming),
        );
        let app = App::signed_in().await;
        let (sent, on_the_wire) = oneshot::channel();
        let (answer, wait) = oneshot::channel();
        let once = Arc::new(Mutex::new(Some((sent, wait))));
        let refresh: RefreshFn = {
            let app = app.clone();
            Arc::new(move |token| {
                let (sent, wait) = once.lock().unwrap().take().expect("one refresh");
                Box::pin(app.clone().refresh(token, sent, wait))
            })
        };
        let channel = build_channel(&format!("http://{addr}"), &GrpcChannelConfig::default())
            .expect("channel");
        let tenant = Uuid::new_v4();
        let client = AuthzGrpcClient::new(channel, app.tokens.clone(), tenant, refresh);
        let checking = tokio::spawn(async move {
            client
                .check_access(CheckAccessRequest {
                    tenant_id: tenant,
                    subject_id: Uuid::new_v4(),
                    action: "read".into(),
                    resource_id: Uuid::new_v4(),
                    scope: None,
                })
                .await
                .map(|_| ())
        });
        on_the_wire.await.expect("the refresh is sent");

        let signing_out = app.sign_out();
        // The caller of the ended session is told at once, before the answer.
        let checked = tokio::time::timeout(Duration::from_secs(10), checking)
            .await
            .expect("the check returns")
            .unwrap();
        assert!(matches!(checked, Err(AxiamError::Auth { .. })));
        settle().await;
        let _ = answer.send(());

        assert!(
            signing_out.await.unwrap(),
            "the server's session is still alive"
        );
    }
}
