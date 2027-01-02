//! A scripted HTTP server for the session matrix (CONTRACT.md §9 rules 8 to
//! 10): every request is handed to the test, which decides when and how it is
//! answered. Nothing here sleeps; the order of events is the test's.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_sdk::client::AxiamClient;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::management_support::{ORG_ID, TENANT_ID, sign_claims};

/// The public half of the key `sign_claims` signs with.
pub const PUBLIC_X: &str = "_r-I_0nRSSV8kvwA93gwhX-hFRiWkaNk5HEud-DjnMk";

pub const LOGIN: &str = "/api/v1/auth/login";
pub const REFRESH: &str = "/api/v1/auth/refresh";
pub const LOGOUT: &str = "/api/v1/auth/logout";
pub const CHECK: &str = "/api/v1/authz/check";
pub const GROUPS: &str = "/api/v1/groups";
pub const JWKS: &str = "/oauth2/jwks";

/// One user's session, as the server issues it.
#[derive(Clone)]
pub struct Session {
    pub name: &'static str,
    pub access: String,
    pub jti: Uuid,
}

impl Session {
    pub fn new(name: &'static str) -> Self {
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
        Self { name, access, jti }
    }

    /// The `Set-Cookie` triple, at the paths the server uses.
    pub fn cookies(&self) -> Vec<String> {
        vec![
            format!(
                "axiam_access={}; Path=/; HttpOnly; Max-Age=900",
                self.access
            ),
            format!(
                "axiam_refresh={}-refresh; Path={REFRESH}; HttpOnly; Max-Age=3600",
                self.name
            ),
            format!("axiam_csrf={}-csrf; Path=/; Max-Age=3600", self.name),
        ]
    }

    /// The login `200` for this session.
    pub fn login(&self) -> Reply {
        Reply::new(200)
            .cookies(self.cookies())
            .body(self.login_body())
    }

    pub fn login_body(&self) -> Value {
        json!({
            "user": {"id": Uuid::new_v4(), "username": "u", "email": "u@example.com"},
            "session_id": self.jti,
            "expires_in": 900,
        })
    }

    /// The refresh `200` rotating to this session.
    pub fn refreshed(&self) -> Reply {
        Reply::new(200)
            .cookies(self.cookies())
            .body(json!({"expires_in": 900}))
    }
}

/// What the server does with one request.
pub struct Reply {
    status: u16,
    set_cookies: Vec<String>,
    body: String,
    /// Send the headers, then never the body.
    stall: bool,
    /// Close the connection without a response.
    hang_up: bool,
}

impl Reply {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            set_cookies: Vec::new(),
            body: "{}".into(),
            stall: false,
            hang_up: false,
        }
    }

    pub fn cookies(mut self, cookies: Vec<String>) -> Self {
        self.set_cookies = cookies;
        self
    }

    pub fn body(mut self, body: Value) -> Self {
        self.body = body.to_string();
        self
    }

    pub fn raw(mut self, body: &str) -> Self {
        self.body = body.to_string();
        self
    }

    pub fn hanging_up() -> Self {
        let mut reply = Self::new(200);
        reply.hang_up = true;
        reply
    }

    pub fn stalled(mut self) -> Self {
        self.stall = true;
        self
    }

    /// Expire the access cookie, as `Max-Age` running out does.
    pub fn expiring_the_access_cookie(mut self) -> Self {
        self.set_cookies
            .push("axiam_access=; Max-Age=0; Path=/".into());
        self
    }
}

pub struct Request {
    pub path: String,
    pub cookie: String,
    pub csrf: String,
    pub authorization: String,
    pub body: String,
    answer: oneshot::Sender<Reply>,
}

impl Request {
    pub fn reply(self, reply: Reply) {
        // A client that stopped waiting is not a test failure.
        let _ = self.answer.send(reply);
    }
}

pub struct Server {
    pub url: String,
    requests: mpsc::UnboundedReceiver<Request>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Server {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let (send, requests) = mpsc::unbounded_channel();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, send.clone(), log.clone()));
            }
        });
        Self {
            url,
            requests,
            seen,
        }
    }

    /// The next request, which must be to `path`.
    pub async fn next(&mut self, path: &str) -> Request {
        let request = tokio::time::timeout(Duration::from_secs(10), self.requests.recv())
            .await
            .unwrap_or_else(|_| panic!("no request to {path} arrived"))
            .expect("server is running");
        assert_eq!(
            request.path.split('?').next(),
            Some(path),
            "unexpected request"
        );
        request
    }

    /// The next request, whatever it is.
    pub async fn any(&mut self) -> Request {
        self.requests.recv().await.expect("server is running")
    }

    /// How many requests reached `path`.
    pub fn count(&self, path: &str) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.split('?').next() == Some(path))
            .count()
    }

    /// No request is waiting that the test did not ask for.
    pub fn assert_quiet(&mut self) {
        if let Ok(request) = self.requests.try_recv() {
            panic!("unexpected request to {}", request.path);
        }
    }
}

async fn serve(
    mut stream: TcpStream,
    send: mpsc::UnboundedSender<Request>,
    seen: Arc<Mutex<Vec<String>>>,
) {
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

    seen.lock().unwrap().push(path.clone());
    let reply = if path == JWKS {
        Reply::new(200).body(json!({"keys": [{"kty": "OKP", "crv": "Ed25519",
            "kid": "test-kid-1", "alg": "EdDSA", "x": PUBLIC_X}]}))
    } else {
        let (answer, wait) = oneshot::channel();
        let request = Request {
            path,
            cookie: header("cookie"),
            csrf: header("x-csrf-token"),
            authorization: header("authorization"),
            body,
            answer,
        };
        if send.send(request).is_err() {
            return;
        }
        match wait.await {
            Ok(reply) => reply,
            // The test kept the request and dropped it: hold the connection.
            Err(_) => return std::future::pending().await,
        }
    };

    if reply.hang_up {
        return;
    }
    let length = reply.body.len() + usize::from(reply.stall);
    let mut response = format!(
        "HTTP/1.1 {} X\r\ncontent-type: application/json\r\ncontent-length: {length}\r\nconnection: close\r\n",
        reply.status
    );
    for c in &reply.set_cookies {
        response.push_str(&format!("set-cookie: {c}\r\n"));
    }
    response.push_str("\r\n");
    if !reply.stall {
        response.push_str(&reply.body);
    }
    let _ = stream.write_all(response.as_bytes()).await;
    if reply.stall {
        let _ = stream.flush().await;
        std::future::pending::<()>().await;
    }
}

/// A client that knows its tenant and organization by slug only, as a sign-in
/// page does.
pub fn slug_client(url: &str) -> AxiamClient {
    builder(url).build().expect("client")
}

pub fn builder(url: &str) -> axiam_sdk::client::AxiamClientBuilder {
    AxiamClient::builder()
        .base_url(url)
        .expect("base_url")
        .tenant_slug("acme")
        .org_slug("acme-org")
        // A held request must not be decided by a §16 retry.
        .retry_enabled(false)
}

/// Sign `client` in as `session`.
pub async fn login(server: &mut Server, client: &AxiamClient, session: &Session) {
    let signing_in = client.clone();
    let task = tokio::spawn(async move {
        signing_in
            .login("u@example.com", &Uuid::new_v4().to_string())
            .await
    });
    server.next(LOGIN).await.reply(session.login());
    task.await.expect("join").expect("login");
}

/// Let every task that can run on the current-thread runtime run until it
/// blocks. Not a wait for time: a queued caller reaches its lock.
pub async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}
