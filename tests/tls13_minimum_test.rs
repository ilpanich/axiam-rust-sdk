//! Contract 1.73, CONTRACT.md §6.3 — TLS 1.3 minimum.
//!
//! Rule 5, on every transport that can be pointed at a local endpoint (REST,
//! gRPC, AMQP): a local server capped at TLS 1.2 is refused, and a TLS 1.3
//! server succeeds, each trusted through the SDK's custom-CA option. The
//! servers are rustls on aws-lc-rs in this process, with an explicit provider;
//! nothing here installs a process default. The test PKI is generated at run
//! time — no private key is committed.

#![cfg(any(feature = "rest", feature = "grpc", feature = "amqp"))]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio_rustls::rustls::{self, ProtocolVersion, pki_types::pem::PemObject as _};

struct Pki {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let issuer = Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate().expect("server key");
    let server_cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .expect("server cert");
    Pki {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cap {
    /// The server speaks TLS 1.2 and nothing newer.
    Tls12Only,
    /// The server speaks TLS 1.3.
    Tls13,
}

/// The server's view of each handshake: the negotiated version, or why the
/// handshake failed.
type Outcomes = Arc<Mutex<Vec<Result<ProtocolVersion, String>>>>;

struct Server {
    port: u16,
    outcomes: Outcomes,
}

impl Server {
    /// A server limited to `cap`, offering ALPN `alpn`. With `http`, it
    /// answers each request `401` once the handshake is done; otherwise it
    /// closes the connection after the handshake.
    async fn start(pki: &Pki, cap: Cap, alpn: &[u8], http: bool) -> Server {
        let versions: &[&rustls::SupportedProtocolVersion] = match cap {
            Cap::Tls12Only => &[&rustls::version::TLS12],
            Cap::Tls13 => &[&rustls::version::TLS13],
        };
        let chain = vec![
            rustls::pki_types::CertificateDer::from_pem_slice(pki.server_cert_pem.as_bytes())
                .unwrap(),
        ];
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes())
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let outcomes: Outcomes = Arc::default();
        let recorded = outcomes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut tls = match acceptor.accept(tcp).await {
                        Ok(tls) => tls,
                        Err(e) => {
                            recorded.lock().unwrap().push(Err(e.to_string()));
                            return;
                        }
                    };
                    let version = tls.get_ref().1.protocol_version();
                    recorded
                        .lock()
                        .unwrap()
                        .push(version.ok_or_else(|| "no version".to_string()));
                    if http {
                        let mut buf = vec![0u8; 16 * 1024];
                        let _ = tls.read(&mut buf).await;
                        let body = r#"{"error":"authentication_failed","message":"no"}"#;
                        let response = format!(
                            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_all(response.as_bytes()).await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        Server { port, outcomes }
    }

    /// The server's view of the first handshake.
    async fn first_outcome(&self) -> Result<ProtocolVersion, String> {
        for _ in 0..200 {
            if let Some(first) = self.outcomes.lock().unwrap().first() {
                return first.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the client never reached the test server");
    }
}

/// A TLS 1.2-only server must see a failed handshake; a TLS 1.3 server must
/// complete one at TLS 1.3.
fn assert_floor(transport: &str, cap: Cap, server: Result<ProtocolVersion, String>) {
    match cap {
        Cap::Tls12Only => assert!(
            server.is_err(),
            "{transport}: a TLS 1.2-only server must be refused, it negotiated {server:?}"
        ),
        Cap::Tls13 => assert_eq!(
            server,
            Ok(ProtocolVersion::TLSv1_3),
            "{transport}: a TLS 1.3 server must complete the handshake"
        ),
    }
}

// ---------------------------------------------------------------------------
// REST (also the transport of JWKS/discovery fetches and §6.1 mTLS calls)
// ---------------------------------------------------------------------------

#[cfg(feature = "rest")]
async fn rest_against(cap: Cap) {
    use axiam_sdk::client::AxiamClient;

    let pki = pki();
    let server = Server::start(&pki, cap, b"http/1.1", true).await;
    let client = AxiamClient::builder()
        .base_url(format!("https://localhost:{}", server.port))
        .unwrap()
        .tenant_slug("acme")
        .with_custom_ca(pki.ca_pem.as_bytes())
        .unwrap()
        .build()
        .unwrap();
    // Minted, not written down: the test server answers 401 to anything.
    let password = uuid::Uuid::new_v4().to_string();
    let result = client.login("user@example.com", &password).await;
    match cap {
        Cap::Tls12Only => assert!(
            matches!(result, Err(axiam_sdk::AxiamError::Network { .. })),
            "a refused handshake surfaces as the transport error, got {result:?}"
        ),
        Cap::Tls13 => assert!(
            !matches!(result, Err(axiam_sdk::AxiamError::Network { .. })),
            "a completed handshake yields the server's answer, got {result:?}"
        ),
    }
    assert_floor("REST", cap, server.first_outcome().await);
}

#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_refuses_a_tls12_only_server() {
    rest_against(Cap::Tls12Only).await;
}

#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_accepts_a_tls13_server() {
    rest_against(Cap::Tls13).await;
}

// ---------------------------------------------------------------------------
// gRPC
// ---------------------------------------------------------------------------

#[cfg(feature = "grpc")]
async fn grpc_against(cap: Cap) {
    use axiam_sdk::grpc::r#gen::CheckAccessRequest;
    use axiam_sdk::grpc::r#gen::authorization_service_client::AuthorizationServiceClient;
    use axiam_sdk::grpc::{GrpcChannelConfig, build_channel};

    let pki = pki();
    let server = Server::start(&pki, cap, b"h2", false).await;
    let config = GrpcChannelConfig {
        custom_ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        connect_timeout: Some(Duration::from_secs(5)),
        request_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let channel = build_channel(&format!("https://localhost:{}", server.port), &config).unwrap();
    // The server closes after the handshake, so the RPC itself fails either
    // way; the handshake is what is under test, and the server is its judge.
    let _ = AuthorizationServiceClient::new(channel)
        .check_access(CheckAccessRequest::default())
        .await;
    assert_floor("gRPC", cap, server.first_outcome().await);
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_refuses_a_tls12_only_server() {
    grpc_against(Cap::Tls12Only).await;
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_accepts_a_tls13_server() {
    grpc_against(Cap::Tls13).await;
}

// ---------------------------------------------------------------------------
// AMQP
// ---------------------------------------------------------------------------

#[cfg(feature = "amqp")]
async fn amqp_against(cap: Cap) {
    use axiam_sdk::amqp::{AmqpTlsConfig, connect_amqps};

    let pki = pki();
    let server = Server::start(&pki, cap, b"amqp", false).await;
    let tls = AmqpTlsConfig {
        ca_cert_pem: Some(pki.ca_pem.clone()),
        ..Default::default()
    };
    // The server is no broker: it closes after the handshake, so the AMQP
    // connection itself fails (or lapin keeps retrying, hence the bound).
    let url = format!(
        "amqps://localhost:{}/%2f?connection_timeout=5000",
        server.port
    );
    let _ = tokio::time::timeout(Duration::from_secs(10), connect_amqps(&url, &tls)).await;
    assert_floor("AMQP", cap, server.first_outcome().await);
}

#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_refuses_a_tls12_only_server() {
    amqp_against(Cap::Tls12Only).await;
}

#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_accepts_a_tls13_server() {
    amqp_against(Cap::Tls13).await;
}
