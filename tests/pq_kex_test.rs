//! Contract 1.70, CONTRACT.md §6.2 — post-quantum key exchange.
//!
//! The three required tests, per transport that can be pointed at a local TLS
//! endpoint (REST, gRPC, AMQP):
//!
//! 1. **Hybrid-only server** — a TLS 1.3 server that accepts only
//!    `X25519MLKEM768`. Asserted *according to the capability query*: where it
//!    reports `true`, the handshake succeeds and the negotiated group reads
//!    `X25519MLKEM768` on both ends; where it reports `false`, the handshake
//!    fails. Correct in either runtime.
//! 2. **X25519-only server** — the handshake succeeds everywhere and reads
//!    `x25519`.
//! 3. **No global state** — the process-default rustls `CryptoProvider` is the
//!    same (none) after the SDK has built a transport and completed handshake 1.
//!
//! The servers are rustls on aws-lc-rs, in this process: aws-lc-rs implements
//! ML-KEM, so no external test server (OpenSSL ≥ 3.5, Go) is needed and the
//! hybrid-only case never has to be skipped. Each server is configured with an
//! explicit provider; nothing here installs a process default. All test PKI
//! is generated at run time — no private key is committed.

#![cfg(any(feature = "rest", feature = "grpc", feature = "amqp"))]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio_rustls::rustls::{self, NamedGroup, pki_types::pem::PemObject as _};

const HYBRID: &str = "X25519MLKEM768";
const P256_HYBRID: &str = "SecP256r1MLKEM768";

/// The order of CONTRACT.md §6.2 rule 7, for a client not asked for more.
const STRONGEST_ORDER: [NamedGroup; 6] = [
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

fn order(strongest: bool) -> [NamedGroup; 6] {
    if strongest {
        STRONGEST_ORDER
    } else {
        DEFAULT_ORDER
    }
}

const DEFAULT_ORDER: [NamedGroup; 6] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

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

#[derive(Clone, Copy, Debug)]
enum Groups {
    HybridOnly,
    X25519Only,
    /// Only the NIST-curve hybrid (rule 7).
    P256HybridOnly,
}

/// What the server saw of each handshake: the group it negotiated, or why it
/// failed.
type Outcomes = Arc<Mutex<Vec<Result<String, String>>>>;

/// The `supported_groups` of each `ClientHello`, in the client's order.
type Hellos = Arc<Mutex<Vec<Vec<NamedGroup>>>>;

struct Server {
    port: u16,
    outcomes: Outcomes,
    hellos: Hellos,
}

impl Server {
    /// A TLS 1.3-only server accepting only `groups`, offering ALPN `alpn`.
    /// With `http`, it answers each request `401` once the handshake is done;
    /// otherwise it closes the connection after the handshake.
    async fn start(pki: &Pki, groups: Groups, alpn: &[u8], http: bool) -> Server {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = match groups {
            Groups::HybridOnly => vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            Groups::X25519Only => vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            Groups::P256HybridOnly => {
                vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768]
            }
        };
        let chain = vec![
            rustls::pki_types::CertificateDer::from_pem_slice(pki.server_cert_pem.as_bytes())
                .unwrap(),
        ];
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes())
            .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        let config = Arc::new(config);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let outcomes: Outcomes = Arc::default();
        let recorded = outcomes.clone();
        let hellos: Hellos = Arc::default();
        let offered = hellos.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let config = config.clone();
                let offered = offered.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let accept = async {
                        let start = tokio_rustls::LazyConfigAcceptor::new(
                            rustls::server::Acceptor::default(),
                            tcp,
                        )
                        .await?;
                        if let Some(groups) = start.client_hello().named_groups() {
                            offered.lock().unwrap().push(groups.to_vec());
                        }
                        start.into_stream(config).await
                    };
                    let mut tls = match accept.await {
                        Ok(tls) => tls,
                        Err(e) => {
                            recorded.lock().unwrap().push(Err(e.to_string()));
                            return;
                        }
                    };
                    let group = tls
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(|g| g.name());
                    recorded.lock().unwrap().push(Ok(match group {
                        Some(NamedGroup::X25519MLKEM768) => HYBRID.to_string(),
                        Some(NamedGroup::X25519) => "x25519".to_string(),
                        Some(NamedGroup::secp256r1MLKEM768) => P256_HYBRID.to_string(),
                        other => format!("{other:?}"),
                    }));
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
        Server {
            port,
            outcomes,
            hellos,
        }
    }

    /// The server's view of the first handshake.
    async fn first_outcome(&self) -> Result<String, String> {
        for _ in 0..200 {
            if let Some(first) = self.outcomes.lock().unwrap().first() {
                return first.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the client never reached the test server");
    }

    /// The groups the first `ClientHello` offered.
    fn first_hello(&self) -> Vec<NamedGroup> {
        self.hellos.lock().unwrap()[0].clone()
    }
}

fn no_process_default_provider() -> bool {
    rustls::crypto::CryptoProvider::get_default().is_none()
}

/// The shared assertion of tests 1 and 2: `offered` is the capability query's
/// answer for the transport (always `true` against the X25519-only server,
/// which every runtime must reach). `client_group` is what the transport's
/// `negotiated_key_exchange_group` read, or `None` where the test cannot
/// observe it.
fn assert_outcome(
    transport: &str,
    groups: Groups,
    offered: bool,
    server: Result<String, String>,
    client_group: Option<Option<String>>,
) {
    match (groups, offered) {
        (Groups::HybridOnly, true) | (Groups::X25519Only | Groups::P256HybridOnly, _) => {
            let expected = match groups {
                Groups::HybridOnly => HYBRID,
                Groups::X25519Only => "x25519",
                Groups::P256HybridOnly => P256_HYBRID,
            };
            assert_eq!(
                server.as_deref(),
                Ok(expected),
                "{transport} against a {groups:?} server must complete the handshake"
            );
            if let Some(client_group) = client_group {
                assert_eq!(
                    client_group.as_deref(),
                    Some(expected),
                    "{transport}: negotiated_key_exchange_group must report the group"
                );
            }
        }
        (Groups::HybridOnly, false) => {
            assert!(
                server.is_err(),
                "{transport}: the query says the hybrid group is not offered, so a \
                 hybrid-only server must refuse the handshake; it negotiated {server:?}"
            );
            if let Some(client_group) = client_group {
                assert_eq!(client_group, None);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// REST
// ---------------------------------------------------------------------------

#[cfg(feature = "rest")]
async fn rest_against(groups: Groups, strongest: bool) {
    use axiam_sdk::client::AxiamClient;

    assert!(no_process_default_provider(), "test 3: before");
    let pki = pki();
    let server = Server::start(&pki, groups, b"http/1.1", true).await;
    let mut builder = AxiamClient::builder();
    if strongest {
        builder = builder.prefer_strongest_kex();
    }
    let client = builder
        .base_url(format!("https://localhost:{}", server.port))
        .unwrap()
        .tenant_slug("acme")
        .with_custom_ca(pki.ca_pem.as_bytes())
        .unwrap()
        .build()
        .unwrap();
    let offered = client.post_quantum_kex_available().rest;
    assert_eq!(
        offered,
        axiam_sdk::post_quantum_kex_available().rest,
        "the client's answer and the crate-level one agree when nothing changed"
    );
    assert_eq!(
        client.negotiated_key_exchange_group(),
        None,
        "no handshake yet"
    );

    // Minted, not written down (CodeQL `rust/hard-coded-cryptographic-value`):
    // the test server answers 401 to anything, so the value is irrelevant.
    let password = uuid::Uuid::new_v4().to_string();
    let result = client.login("user@example.com", &password).await;
    let outcome = server.first_outcome().await;
    if outcome.is_ok() {
        // A completed handshake reaches the server's 401.
        assert!(
            !matches!(result, Err(axiam_sdk::AxiamError::Network { .. })),
            "a completed handshake yields the server's answer, got {result:?}"
        );
    }
    assert_outcome(
        "REST",
        groups,
        offered,
        outcome,
        Some(client.negotiated_key_exchange_group()),
    );
    assert_eq!(server.first_hello(), order(strongest), "REST offer");
    assert!(no_process_default_provider(), "test 3: after handshake 1");
}

#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_hybrid_only_server() {
    rest_against(Groups::HybridOnly, false).await;
}

#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_x25519_only_server() {
    rest_against(Groups::X25519Only, false).await;
}

#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_p256_hybrid_only_server() {
    rest_against(Groups::P256HybridOnly, false).await;
}

/// The default build links aws-lc-rs and installs no provider, so the REST
/// transport offers the group. A regression to a classical default is caught
/// here rather than passing quietly through the query-driven tests above.
#[cfg(feature = "rest")]
#[test]
fn rest_offers_the_hybrid_group_in_the_default_build() {
    assert!(no_process_default_provider());
    assert!(axiam_sdk::post_quantum_kex_available().rest);
}

// ---------------------------------------------------------------------------
// gRPC
// ---------------------------------------------------------------------------

#[cfg(feature = "grpc")]
async fn grpc_against(groups: Groups, strongest: bool) {
    use axiam_sdk::grpc::r#gen::CheckAccessRequest;
    use axiam_sdk::grpc::r#gen::authorization_service_client::AuthorizationServiceClient;
    use axiam_sdk::grpc::{GrpcChannelConfig, build_channel_with_diagnostics};

    assert!(no_process_default_provider(), "test 3: before");
    let pki = pki();
    let server = Server::start(&pki, groups, b"h2", false).await;
    let offered = axiam_sdk::post_quantum_kex_available().grpc;
    let config = GrpcChannelConfig {
        custom_ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        connect_timeout: Some(Duration::from_secs(5)),
        request_timeout: Some(Duration::from_secs(5)),
        prefer_strongest_kex: strongest,
        ..Default::default()
    };
    let (channel, diagnostics) =
        build_channel_with_diagnostics(&format!("https://localhost:{}", server.port), &config)
            .unwrap();
    // The server closes after the handshake, so the RPC itself fails; the
    // handshake is what is under test, and the server is its judge.
    let _ = AuthorizationServiceClient::new(channel)
        .check_access(CheckAccessRequest::default())
        .await;
    assert_outcome(
        "gRPC",
        groups,
        offered,
        server.first_outcome().await,
        Some(diagnostics.negotiated_key_exchange_group()),
    );
    assert_eq!(server.first_hello(), order(strongest), "gRPC offer");
    assert!(no_process_default_provider(), "test 3: after handshake 1");
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_hybrid_only_server() {
    grpc_against(Groups::HybridOnly, false).await;
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_x25519_only_server() {
    grpc_against(Groups::X25519Only, false).await;
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_p256_hybrid_only_server() {
    grpc_against(Groups::P256HybridOnly, false).await;
}

/// tonic alone would dial on *ring*, which has no ML-KEM; the SDK's own
/// connector is what makes this `true`.
#[cfg(feature = "grpc")]
#[test]
fn grpc_offers_the_hybrid_group_in_the_default_build() {
    assert!(no_process_default_provider());
    assert!(axiam_sdk::post_quantum_kex_available().grpc);
}

// ---------------------------------------------------------------------------
// AMQP
// ---------------------------------------------------------------------------

#[cfg(feature = "amqp")]
async fn amqp_against(groups: Groups, strongest: bool) {
    use axiam_sdk::amqp::{AmqpTlsConfig, connect_amqps_with_diagnostics};

    assert!(no_process_default_provider(), "test 3: before");
    let pki = pki();
    let server = Server::start(&pki, groups, b"amqp", false).await;
    let offered = axiam_sdk::post_quantum_kex_available().amqp;
    let tls = AmqpTlsConfig {
        ca_cert_pem: Some(pki.ca_pem.clone()),
        prefer_strongest_kex: strongest,
        ..Default::default()
    };
    // The server is no broker: it closes after the handshake, so the AMQP
    // connection itself fails (or lapin keeps retrying, hence the bound).
    // The handshake is what is under test, and the server is its judge.
    let url = format!(
        "amqps://localhost:{}/%2f?connection_timeout=5000",
        server.port
    );
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        connect_amqps_with_diagnostics(&url, &tls),
    )
    .await;
    // The diagnostics handle is returned with a connection, and against this
    // server there is none, so only the server's record is asserted here.
    assert_outcome("AMQP", groups, offered, server.first_outcome().await, None);
    assert_eq!(server.first_hello(), order(strongest), "AMQP offer");
    // lapin's own rustls backend installs a process-default provider on first
    // use; the SDK's connector must not.
    assert!(no_process_default_provider(), "test 3: after handshake 1");
}

#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_hybrid_only_server() {
    amqp_against(Groups::HybridOnly, false).await;
}

#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_x25519_only_server() {
    amqp_against(Groups::X25519Only, false).await;
}

#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_p256_hybrid_only_server() {
    amqp_against(Groups::P256HybridOnly, false).await;
}

#[cfg(feature = "amqp")]
#[test]
fn amqp_offers_the_hybrid_group_in_the_default_build() {
    assert!(no_process_default_provider());
    assert!(axiam_sdk::post_quantum_kex_available().amqp);
}

/// §6.2 test 5: the setting reorders the offer and breaks no handshake.
#[cfg(feature = "rest")]
#[tokio::test]
async fn rest_prefer_strongest_kex() {
    rest_against(Groups::X25519Only, true).await;
}

/// §6.2 test 5: the setting reorders the offer and breaks no handshake.
#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_prefer_strongest_kex() {
    grpc_against(Groups::X25519Only, true).await;
}

/// §6.2 test 5: the setting reorders the offer and breaks no handshake.
#[cfg(feature = "amqp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amqp_prefer_strongest_kex() {
    amqp_against(Groups::X25519Only, true).await;
}

/// The setting is one client's: a second one, and the capability query, are
/// unaffected.
#[cfg(feature = "rest")]
#[test]
fn prefer_strongest_kex_is_per_client() {
    use axiam_sdk::client::AxiamClient;

    let build = |builder: axiam_sdk::client::AxiamClientBuilder| {
        builder
            .base_url("https://localhost:1")
            .unwrap()
            .tenant_slug("acme")
            .build()
            .unwrap()
    };
    let strong = build(AxiamClient::builder().prefer_strongest_kex());
    let plain = build(AxiamClient::builder());
    assert_eq!(
        strong.post_quantum_kex_available(),
        plain.post_quantum_kex_available()
    );
    assert!(strong.post_quantum_kex_available().rest);
}
