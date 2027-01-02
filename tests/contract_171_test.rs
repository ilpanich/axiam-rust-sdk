//! Contract 1.71 (§34.15) — ECDSA P-384 and P-521 keys.
//!
//! * (b)/(f) `key_algorithm` decodes as an **open** enumeration: `EcdsaP384`,
//!   `EcdsaP521` and a value this SDK does not know, on a `Certificate` and on
//!   a `certificates.list` page.
//! * (c) a request carries the two new values; an unknown value decoded from a
//!   response is refused locally, never sent (§34.4 R-22).
//! * (d)/(f) a PEM PKCS#8 P-384 and P-521 client identity load, and the REST
//!   transport presents them in a real TLS handshake; the gRPC transport,
//!   whose rustls runs on the `ring` provider, refuses a P-521 key at
//!   construction naming the curve.
//! * (e) a P-384 and a P-521 server chain trusted through `with_custom_ca`
//!   verifies.
//!
//! All test PKI is generated at **runtime** with `rcgen` (its `aws_lc_rs`
//! backend, for P-521) — no private key is committed to the repository, as for
//! `mtls_client_cert_test.rs`.

#![cfg(feature = "rest")]

mod management_support;

use std::sync::{Arc, Mutex};

use axiam_sdk::AxiamError;
use axiam_sdk::client::AxiamClient;
use axiam_sdk::management::{PageRequest, models};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, SignatureAlgorithm,
};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::MockServer;

use management_support::{EXAMPLE_ID, TENANT_ID, logged_in_client, mount};

// ---------------------------------------------------------------------------
// (b), (f) — decoding
// ---------------------------------------------------------------------------

fn certificate_body(key_algorithm: &str) -> Value {
    json!({
        "cert_type": "Device", "created_at": "2026-12-06T00:00:00Z",
        "fingerprint": "ab:cd", "id": Uuid::new_v4(), "issuer_ca_id": EXAMPLE_ID,
        "key_algorithm": key_algorithm, "metadata": {},
        "not_after": "2027-12-06T00:00:00Z", "not_before": "2026-12-06T00:00:00Z",
        "public_cert_pem": "pem", "status": "Active", "subject": "device-001",
        "tenant_id": TENANT_ID,
    })
}

#[test]
fn a_certificate_decodes_both_new_key_algorithms_and_an_unknown_one() {
    for (wire, expected) in [
        ("EcdsaP384", models::KeyAlgorithm::EcdsaP384),
        ("EcdsaP521", models::KeyAlgorithm::EcdsaP521),
        (
            "MlDsa65",
            models::KeyAlgorithm::Unknown("MlDsa65".to_string()),
        ),
    ] {
        let cert: models::Certificate = serde_json::from_value(certificate_body(wire))
            .unwrap_or_else(|e| panic!("key_algorithm {wire:?} must not fail the decode: {e}"));
        assert_eq!(cert.key_algorithm, expected);
    }
}

#[test]
fn the_new_values_are_spelled_as_the_server_spells_them() {
    for (value, known) in [
        ("Rsa4096", models::KeyAlgorithm::Rsa4096),
        ("Ed25519", models::KeyAlgorithm::Ed25519),
        ("EcdsaP384", models::KeyAlgorithm::EcdsaP384),
        ("EcdsaP521", models::KeyAlgorithm::EcdsaP521),
    ] {
        assert_eq!(
            serde_json::from_value::<models::KeyAlgorithm>(json!(value)).unwrap(),
            known
        );
        assert_eq!(serde_json::to_value(&known).unwrap(), json!(value));
    }
}

/// One unknown value on one record must not take down the page.
#[tokio::test]
async fn a_certificates_list_with_new_and_unknown_key_algorithms_decodes() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let page = json!({
        "items": [
            certificate_body("EcdsaP384"),
            certificate_body("EcdsaP521"),
            certificate_body("MlDsa65"),
        ],
        "total": 3, "offset": 0, "limit": 50,
    });
    mount(
        &server,
        "GET",
        "/api/v1/certificates",
        200,
        &page.to_string(),
    )
    .await;

    let page = client
        .certificates()
        .list(PageRequest::first(50))
        .await
        .expect("an unknown key_algorithm must not fail certificates.list");
    let algorithms: Vec<_> = page.items.iter().map(|c| c.key_algorithm.clone()).collect();
    assert_eq!(
        algorithms,
        vec![
            models::KeyAlgorithm::EcdsaP384,
            models::KeyAlgorithm::EcdsaP521,
            models::KeyAlgorithm::Unknown("MlDsa65".into()),
        ]
    );
}

// ---------------------------------------------------------------------------
// (c) — requests
// ---------------------------------------------------------------------------

fn generate(key_algorithm: models::KeyAlgorithm) -> models::CreateCertificateRequest {
    models::CreateCertificateRequest {
        cert_type: models::CertificateType::Device,
        issuer_ca_id: Uuid::parse_str(EXAMPLE_ID).unwrap(),
        key_algorithm: Some(key_algorithm),
        metadata: None,
        subject: "device-001".into(),
        subject_alt_names: None,
        user_id: None,
        validity_days: Some(90),
    }
}

#[tokio::test]
async fn certificates_generate_sends_ecdsa_p384_and_p521() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let mut generated = certificate_body("EcdsaP521");
    generated["private_key_pem"] = json!("k");
    mount(
        &server,
        "POST",
        "/api/v1/certificates",
        201,
        &generated.to_string(),
    )
    .await;

    for (alg, wire) in [
        (models::KeyAlgorithm::EcdsaP384, "EcdsaP384"),
        (models::KeyAlgorithm::EcdsaP521, "EcdsaP521"),
    ] {
        client
            .certificates()
            .generate(&generate(alg))
            .await
            .expect("certificates.generate");
        let requests = server.received_requests().await.unwrap_or_default();
        let last = requests
            .iter()
            .rev()
            .find(|r| r.url.path() == "/api/v1/certificates")
            .expect("a request reached the route");
        let body: Value = serde_json::from_slice(&last.body).unwrap();
        assert_eq!(body["key_algorithm"], json!(wire));
    }
}

/// R-22: a value decoded as unknown is refused locally, on all three
/// operations that carry `key_algorithm`, and nothing reaches the server.
#[tokio::test]
async fn an_unknown_key_algorithm_is_never_sent() {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let unknown: models::KeyAlgorithm = serde_json::from_value(json!("MlDsa65")).unwrap();
    let before = server.received_requests().await.unwrap_or_default().len();

    let err = client
        .certificates()
        .generate(&generate(unknown.clone()))
        .await
        .expect_err("refused locally");
    let v = err.validation().expect("a local ValidationError");
    assert_eq!(v.fields[0].field, "key_algorithm");
    assert!(
        v.message.contains("MlDsa65"),
        "names the value: {}",
        v.message
    );

    let err = client
        .ca_certificates()
        .generate(&models::CreateCaCertificateRequest {
            intermediate_subject: None,
            intermediate_validity_days: None,
            issue_from_root: None,
            key_algorithm: unknown.clone(),
            subject: "Root".into(),
            validity_days: 365,
        })
        .await
        .expect_err("refused locally");
    assert_eq!(
        err.validation().expect("a local ValidationError").fields[0].field,
        "key_algorithm"
    );

    let err = client
        .ca_certificates()
        .generate_signing_ca(
            Uuid::parse_str(TENANT_ID).unwrap(),
            &models::CreateIntermediateCaRequest {
                key_algorithm: unknown,
                parent_ca_id: Uuid::parse_str(EXAMPLE_ID).unwrap(),
                subject: "Signing".into(),
                validity_days: 365,
            },
        )
        .await
        .expect_err("refused locally");
    assert_eq!(
        err.validation().expect("a local ValidationError").fields[0].field,
        "key_algorithm"
    );

    let after = server.received_requests().await.unwrap_or_default().len();
    assert_eq!(before, after, "no request was sent");
}

// ---------------------------------------------------------------------------
// (d), (e) — TLS
// ---------------------------------------------------------------------------

/// A CA, a `localhost` server leaf and a client leaf, all on one curve.
struct Pki {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    client_cert_der: Vec<u8>,
}

fn pki(alg: &'static SignatureAlgorithm) -> Pki {
    let ca_key = KeyPair::generate_for(alg).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate_for(alg).expect("server key");
    let server_cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .expect("server cert");

    let client_key = KeyPair::generate_for(alg).expect("client key");
    let client_cert = CertificateParams::new(vec!["device-001".to_string()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .expect("client cert");

    Pki {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        client_cert_der: client_cert.der().to_vec(),
    }
}

#[test]
fn a_p384_and_a_p521_pkcs8_client_identity_load() {
    for (curve, alg) in [
        ("P-384", &PKCS_ECDSA_P384_SHA384),
        ("P-521", &PKCS_ECDSA_P521_SHA512),
    ] {
        let pki = pki(alg);
        assert!(pki.client_key_pem.contains("BEGIN PRIVATE KEY"), "PKCS#8");
        AxiamClient::builder()
            .base_url("https://iam.example.com")
            .unwrap()
            .tenant_slug("acme")
            .with_client_cert(
                pki.client_cert_pem.as_bytes(),
                pki.client_key_pem.as_bytes(),
            )
            .unwrap_or_else(|e| panic!("a {curve} client identity must load: {e}"))
            .build()
            .unwrap_or_else(|e| panic!("a {curve} client identity must build: {e}"));
    }
}

/// A one-shot HTTPS server: presents `pki`'s server chain, **requires** a
/// client certificate under `pki`'s CA, records the one it got and answers
/// `401`. Built on an explicit aws-lc-rs provider, so nothing here touches the
/// process-default rustls provider.
async fn serve_once(pki: &Pki) -> (u16, Arc<Mutex<Option<Vec<u8>>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::{self, pki_types::pem::PemObject as _};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let chain = vec![
        rustls::pki_types::CertificateDer::from_pem_slice(pki.server_cert_pem.as_bytes()).unwrap(),
    ];
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(None));
    let seen_by_server = seen.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = match acceptor.accept(tcp).await {
            Ok(tls) => tls,
            Err(_) => return,
        };
        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        *seen_by_server.lock().unwrap() = peer;
        let mut buf = vec![0u8; 16 * 1024];
        let _ = tls.read(&mut buf).await;
        let body = r#"{"error":"authentication_failed","message":"certificate not bound"}"#;
        let response = format!(
            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(response.as_bytes()).await;
        let _ = tls.shutdown().await;
    });
    (port, seen)
}

/// (d) and (e) together, per curve: the client verifies a server chain on the
/// curve through `with_custom_ca` and presents a client identity on the same
/// curve. The answer is the server's `401` as `AxiamError::Auth` — reachable
/// only through a completed handshake — and the server saw our certificate.
#[tokio::test]
async fn rest_mtls_handshake_on_p384_and_p521_chains() {
    for (curve, alg) in [
        ("P-384", &PKCS_ECDSA_P384_SHA384),
        ("P-521", &PKCS_ECDSA_P521_SHA512),
    ] {
        let pki = pki(alg);
        let (port, seen) = serve_once(&pki).await;
        let client = AxiamClient::builder()
            .base_url(format!("https://localhost:{port}"))
            .unwrap()
            .tenant_slug("acme")
            .with_custom_ca(pki.ca_pem.as_bytes())
            .unwrap()
            .with_client_cert(
                pki.client_cert_pem.as_bytes(),
                pki.client_key_pem.as_bytes(),
            )
            .unwrap()
            .build()
            .unwrap();

        match client.authenticate_device().await {
            Err(AxiamError::Auth { .. }) => {}
            other => panic!("{curve}: expected the server's 401 as Auth, got {other:?}"),
        }
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some(pki.client_cert_der.as_slice()),
            "{curve}: the server must have received our client certificate"
        );
    }
}

/// (d) on gRPC: tonic's rustls uses the `ring` provider, which signs with
/// P-384 but has no P-521 signer. A P-384 identity builds; a P-521 identity
/// is refused when the channel is built — not at the handshake — and the
/// error names the curve. (The test installs no process-default provider.)
#[cfg(feature = "grpc")]
#[tokio::test]
async fn grpc_channel_accepts_p384_and_refuses_p521_naming_the_curve() {
    use axiam_sdk::grpc::build_channel;

    let config_for = |pki: &Pki| {
        AxiamClient::builder()
            .base_url("https://iam.example.com")
            .unwrap()
            .tenant_slug("acme")
            .with_custom_ca(pki.ca_pem.as_bytes())
            .unwrap()
            .with_client_cert(
                pki.client_cert_pem.as_bytes(),
                pki.client_key_pem.as_bytes(),
            )
            .unwrap()
            .build()
            .unwrap()
            .grpc_channel_config()
    };

    let p384 = pki(&PKCS_ECDSA_P384_SHA384);
    build_channel("https://iam.example.com:9443", &config_for(&p384))
        .expect("a P-384 client identity must build a gRPC channel");

    let p521 = pki(&PKCS_ECDSA_P521_SHA512);
    let err = build_channel("https://iam.example.com:9443", &config_for(&p521))
        .expect_err("ring cannot sign with P-521: refused at construction");
    let message = err.to_string();
    assert!(message.contains("P-521"), "names the curve: {message}");
    assert!(
        !message.contains("PRIVATE KEY"),
        "no key material: {message}"
    );
}
