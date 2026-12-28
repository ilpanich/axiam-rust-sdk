//! Shared lazily-connected `tonic::Channel` (D-04, RESEARCH.md Pitfall 5).
//!
//! Built once via `Endpoint::from_shared(base_url)?.connect_lazy()` — no
//! network I/O (no TCP/TLS handshake) happens until the first RPC call.
//! The resulting `Channel` is `Clone + Send + Sync` and is reused across
//! every RPC made through the client (never reconstructed per-call).
//!
//! CONTRACT.md §6: TLS verification is always strict by default. The only
//! escape hatch is a custom CA certificate (PEM) added to the verification
//! chain — there is deliberately no API surface here that disables or skips
//! certificate verification.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tonic::codegen::Service;
use tonic::codegen::http::Uri;
use tonic::transport::{Channel, Endpoint};

use crate::AxiamError;
use crate::pq::KexDiagnostics;

/// Default gRPC connect timeout (D-14), mirroring the REST transport's
/// default in `src/client.rs`.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default gRPC per-request timeout (D-14).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Options for constructing the shared gRPC channel. Mirrors the subset of
/// `AxiamClientBuilder` (`src/client.rs`) settings relevant to gRPC: base
/// URL, timeouts, and an optional custom CA PEM (§6's one and only TLS
/// escape hatch — never an insecure/skip-verification surface).
#[derive(Debug, Default)]
pub struct GrpcChannelConfig {
    /// Timeout for establishing the TCP+TLS connection. Defaults to 10
    /// seconds when `None`.
    pub connect_timeout: Option<Duration>,
    /// Timeout applied to each individual RPC. Defaults to 30 seconds when
    /// `None`.
    pub request_timeout: Option<Duration>,
    /// PEM-encoded custom CA certificate bytes (§6). `None` means: verify
    /// strictly against the platform's native trust store only.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// §6.1 client-certificate **chain** (PEM), for mutual TLS. `None` leaves
    /// the default (no client certificate presented) behavior unchanged.
    /// Populate this together with [`Self::client_key`]; the easiest way is
    /// [`crate::client::AxiamClient::grpc_channel_config`], which copies the identity
    /// configured via `AxiamClientBuilder::with_client_cert`.
    pub client_cert_pem: Option<Vec<u8>>,
    /// §6.1 client private key (PEM, PKCS#8 or PKCS#1), held behind
    /// [`crate::Sensitive`] so it never leaks via `Debug`/log output (§7).
    /// Only used when [`Self::client_cert_pem`] is also set.
    pub client_key: Option<crate::Sensitive<Vec<u8>>>,
    /// Order `SecP384r1MLKEM1024` first in the key-exchange preference
    /// (CONTRACT.md §6.2 rule 8); see
    /// [`crate::client::AxiamClientBuilder::prefer_strongest_kex`].
    pub prefer_strongest_kex: bool,
}

// `Sensitive<T>` deliberately does not derive a public `Clone` (see
// `src/sensitive.rs`), so `GrpcChannelConfig` cannot `#[derive(Clone)]`.
// This manual impl clones the key via the crate-internal, still
// redaction-safe `clone_inner`, preserving the no-public-leak invariant.
impl Clone for GrpcChannelConfig {
    fn clone(&self) -> Self {
        Self {
            connect_timeout: self.connect_timeout,
            request_timeout: self.request_timeout,
            custom_ca_pem: self.custom_ca_pem.clone(),
            client_cert_pem: self.client_cert_pem.clone(),
            client_key: self.client_key.as_ref().map(|k| k.clone_inner()),
            prefer_strongest_kex: self.prefer_strongest_kex,
        }
    }
}

/// Build the single, lazily-connected `tonic::Channel` for `base_url`.
///
/// No network I/O occurs here — the first actual RPC call triggers the
/// TCP+TLS handshake (Pitfall 5). Store the returned `Channel` once and
/// clone it for every RPC; never call this function per-call.
///
/// Over `https://` the channel offers the post-quantum hybrid group
/// `X25519MLKEM768` first (CONTRACT.md §6.2); see [`crate::pq`].
pub fn build_channel(base_url: &str, config: &GrpcChannelConfig) -> Result<Channel, AxiamError> {
    build_channel_with_diagnostics(base_url, config).map(|(channel, _)| channel)
}

/// [`build_channel`], plus a handle that reads the key-exchange group the
/// channel's TLS 1.3 handshakes negotiated (CONTRACT.md §6.2 rule 5).
///
/// The handle reads `None` until the first RPC has connected, and always over
/// a plaintext loopback URL.
pub fn build_channel_with_diagnostics(
    base_url: &str,
    config: &GrpcChannelConfig,
) -> Result<(Channel, KexDiagnostics), AxiamError> {
    // X-2: refuse a plaintext `http://` gRPC endpoint (loopback excepted). The
    // interceptor attaches the bearer/tenant metadata to every RPC, so the
    // channel must be TLS-protected. Parsing via `url::Url` lets us inspect the
    // scheme/host before handing the string to tonic.
    if let Ok(parsed) = url::Url::parse(base_url) {
        crate::url_guard::ensure_secure_scheme(
            "gRPC base_url",
            parsed.scheme(),
            parsed.host_str(),
            "https",
        )
        .map_err(|message| AxiamError::Network {
            message,
            source: None,
        })?;
    }

    let mut endpoint =
        Endpoint::from_shared(base_url.to_string()).map_err(|e| AxiamError::Network {
            message: format!("invalid gRPC base_url: {e}"),
            source: Some(Box::new(e)),
        })?;

    endpoint = endpoint
        .connect_timeout(config.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT))
        .timeout(config.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT));

    let diagnostics = KexDiagnostics::default();

    // §6: strict TLS verification is always on for `https` endpoints, against
    // the platform's native trust store, to which a custom CA (if configured)
    // is ADDED — never replaced or bypassed.
    //
    // §6.2: the TLS is this crate's, not tonic's. tonic builds its rustls
    // configuration from the `ring` provider (unless the application installed
    // a process default), which has no ML-KEM, and accepts no provider from
    // its caller. So the channel is dialled through `PqTlsConnector`, whose
    // configuration offers `X25519MLKEM768` first. tonic is handed an `http://`
    // endpoint so it does not wrap the connection in TLS of its own, and an
    // `https://` origin so every request still carries the `https` scheme and
    // the server's authority.
    if base_url.starts_with("https://") {
        let tls = grpc_tls_config(config, &diagnostics)?;
        let origin = endpoint.uri().clone();
        let host = origin
            .host()
            .ok_or_else(|| AxiamError::network("invalid gRPC base_url: no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = origin.port_u16().unwrap_or(443);
        let server_name = ServerName::try_from(host.clone()).map_err(|e| AxiamError::Network {
            message: format!("invalid gRPC base_url host for TLS: {e}"),
            source: Some(Box::new(e)),
        })?;
        let mut dial = origin.clone().into_parts();
        dial.scheme = Some(tonic::codegen::http::uri::Scheme::HTTP);
        let dial =
            tonic::codegen::http::Uri::from_parts(dial).map_err(|e| AxiamError::Network {
                message: format!("invalid gRPC base_url: {e}"),
                source: Some(Box::new(e)),
            })?;
        let endpoint = Endpoint::from(dial)
            .origin(origin)
            .connect_timeout(config.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT))
            .timeout(config.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT));
        let connector = PqTlsConnector {
            config: Arc::new(tls),
            host,
            port,
            server_name,
        };
        // `connect_with_connector_lazy` performs NO network I/O, exactly as
        // `connect_lazy` below; tonic still applies the connect timeout,
        // which here covers the TCP connect and the TLS handshake.
        return Ok((endpoint.connect_with_connector_lazy(connector), diagnostics));
    }

    // `connect_lazy` performs NO network I/O — the returned `Channel` is
    // `Clone + Send + Sync` and is safe to store and reuse across every RPC
    // (Pitfall 5, D-04). The actual TCP+TLS handshake happens transparently
    // on the first RPC call.
    Ok((endpoint.connect_lazy(), diagnostics))
}

/// The gRPC transport's rustls `ClientConfig`: what tonic's own TLS would
/// build (native roots plus any custom CA, the §6.1 identity, ALPN `h2`) from
/// the provider tonic would choose (the process default, else *ring*), except
/// that the key-exchange preference puts `X25519MLKEM768` first and TLS 1.3 is
/// the only protocol version offered (CONTRACT.md §6.3).
fn grpc_tls_config(
    config: &GrpcChannelConfig,
    diagnostics: &KexDiagnostics,
) -> Result<ClientConfig, AxiamError> {
    let configure = |detail: String| AxiamError::Network {
        message: format!("failed to configure gRPC TLS: {detail}"),
        source: None,
    };

    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    if native.certs.is_empty() {
        return Err(configure(
            "no native root CA certificates found".to_string(),
        ));
    }
    roots.add_parsable_certificates(native.certs);
    if let Some(pem) = &config.custom_ca_pem {
        roots.add_parsable_certificates(crate::pq::pem_certificates(pem).map_err(configure)?);
    }

    let builder = ClientConfig::builder_with_provider(crate::pq::ring_transport_provider(
        config.prefer_strongest_kex,
    ))
    .with_protocol_versions(crate::pq::TLS_PROTOCOL_VERSIONS)
    .map_err(|e| configure(e.to_string()))?
    .with_root_certificates(roots);

    // §6.1: present a client certificate identity for mutual TLS. This only
    // ADDS the client identity we present — server verification stays strict.
    let mut tls =
        match (&config.client_cert_pem, &config.client_key) {
            (Some(cert), Some(key)) => {
                let chain = crate::pq::pem_certificates(cert).map_err(configure)?;
                let private_key = crate::pq::pem_private_key(key.expose()).map_err(configure)?;
                builder.with_client_auth_cert(chain, private_key).map_err(|e| {
                // §34.15 (d): the channel signs with rustls's *ring* provider
                // unless the application installed a process-default
                // provider, and ring has no P-521 signer. The key is loaded
                // here, at construction, so a P-521 identity fails now rather
                // than at the handshake; say which curve, since rustls's own
                // message does not.
                if crate::tls_key::client_key_is_p521(key.expose()) {
                    configure(format!(
                        "the client private key is ECDSA P-521 (secp521r1), which this gRPC \
                         transport's TLS stack (rustls on the ring provider) cannot sign \
                         with; use a P-384 or Ed25519 client identity for gRPC, or install \
                         aws-lc-rs as the process-default rustls CryptoProvider before \
                         building the channel (CONTRACT.md §6.1, §34.15 (d)): {e}"
                    ))
                } else {
                    configure(e.to_string())
                }
            })?
            }
            _ => builder.with_no_client_auth(),
        };
    tls.alpn_protocols = vec![ALPN_H2.to_vec()];
    // §6.2 rule 5: record the group each handshake negotiated.
    tls.resumption = diagnostics.resumption();
    Ok(tls)
}

const ALPN_H2: &[u8] = b"h2";

/// Dials the one endpoint of a channel: TCP, then a TLS handshake with this
/// crate's configuration. tonic calls it for the first RPC and on reconnect.
#[derive(Clone)]
struct PqTlsConnector {
    config: Arc<ClientConfig>,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
}

impl Service<Uri> for PqTlsConnector {
    type Response = TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    // The URI tonic passes is the `http://` dial URI; the endpoint is fixed.
    fn call(&mut self, _uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect((this.host.as_str(), this.port)).await?;
            tcp.set_nodelay(true)?;
            let tls = tokio_rustls::TlsConnector::from(this.config)
                .connect(this.server_name, tcp)
                .await?;
            // tonic requires HTTP/2 to have been negotiated by ALPN.
            if tls.get_ref().1.alpn_protocol() != Some(ALPN_H2) {
                return Err("the gRPC server did not negotiate HTTP/2 (ALPN h2)".into());
            }
            Ok(TokioIo::new(tls))
        })
    }
}
