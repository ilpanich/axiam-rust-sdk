//! AMQP transport security (CONTRACT.md §8b).
//!
//! HMAC signing (§8) gives authenticity and replay protection. It does not give
//! confidentiality: a signed `AuthzRequest` still names a subject, a resource
//! and an action in cleartext on the wire, and a signed reactor reply is still
//! an instruction to change a token. TLS gives confidentiality; HMAC gives
//! end-to-end authenticity *across broker hops*, which TLS cannot, because TLS
//! terminates at the broker and the broker then re-sends. Both are required and
//! neither substitutes for the other.
//!
//! This module is the single place where a broker URL plus optional PEM
//! material becomes a lapin connection. Both AMQP entry points — [`consume`]
//! (§8) and `reactor_serve` (§22) — dial through it.
//!
//! [`consume`]: crate::amqp::consume
//!
//! # Two things this fixes
//!
//! **A CA bundle was not expressible.** Both entry points dialled with
//! `Connection::connect`, which takes no TLS material at all, so an `amqps://`
//! broker could only ever be verified against the platform root store. §8b
//! rule 2 makes a custom CA bundle a **MUST** precisely because the common
//! deployment — an in-cluster broker whose certificate is issued by a private
//! CA or by AXIAM's own `axiam-pki` organization CA — cannot be verified by the
//! platform store. The rule was therefore not merely unimplemented here; it was
//! unimplementable.
//!
//! **The scheme guard failed open.** The check was written as
//! `if let Ok(parsed) = url::Url::parse(amqp_url) { … }`, so a URL that failed
//! to parse skipped the guard entirely and went straight to lapin. That is
//! backwards for a security check: an input nobody can parse is the one to
//! refuse, not the one to wave through. It is now an error.

use std::sync::Arc;

use lapin::tcp::{AsyncTcpStream, RustlsConnector};
use lapin::uri::AMQPUri;
use lapin::{Connection, ConnectionProperties};

use crate::error::AxiamError;
use crate::pq::KexDiagnostics;

/// TLS material for an `amqps://` broker connection (§8b).
///
/// Every field is optional: with none set, an `amqps://` URL still connects and
/// still verifies, against the platform root store. The fields exist for the
/// two cases that store cannot serve — a privately-issued broker certificate
/// (rule 2), and mutual TLS toward the broker (rule 3).
///
/// Fields hold PEM **content**, not paths. lapin wants the bytes either way, so
/// taking content keeps this SDK out of the business of reading the caller's
/// filesystem — and lets a caller source the material from a secret manager,
/// an env var, or a mounted file as they prefer.
///
/// # There is deliberately no `verify_peer: false`
///
/// Not as an oversight, and not as something to add later behind a scary name.
/// §8b rule 4 forbids surfacing a verification-skip option under any name,
/// because such a switch is the most reliably misused option in TLS: it appears
/// in a dev compose file, it works, and it travels unchanged into production,
/// where it turns TLS into an expensive no-op against exactly the attacker TLS
/// exists to stop. [`Self::ca_cert_pem`] covers the legitimate reason people
/// reach for it without covering the rest.
#[derive(Clone, Default)]
pub struct AmqpTlsConfig {
    /// PEM bundle of the CA(s) that issued the broker's certificate (rule 2).
    ///
    /// Unset = verify against the platform root store, which is correct for a
    /// publicly-issued broker certificate and is why this is optional.
    ///
    /// # This ADDS a root; it does not replace the platform store
    ///
    /// Setting this does **not** narrow the trust set to your CA. The bundle is
    /// added to the platform verifier's existing roots, exactly as lapin's
    /// own rustls backend adds it — so afterwards, a certificate for the
    /// broker's hostname issued by *any* publicly trusted CA is still
    /// accepted. The trust set got wider, not narrower, which is the opposite
    /// of what "pin my private broker CA" usually means.
    ///
    /// There is no configuration here that changes that. To genuinely
    /// restrict trust, restrict it at the
    /// platform trust store, or authenticate the broker with mutual TLS via
    /// [`Self::client_cert_pem`] — a stronger statement than root pinning
    /// anyway. This matches the server's own `AmqpTlsConfig`, which documents
    /// the identical caveat for the identical reason.
    pub ca_cert_pem: Option<String>,
    /// PEM client certificate chain, for mutual TLS toward the broker (rule 3).
    ///
    /// Must be set together with [`Self::client_key_pem`]; one without the
    /// other is a misconfiguration that fails closed rather than silently
    /// connecting without the mutual half of mutual TLS.
    pub client_cert_pem: Option<Vec<u8>>,
    /// PEM private key matching [`Self::client_cert_pem`]. Secret material.
    pub client_key_pem: Option<Vec<u8>>,
    /// Order `SecP384r1MLKEM1024` first in the key-exchange preference
    /// (CONTRACT.md §6.2 rule 8). Off by default. It costs a larger first
    /// flight, or one more round trip against a broker that does not select
    /// the group; it is not a claim of FIPS compliance.
    pub prefer_strongest_kex: bool,
}

impl std::fmt::Debug for AmqpTlsConfig {
    /// The private key is named but never rendered.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmqpTlsConfig")
            .field("ca_cert_pem", &self.ca_cert_pem)
            .field("client_cert_pem", &self.client_cert_pem)
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("prefer_strongest_kex", &self.prefer_strongest_kex)
            .finish()
    }
}

impl AmqpTlsConfig {
    /// Validate the combination without touching the network.
    ///
    /// The one rule: a client certificate and its key travel together.
    pub fn validate(&self) -> Result<(), AxiamError> {
        match (&self.client_cert_pem, &self.client_key_pem) {
            (Some(_), None) => Err(AxiamError::network(
                "AMQP TLS: a client certificate was supplied without its key — half a \
                 client identity cannot authenticate, and connecting anyway would \
                 silently drop the mutual half of mutual TLS (CONTRACT.md §8b rule 3). \
                 Set both or neither.",
            )),
            (None, Some(_)) => Err(AxiamError::network(
                "AMQP TLS: a client key was supplied without its certificate; set both \
                 or neither (CONTRACT.md §8b rule 3).",
            )),
            _ => Ok(()),
        }
    }

    /// Whether any TLS material is configured at all.
    pub fn is_empty(&self) -> bool {
        self.ca_cert_pem.is_none()
            && self.client_cert_pem.is_none()
            && self.client_key_pem.is_none()
    }

    /// The broker connection's rustls `ClientConfig` (§8b, CONTRACT.md §6.2).
    ///
    /// What lapin's rustls backend would build — the platform verifier with
    /// [`Self::ca_cert_pem`] added, the client identity — from the provider it
    /// would choose (the process default, else aws-lc-rs), except that the
    /// key-exchange preference puts `X25519MLKEM768` first and TLS 1.3 is the
    /// only protocol version offered (CONTRACT.md §6.3). Unlike lapin's
    /// backend, it never installs that provider as the process default.
    fn rustls_config(
        &self,
        diagnostics: &KexDiagnostics,
    ) -> Result<rustls::ClientConfig, AxiamError> {
        let invalid = |detail: String| AxiamError::network(format!("AMQP TLS: {detail}"));
        let provider = crate::pq::aws_lc_transport_provider(self.prefer_strongest_kex);
        let roots = match &self.ca_cert_pem {
            // As in lapin's backend: a bundle without certificates adds no
            // roots, and a malformed certificate block is an error.
            Some(pem) => crate::pq::pem_certificates(pem.as_bytes())
                .map_err(|e| invalid(format!("ca_cert_pem: {e}")))?,
            None => Vec::new(),
        };
        let verifier = crate::pq::platform_verifier(roots, provider.clone()).map_err(invalid)?;
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(crate::pq::TLS_PROTOCOL_VERSIONS)
            .map_err(|e| invalid(e.to_string()))?
            // Not a relaxation: `dangerous()` is merely how rustls names
            // "bring your own verifier", and the one brought is the platform
            // verifier, as lapin's backend installs it.
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = match (&self.client_cert_pem, &self.client_key_pem) {
            (Some(cert), Some(key)) => {
                let chain = crate::pq::pem_certificates(cert).map_err(invalid)?;
                if chain.is_empty() {
                    return Err(invalid(
                        "client_cert_pem holds no PEM certificate".to_string(),
                    ));
                }
                let key = crate::pq::pem_private_key(key).map_err(invalid)?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| invalid(format!("unusable client identity: {e}")))?
            }
            // The mismatched cases are rejected by `validate`, which
            // `connect_amqps` runs before reaching here.
            _ => builder.with_no_client_auth(),
        };
        // §6.2 rule 5: record the group each handshake negotiated.
        config.resumption = diagnostics.resumption();
        Ok(config)
    }
}

/// A broker URL fit for a diagnostic: whatever precedes its last `@` (the
/// user name and password) is replaced. Cut at the last `@` rather than parsed,
/// so a URL nobody can parse does not render its password either.
pub(crate) fn redact_userinfo(url: &str) -> String {
    let Some(at) = url.rfind('@') else {
        return url.to_string();
    };
    let start = url.find("://").map(|i| i + 3).filter(|i| *i <= at);
    format!("{}[REDACTED]{}", &url[..start.unwrap_or(0)], &url[at..])
}

/// Reject any broker URL that is not `amqps://` (§8b rules 1 and 5).
///
/// The refused URL is not echoed in the error: it carries the broker password.
///
/// # Why there is no loopback exception here
///
/// This crate's private `url_guard` module permits plaintext against a loopback
/// host (named in prose rather than linked: it is not public API, and an
/// intra-doc link to a private item fails `cargo doc -D warnings`). That
/// exception is right for §6's REST and gRPC rules — a dev server on
/// `http://localhost` is a normal thing to talk to. §8b is a different rule and
/// does not carry that carve-out: rules 1 and 5 are unconditional, the five
/// other SDKs that ship AMQP dialers (Go, Python, PHP, Kotlin, and the server's
/// own client) enforce them with no host exception, and since the server became
/// TLS-only there is no loopback broker to reach over plaintext anyway. An
/// exception that reaches nothing is only a way for this SDK to disagree with
/// every other one.
///
/// The `://` separator is load-bearing: matching on `amqps` alone would accept
/// a hypothetical `amqpsomething://`.
pub fn ensure_amqps(amqp_url: &str) -> Result<(), AxiamError> {
    if amqp_url.trim().to_ascii_lowercase().starts_with("amqps://") {
        // As the parser does, which drops tabs and line breaks first.
        let url = amqp_url.trim().replace(['\t', '\n', '\r'], "");
        let after = &url["amqps://".len()..];
        let authority = &after[..after.find(['/', '?', '#']).unwrap_or(after.len())];
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        if host.is_empty() || host.starts_with(':') {
            // The parser would read `localhost`, and sign in there as `guest`.
            return Err(AxiamError::network("invalid AMQP url: it names no host"));
        }
        return Ok(());
    }
    Err(AxiamError::network(
        "AMQP url must use the encrypted `amqps://` scheme. Broker \
         traffic carries authorization requests, audit events and reactor replies across \
         a trust boundary, and HMAC signing gives them authenticity and replay protection \
         but NOT confidentiality. There is no plaintext fallback and no verification-skip \
         switch (CONTRACT.md §8b rules 1, 4 and 5); supply a private broker CA via \
         `AmqpTlsConfig::ca_cert_pem` if the broker certificate is not publicly issued.",
    ))
}

/// Validate the URL and TLS material, then open one `amqps://` connection.
///
/// Both checks run **before** a socket is opened. A configuration fault
/// discovered at connect time arrives as a network error that says nothing
/// about what to fix.
///
/// The connection offers the post-quantum hybrid group `X25519MLKEM768` first
/// (CONTRACT.md §6.2); a broker that does not support it negotiates X25519 or
/// P-256 and nothing fails.
pub async fn connect_amqps(amqp_url: &str, tls: &AmqpTlsConfig) -> Result<Connection, AxiamError> {
    connect_amqps_with_diagnostics(amqp_url, tls)
        .await
        .map(|(connection, _)| connection)
}

/// [`connect_amqps`], plus a handle that reads the key-exchange group the
/// connection's TLS 1.3 handshake negotiated with the broker (CONTRACT.md §6.2
/// rule 5) — after a reconnect, the latest one's.
pub async fn connect_amqps_with_diagnostics(
    amqp_url: &str,
    tls: &AmqpTlsConfig,
) -> Result<(Connection, KexDiagnostics), AxiamError> {
    ensure_amqps(amqp_url)?;
    tls.validate()?;
    let uri: AMQPUri = amqp_url
        .parse()
        // The parser's message quotes what it could not read, and the URL holds
        // the broker password.
        .map_err(|_| AxiamError::network("invalid AMQP url: it could not be parsed"))?;
    let diagnostics = KexDiagnostics::default();
    let connector = Arc::new(RustlsConnector::from(tls.rustls_config(&diagnostics)?));

    // `Connection::connector` is lapin's custom-transport entry point, and it
    // also requires an explicit runtime — so resolve the same default runtime
    // `Connection::connect` would have picked rather than introducing a second
    // runtime story for the TLS path.
    let runtime = lapin::runtime::default_runtime()
        .map_err(|e| AxiamError::network(format!("failed to resolve the AMQP runtime: {e}")))?;

    // The dial lapin's own `connect_with_config` performs — resolve, connect,
    // TLS, under the URL's `connection_timeout` — with this crate's TLS
    // configuration in place of the one lapin's backend would build. lapin
    // calls it again on reconnect.
    let connection = Connection::connector(
        uri,
        runtime,
        async move |uri: AMQPUri, runtime| {
            use async_rs::traits::*;
            let host = uri.authority.host.clone();
            let dial = async {
                let addrs = runtime.to_socket_addrs((host.clone(), uri.authority.port));
                AsyncTcpStream::connect(&runtime, addrs)
                    .await?
                    .into_rustls(&connector, &host)
                    .await
            };
            let stream = match uri.query.connection_timeout() {
                Some(timeout) => {
                    let deadline = async {
                        runtime.sleep(timeout).await;
                        Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
                    };
                    futures_util::future::select(Box::pin(dial), Box::pin(deadline))
                        .await
                        .factor_first()
                        .0
                }
                None => dial.await,
            };
            Ok(stream?)
        },
        ConnectionProperties::default(),
    )
    .await
    .map_err(|e| AxiamError::network(format!("failed to connect to AMQP broker: {e}")))?;
    Ok((connection, diagnostics))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// lapin reads a URL without a host as `localhost`, and signs in there as
    /// `guest`.
    #[test]
    fn a_url_without_a_host_is_refused() {
        let secret = uuid::Uuid::new_v4().simple().to_string();
        for url in [
            "amqps://".to_string(),
            "amqps:///v".to_string(),
            "amqps://:5671/v".to_string(),
            "amqps://\t\n/v".to_string(),
            format!("amqps://u:{secret}@/v"),
            format!("amqps://u:{secret}@:5671/v"),
            format!("amqps://?heartbeat={secret}"),
        ] {
            let said = ensure_amqps(&url).expect_err("no host").to_string();
            assert!(said.contains("names no host"), "another refusal");
            assert!(!said.contains(&secret), "the URL is quoted");
        }
        for url in [
            "amqps://broker.test/v",
            "amqps://[::1]:5671",
            "amqps://u:p@h",
        ] {
            ensure_amqps(url).expect("a host is named");
        }
    }

    /// The parser's message quotes what it could not read, and a URL holds the
    /// broker password.
    #[tokio::test]
    async fn an_unreadable_url_is_not_quoted() {
        let secret = uuid::Uuid::new_v4().simple().to_string();
        for url in [
            format!("amqps://u:p@broker.test:5671?auth_mechanism={secret}"),
            format!("amqps://u:p@broker.test:5671?heartbeat={secret}"),
            format!("amqps://u:{secret}@broker.test:port"),
        ] {
            let error = connect_amqps(&url, &AmqpTlsConfig::default())
                .await
                .map(drop)
                .expect_err("not a URL lapin reads");
            let said = format!("{error} {error:?}");
            assert!(said.contains("invalid AMQP url"), "another refusal");
            assert!(!said.contains(&secret), "the URL is quoted");
        }
    }

    #[test]
    fn amqps_is_accepted_case_insensitively() {
        ensure_amqps("amqps://broker.example.com:5671").expect("amqps is the required scheme");
        // An operator who wrote AMQPS:// meant TLS.
        ensure_amqps("AMQPS://broker.example.com:5671").expect("scheme match is case-insensitive");
    }

    #[test]
    fn plaintext_is_refused_including_on_loopback() {
        for url in [
            "amqp://broker.example.com:5672",
            // The loopback carve-out §6 grants REST and gRPC does NOT apply
            // here — §8b rules 1 and 5 are unconditional, and every other SDK
            // that ships an AMQP dialer enforces them without a host exception.
            "amqp://localhost:5672",
            "amqp://127.0.0.1:5672",
        ] {
            let err = ensure_amqps(url).expect_err("plaintext must be refused");
            assert!(
                format!("{err}").contains("amqps://"),
                "the error must name the scheme to use, got: {err}"
            );
        }
    }

    /// The bug this module was written to close: the old guard was
    /// `if let Ok(parsed) = url::Url::parse(..)`, so anything unparseable
    /// skipped the check entirely. An input nobody can parse is the one to
    /// refuse, not the one to wave through.
    #[test]
    fn an_unparseable_url_is_refused_rather_than_waved_through() {
        for url in ["", "   ", "not a url at all", "://broker", "amqps:/broker"] {
            assert!(
                ensure_amqps(url).is_err(),
                "an unparseable url ({url:?}) must fail closed"
            );
        }
    }

    #[test]
    fn an_amqps_prefixed_impostor_is_not_amqps() {
        assert!(ensure_amqps("amqpsomething://broker:5671").is_err());
    }

    /// A broker URL carries the broker password, so a refusal never echoes it.
    #[test]
    fn a_refused_url_is_never_echoed() {
        for url in [
            "amqp://user:hunter2-password@broker.example.com:5672",
            "user:hunter2-password@broker.example.com",
        ] {
            let err = ensure_amqps(url).expect_err("plaintext must be refused");
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("hunter2-password"), "got: {rendered}");
                assert!(!rendered.contains("user:"), "got: {rendered}");
            }
        }
    }

    #[test]
    fn tls_config_debug_never_renders_the_client_key() {
        let config = AmqpTlsConfig {
            client_key_pem: Some(b"private-key-material".to_vec()),
            ..Default::default()
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("112, 114, 105"), "got: {rendered}");
        assert!(rendered.contains("client_key_pem"), "got: {rendered}");
    }

    #[test]
    fn tls_material_is_optional_but_must_be_internally_consistent() {
        assert!(AmqpTlsConfig::default().validate().is_ok());
        assert!(AmqpTlsConfig::default().is_empty());

        let ca_only = AmqpTlsConfig {
            ca_cert_pem: Some("-----BEGIN CERTIFICATE-----".into()),
            ..Default::default()
        };
        ca_only
            .validate()
            .expect("a CA bundle alone is the common private-CA case (rule 2)");
        assert!(!ca_only.is_empty());

        let cert_only = AmqpTlsConfig {
            client_cert_pem: Some(b"cert".to_vec()),
            ..Default::default()
        };
        let err = cert_only
            .validate()
            .expect_err("half a client identity must fail closed");
        assert!(format!("{err}").contains("key"), "got: {err}");

        let key_only = AmqpTlsConfig {
            client_key_pem: Some(b"key".to_vec()),
            ..Default::default()
        };
        assert!(key_only.validate().is_err(), "…and so must the mirror case");
    }

    /// A tripwire on the config surface itself: adding a verification-skip
    /// field would make this fail, which is the point (rule 4).
    #[test]
    fn there_is_no_verification_skip_option() {
        let rendered = format!("{:?}", AmqpTlsConfig::default()).to_ascii_lowercase();
        for forbidden in ["verify", "insecure", "skip", "danger", "plaintext"] {
            assert!(
                !rendered.contains(forbidden),
                "AmqpTlsConfig must not grow a {forbidden:?}-shaped field: a \
                 verification-skip switch travels from a dev compose file into \
                 production and turns TLS into an expensive no-op"
            );
        }
    }

    /// The TLS material must actually reach the connection's rustls
    /// configuration — the gap that made rule 2 unimplementable was precisely
    /// that nothing carried it there.
    #[test]
    fn tls_material_reaches_the_rustls_config() {
        let ca = rcgen::generate_simple_self_signed(vec!["broker.example".into()]).unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["device".into()]).unwrap();
        let cfg = AmqpTlsConfig {
            ca_cert_pem: Some(ca.cert.pem()),
            client_cert_pem: Some(client.cert.pem().into_bytes()),
            client_key_pem: Some(client.signing_key.serialize_pem().into_bytes()),
            ..Default::default()
        };
        let config = cfg
            .rustls_config(&KexDiagnostics::default())
            .expect("a CA bundle and a client identity build a TLS config");
        assert!(config.client_auth_cert_resolver.has_certs());
        assert!(crate::pq::offers_hybrid(config.crypto_provider()));
    }

    #[test]
    fn unusable_tls_material_is_refused_before_dialling() {
        let corrupt = AmqpTlsConfig {
            ca_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nnot-valid-base64-!!!\n-----END CERTIFICATE-----\n"
                    .into(),
            ),
            ..Default::default()
        };
        let err = corrupt
            .rustls_config(&KexDiagnostics::default())
            .expect_err("a malformed CA certificate must fail before dialling");
        assert!(format!("{err}").contains("ca_cert_pem"), "got: {err}");

        let bad_key = AmqpTlsConfig {
            client_cert_pem: Some(
                rcgen::generate_simple_self_signed(vec!["device".into()])
                    .unwrap()
                    .cert
                    .pem()
                    .into_bytes(),
            ),
            client_key_pem: Some(b"key-pem".to_vec()),
            ..Default::default()
        };
        let err = bad_key
            .rustls_config(&KexDiagnostics::default())
            .expect_err("a key that does not parse must fail");
        assert!(
            !format!("{err}").contains("key-pem"),
            "no key material: {err}"
        );
    }
}
#[cfg(test)]
mod debug_tests {
    #[test]
    fn debug_names_prefer_strongest_kex() {
        let shown = format!("{:?}", super::AmqpTlsConfig::default());
        assert!(shown.contains("prefer_strongest_kex: false"), "{shown}");
    }
}
