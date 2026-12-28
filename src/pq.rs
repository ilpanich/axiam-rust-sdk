//! Post-quantum key exchange (contract 1.70, CONTRACT.md §6.2).
//!
//! Every TLS connection this SDK dials itself — the REST client
//! ([`crate::client::AxiamClient`]), the gRPC channel
//! (`grpc::build_channel`) and the AMQP broker connection
//! (`amqp::connect_amqps`, which `consume`, `reactor_serve` and
//! `AuthzRequester::connect` dial through) — offers, in this order,
//! `X25519MLKEM768`, `SecP256r1MLKEM768`, X25519, `SecP384r1MLKEM1024`, P-256
//! and P-384 (§6.2 rules 1 and 7). X25519 stands before `SecP384r1MLKEM1024`
//! so that it gets the second key share: rustls sends one for the first
//! post-quantum group and one for the first group it does not class as one,
//! and it does not class `SecP384r1MLKEM1024` as post-quantum (0.23.49). No group is required: a server that selects
//! none of the hybrids gets a classical handshake and nothing fails.
//!
//! `prefer_strongest_kex` (on
//! [`AxiamClientBuilder`](crate::client::AxiamClientBuilder) and
//! `AmqpTlsConfig`; off by default) puts `SecP384r1MLKEM1024` first (rule 8).
//! It costs a larger first flight, or one more round trip against a server
//! that does not select it. Neither order is a claim of FIPS compliance.
//!
//! # How, without touching process-global TLS state
//!
//! Each transport builds its own rustls `ClientConfig` with
//! `ClientConfig::builder_with_provider`, from a *copy* of the provider that
//! transport would otherwise have used:
//!
//! * the process-default rustls `CryptoProvider`, if the application installed
//!   one — so an application's choice of signer and cipher suites is kept;
//! * otherwise the transport's own default: aws-lc-rs for REST and AMQP,
//!   *ring* for gRPC (so §34.15 (d)'s gRPC posture is unchanged).
//!
//! The copy's key-exchange list is reordered as above. A group the provider
//! lacks — *ring* has no ML-KEM — is taken from aws-lc-rs, which this crate
//! links for exactly that reason; the pure ML-KEM groups are removed.
//! Nothing is installed process-wide: `CryptoProvider::install_default` is
//! never called, and a client, channel or connection the caller built is never
//! modified (rule 3).
//!
//! The one provider left as it is: a provider in FIPS mode that does not list
//! the group. Adding a group would change what that provider was chosen to
//! guarantee, so the transport stays classical and the capability query says
//! so.
//!
//! # TLS 1.3 minimum (contract 1.73, CONTRACT.md §6.3)
//!
//! The same three `ClientConfig`s are built with `with_protocol_versions`
//! listing TLS 1.3 alone, so a peer capped at TLS 1.2 fails the handshake as
//! the transport's ordinary network error. Like the group order, the floor is
//! per transport, never process-wide, and nothing lowers it. JWKS and
//! discovery fetches ride the REST client's `reqwest::Client`, and the §6.1
//! identity is presented on these same configs, so both inherit it. A
//! `reqwest::Client`, tonic `Channel` or lapin `Channel` the caller built and
//! handed in is the caller's, and so is its floor (§6.3 rule 4).
//!
//! # The capability query
//!
//! [`post_quantum_kex_available`] reports, per transport compiled into this
//! build, whether a connection the SDK dials *now* will offer the group. It
//! performs no network I/O; it builds the provider the transport would build
//! and reads its groups. [`crate::client::AxiamClient::post_quantum_kex_available`]
//! reports on that client's own REST transport, which fixed its provider when
//! it was built.
//!
//! # The negotiated group
//!
//! [`KexDiagnostics::negotiated_key_exchange_group`] reads the group the most
//! recent completed TLS 1.3 handshake of a transport negotiated, as its IANA
//! `NamedGroup` name (`"X25519MLKEM768"`, `"x25519"`, …). It is diagnostics,
//! not a secret.

/// The IANA `NamedGroup` name of the hybrid group ML-KEM-768 + X25519 (`0x11EC`).
pub const X25519MLKEM768: &str = "X25519MLKEM768";

/// Per transport, whether a TLS connection this SDK dials offers
/// [`X25519MLKEM768`] in this runtime, as configured (CONTRACT.md §6.2 rule 4).
///
/// A transport not compiled into this build reports `false`, as does one whose
/// answer cannot be established (the browser build, where the browser owns
/// TLS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PostQuantumKexAvailability {
    /// The REST transport ([`crate::client::AxiamClient`]).
    pub rest: bool,
    /// The gRPC channel built by `grpc::build_channel`.
    pub grpc: bool,
    /// The AMQP broker connection opened by `amqp::connect_amqps`.
    pub amqp: bool,
}

/// Whether each TLS transport of this build will offer `X25519MLKEM768`
/// on the next connection it dials (CONTRACT.md §6.2 rule 4).
///
/// Derived from the rustls provider each transport would build now — the
/// process-default provider if the application installed one, else the
/// transport's own — not from a constant. No network I/O.
///
/// A gRPC `Channel` or lapin `Channel` the caller built and handed to the SDK
/// belongs to the caller: the SDK does not modify it, cannot see into it, and
/// this answer does not describe it.
pub fn post_quantum_kex_available() -> PostQuantumKexAvailability {
    PostQuantumKexAvailability {
        #[cfg(all(feature = "rest", not(target_arch = "wasm32")))]
        rest: native::offers_hybrid(&native::aws_lc_transport_provider(false)),
        #[cfg(all(feature = "grpc", not(target_arch = "wasm32")))]
        grpc: native::offers_hybrid(&native::ring_transport_provider(false)),
        #[cfg(all(feature = "amqp", not(target_arch = "wasm32")))]
        amqp: native::offers_hybrid(&native::aws_lc_transport_provider(false)),
        ..PostQuantumKexAvailability::default()
    }
}

/// The key-exchange group a transport's TLS handshakes negotiated, for
/// diagnostics (CONTRACT.md §6.2 rule 5).
///
/// Cheap to clone; every clone observes the same transport. Obtained from
/// [`crate::client::AxiamClient::negotiated_key_exchange_group`] (REST),
/// `grpc::build_channel_with_diagnostics` and
/// `amqp::connect_amqps_with_diagnostics`.
#[derive(Debug, Clone, Default)]
pub struct KexDiagnostics {
    last: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl KexDiagnostics {
    /// The IANA `NamedGroup` name (`"X25519MLKEM768"`, `"x25519"`,
    /// `"secp256r1"`, …) the most recent completed TLS 1.3 handshake on this
    /// transport negotiated.
    ///
    /// `None` until a TLS 1.3 handshake has completed: before the first
    /// connection, or over a plaintext loopback URL. Every transport the SDK
    /// dials refuses TLS 1.2 (CONTRACT.md §6.3).
    pub fn negotiated_key_exchange_group(&self) -> Option<String> {
        self.last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(all(
    any(feature = "rest", feature = "grpc", feature = "amqp"),
    not(target_arch = "wasm32")
))]
pub(crate) use native::*;

#[cfg(all(
    any(feature = "rest", feature = "grpc", feature = "amqp"),
    not(target_arch = "wasm32")
))]
mod native {
    use std::sync::Arc;

    use rustls::NamedGroup;
    use rustls::client::{
        ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12ClientSessionValue,
        Tls13ClientSessionValue,
    };
    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::crypto::{CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::ServerName;

    use super::KexDiagnostics;

    /// The protocol versions every `ClientConfig` this SDK builds offers:
    /// TLS 1.3 only (CONTRACT.md §6.3 rule 1). Set per transport with
    /// `with_protocol_versions`, never process-wide (rule 2), and no API
    /// lowers it (rule 3): a peer capped at TLS 1.2 fails the handshake with
    /// rustls's `PeerIncompatible(Tls12NotOffered…)` / protocol-version alert.
    pub(crate) const TLS_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13];

    /// The IANA name of a TLS `NamedGroup`, as CONTRACT.md §6.2 rule 5 spells
    /// it; an unregistered code point reads as its hex value.
    pub(crate) fn group_name(group: NamedGroup) -> String {
        let name = match u16::from(group) {
            0x0017 => "secp256r1",
            0x0018 => "secp384r1",
            0x0019 => "secp521r1",
            0x001d => "x25519",
            0x001e => "x448",
            0x0100 => "ffdhe2048",
            0x0101 => "ffdhe3072",
            0x0102 => "ffdhe4096",
            0x0103 => "ffdhe6144",
            0x0104 => "ffdhe8192",
            0x0200 => "MLKEM512",
            0x0201 => "MLKEM768",
            0x0202 => "MLKEM1024",
            0x11eb => "SecP256r1MLKEM768",
            0x11ec => super::X25519MLKEM768,
            0x11ed => "SecP384r1MLKEM1024",
            other => return format!("0x{other:04x}"),
        };
        name.to_string()
    }

    /// The groups this SDK names, in the order of CONTRACT.md §6.2 rule 7.
    const DEFAULT_ORDER: [NamedGroup; 6] = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];

    /// The same under `prefer_strongest_kex` (rule 8).
    const STRONGEST_ORDER: [NamedGroup; 6] = [
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];

    /// The groups added from aws-lc-rs when a provider lacks them. P-384 is
    /// only kept where the provider already has it.
    const ADDED: [&dyn SupportedKxGroup; 5] = [
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];

    /// `provider` with its key-exchange groups in this SDK's order: the groups
    /// of rule 7 (or rule 8) first, added from aws-lc-rs where it lacks them
    /// (*ring* has no ML-KEM), then whatever else it offered, less the pure
    /// ML-KEM groups. In the default order rustls sends key shares for
    /// `X25519MLKEM768` and X25519 only, so the further hybrids cost a
    /// `ClientHello` nothing but their code points.
    ///
    /// A FIPS-mode provider that lacks `X25519MLKEM768` is returned unchanged,
    /// and no group is added to one that has it.
    pub(crate) fn with_kex_preference(
        mut provider: CryptoProvider,
        prefer_strongest: bool,
    ) -> CryptoProvider {
        let hybrid = NamedGroup::X25519MLKEM768;
        let fips = provider.fips();
        if fips && !provider.kx_groups.iter().any(|g| g.name() == hybrid) {
            return provider;
        }
        let order = if prefer_strongest {
            STRONGEST_ORDER
        } else {
            DEFAULT_ORDER
        };
        let mut rest = std::mem::take(&mut provider.kx_groups);
        for name in order {
            match rest.iter().position(|g| g.name() == name) {
                Some(index) => provider.kx_groups.push(rest.remove(index)),
                None if !fips => provider
                    .kx_groups
                    .extend(ADDED.iter().copied().find(|g| g.name() == name)),
                None => {}
            }
        }
        rest.retain(|g| {
            !matches!(
                g.name(),
                NamedGroup::MLKEM512 | NamedGroup::MLKEM768 | NamedGroup::MLKEM1024
            )
        });
        provider.kx_groups.extend(rest);
        provider
    }

    /// Whether `provider` offers `X25519MLKEM768` for TLS 1.3 — what the
    /// capability query reports. After [`with_kex_preference`] it is first,
    /// or second under `prefer_strongest_kex`.
    pub(crate) fn offers_hybrid(provider: &CryptoProvider) -> bool {
        provider.kx_groups.iter().any(|group| {
            group.name() == NamedGroup::X25519MLKEM768
                && group.usable_for_version(rustls::ProtocolVersion::TLSv1_3)
        })
    }

    /// The process-default provider if the application installed one (read,
    /// never installed), else `fallback`. Always a copy.
    fn base_provider(fallback: fn() -> CryptoProvider) -> CryptoProvider {
        CryptoProvider::get_default()
            .map(|installed| CryptoProvider::clone(installed))
            .unwrap_or_else(fallback)
    }

    /// The provider for a REST or AMQP connection: what reqwest and lapin's
    /// TLS stack would have chosen (the process default, else aws-lc-rs),
    /// with this SDK's key-exchange preference.
    #[cfg(any(feature = "rest", feature = "amqp"))]
    pub(crate) fn aws_lc_transport_provider(prefer_strongest: bool) -> Arc<CryptoProvider> {
        Arc::new(with_kex_preference(
            base_provider(rustls::crypto::aws_lc_rs::default_provider),
            prefer_strongest,
        ))
    }

    /// The provider for a gRPC connection: what tonic would have chosen (the
    /// process default, else *ring*), with this SDK's preference. Signing
    /// stays with that provider, so a P-521 client key is still refused by
    /// ring as §34.15 (d) describes.
    #[cfg(feature = "grpc")]
    pub(crate) fn ring_transport_provider(prefer_strongest: bool) -> Arc<CryptoProvider> {
        // rustls deprecates ring's provider because it has "no support for
        // post-quantum algorithms" — which is the gap `with_kex_preference`
        // fills. It stays the base here only so gRPC signs and encrypts as
        // tonic's own TLS did.
        #[allow(deprecated)]
        let ring = rustls::crypto::ring::default_provider;
        Arc::new(with_kex_preference(base_provider(ring), prefer_strongest))
    }

    impl KexDiagnostics {
        /// A session store for a transport's `ClientConfig` that records the
        /// group of each completed TLS 1.3 handshake into `self`.
        pub(crate) fn resumption(&self) -> Resumption {
            Resumption::store(Arc::new(RecordingSessionStore {
                // rustls's own default: an in-memory cache of 256 server names.
                inner: ClientSessionMemoryCache::new(256),
                diagnostics: self.clone(),
            }))
        }
    }

    /// rustls's in-memory session cache, plus a record of the group each
    /// handshake negotiated. rustls calls `set_kx_hint` once a TLS 1.3
    /// handshake has verified the server and completed, with the group that
    /// handshake used; nothing else changes.
    #[derive(Debug)]
    struct RecordingSessionStore {
        inner: ClientSessionMemoryCache,
        diagnostics: KexDiagnostics,
    }

    impl ClientSessionStore for RecordingSessionStore {
        fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
            *self
                .diagnostics
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(group_name(group));
            self.inner.set_kx_hint(server_name, group);
        }

        fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
            self.inner.kx_hint(server_name)
        }

        fn set_tls12_session(
            &self,
            server_name: ServerName<'static>,
            value: Tls12ClientSessionValue,
        ) {
            self.inner.set_tls12_session(server_name, value);
        }

        fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            self.inner.tls12_session(server_name)
        }

        fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
            self.inner.remove_tls12_session(server_name);
        }

        fn insert_tls13_ticket(
            &self,
            server_name: ServerName<'static>,
            value: Tls13ClientSessionValue,
        ) {
            self.inner.insert_tls13_ticket(server_name, value);
        }

        fn take_tls13_ticket(
            &self,
            server_name: &ServerName<'static>,
        ) -> Option<Tls13ClientSessionValue> {
            self.inner.take_tls13_ticket(server_name)
        }
    }

    /// Parse every certificate in a PEM bundle. Text outside `CERTIFICATE`
    /// blocks is skipped; an armored block whose body does not decode is an
    /// error.
    pub(crate) fn pem_certificates(
        pem: &[u8],
    ) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
        use rustls::pki_types::pem::PemObject as _;
        rustls::pki_types::CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid certificate PEM: {e}"))
    }

    /// Parse the first private key (PKCS#8, PKCS#1 or SEC1) in a PEM buffer.
    /// The error never carries key material.
    pub(crate) fn pem_private_key(
        pem: &[u8],
    ) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
        use rustls::pki_types::pem::PemObject as _;
        rustls::pki_types::PrivateKeyDer::from_pem_slice(pem)
            .map_err(|_| "no PKCS#8, PKCS#1 or SEC1 private key found in the key PEM".to_string())
    }

    /// The platform verifier (the system trust store) with `extra_roots`
    /// added — what reqwest's and lapin's rustls backends build. Never a
    /// relaxed verifier (§6).
    #[cfg(any(feature = "rest", feature = "amqp"))]
    pub(crate) fn platform_verifier(
        extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<rustls_platform_verifier::Verifier, String> {
        if extra_roots.is_empty() {
            return rustls_platform_verifier::Verifier::new(provider).map_err(|e| e.to_string());
        }
        #[cfg(any(all(unix, not(target_os = "android")), target_os = "windows"))]
        {
            rustls_platform_verifier::Verifier::new_with_extra_roots(extra_roots, provider)
                .map_err(|e| e.to_string())
        }
        #[cfg(not(any(all(unix, not(target_os = "android")), target_os = "windows")))]
        {
            let _ = provider;
            Err("the platform verifier cannot add a custom CA on this platform".to_string())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn names(provider: &CryptoProvider) -> Vec<String> {
            provider
                .kx_groups
                .iter()
                .map(|g| group_name(g.name()))
                .collect()
        }

        #[test]
        fn aws_lc_rs_gets_the_hybrid_first_and_keeps_its_fallbacks() {
            let provider =
                with_kex_preference(rustls::crypto::aws_lc_rs::default_provider(), false);
            let names = names(&provider);
            assert_eq!(names[0], "X25519MLKEM768", "{names:?}");
            assert!(names.contains(&"x25519".to_string()), "{names:?}");
            assert!(names.contains(&"secp256r1".to_string()), "{names:?}");
            assert_eq!(
                names.iter().filter(|n| *n == "X25519MLKEM768").count(),
                1,
                "the hybrid group is listed once: {names:?}"
            );
            assert!(offers_hybrid(&provider));
        }

        /// ring has no ML-KEM: the hybrid group is borrowed from aws-lc-rs,
        /// and everything ring signs and encrypts with stays ring's.
        #[cfg(feature = "grpc")]
        #[test]
        fn ring_gets_the_hybrid_from_aws_lc_rs() {
            #[allow(deprecated)]
            let ring = rustls::crypto::ring::default_provider();
            assert!(!offers_hybrid(&ring), "ring alone has no ML-KEM");
            let provider = with_kex_preference(ring.clone(), false);
            let names = names(&provider);
            assert_eq!(names[0], "X25519MLKEM768", "{names:?}");
            assert!(names.contains(&"x25519".to_string()), "{names:?}");
            assert!(names.contains(&"secp256r1".to_string()), "{names:?}");
            assert_eq!(provider.cipher_suites.len(), ring.cipher_suites.len());
            assert!(offers_hybrid(&provider));
        }

        #[test]
        fn a_provider_listing_the_hybrid_late_gets_it_moved_first() {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![kx_group::X25519, kx_group::X25519MLKEM768];
            provider.kx_groups.push(kx_group::MLKEM768);
            let provider = with_kex_preference(provider, false);
            assert_eq!(
                names(&provider),
                vec![
                    "X25519MLKEM768",
                    "SecP256r1MLKEM768",
                    "x25519",
                    "SecP384r1MLKEM1024",
                    "secp256r1"
                ]
            );
        }

        #[test]
        fn a_classical_only_provider_is_reported_as_such() {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![kx_group::X25519];
            assert!(!offers_hybrid(&provider));
        }

        #[test]
        fn group_names_follow_iana() {
            assert_eq!(group_name(NamedGroup::X25519MLKEM768), "X25519MLKEM768");
            assert_eq!(group_name(NamedGroup::X25519), "x25519");
            assert_eq!(group_name(NamedGroup::secp256r1), "secp256r1");
            assert_eq!(group_name(NamedGroup::from(0x1234)), "0x1234");
        }

        /// The query reads the process-default provider; it never installs
        /// one.
        #[test]
        fn the_query_installs_nothing() {
            let before = CryptoProvider::get_default().is_some();
            let _ = super::super::post_quantum_kex_available();
            assert_eq!(CryptoProvider::get_default().is_some(), before);
        }
    }
}
