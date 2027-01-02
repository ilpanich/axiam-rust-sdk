//! Transport-URL security guard (X-2): reject plaintext (non-TLS) endpoint
//! URLs at construction time.
//!
//! The HTTP transports (REST over HTTPS, gRPC over HTTPS) must run over TLS —
//! CONTRACT.md §6 mandates TLS 1.3 for all external communication and the SDK
//! forwards tenant identifiers / CSRF tokens / bearer cookies that must never
//! traverse a cleartext link. A plaintext `http://` base URL is therefore
//! refused up front rather than silently accepted.
//!
//! The single, deliberate exception is `http` on a loopback host (`localhost`,
//! `127.0.0.0/8`, `[::1]`) for local development. There is no flag that accepts
//! another `http` address (contract 1.77).
//!
//! # AMQP does not come through here
//!
//! [`crate::amqp::transport::ensure_amqps`] owns the broker URL, and it is
//! **stricter**: §8b rules 1 and 5 carry no loopback carve-out.

use crate::AxiamError;

/// Returns `true` if `host` is a loopback / localhost literal — the sole
/// allowed exception to the plaintext-transport ban.
#[cfg_attr(not(any(feature = "rest", feature = "grpc")), allow(dead_code))]
pub(crate) fn is_loopback_host(host: &str) -> bool {
    // `url` reports an IPv6 host with its brackets.
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Refuse a URL that is neither `https` nor `http` on a loopback host. `label`
/// names the option or the discovery member.
#[cfg_attr(not(any(feature = "rest", feature = "grpc")), allow(dead_code))]
pub(crate) fn ensure_https(label: &str, url: &url::Url) -> Result<(), AxiamError> {
    let loopback = url.host_str().is_some_and(is_loopback_host);
    if url.scheme() == "https" && url.host_str().is_some() || url.scheme() == "http" && loopback {
        return Ok(());
    }
    Err(AxiamError::network(format!(
        "{label} must use the encrypted `https://` scheme (got `{}://`); the only exception \
         is `http://` on a loopback host (localhost, 127.0.0.0/8, [::1]) (CONTRACT.md §6)",
        url.scheme()
    )))
}

/// Parse an address the SDK is going to send requests to, and apply
/// [`ensure_https`]. One that does not parse, or names no host, is refused.
#[cfg_attr(not(any(feature = "rest", feature = "grpc")), allow(dead_code))]
pub(crate) fn secure_url(label: &str, raw: &str) -> Result<url::Url, AxiamError> {
    let url =
        url::Url::parse(raw).map_err(|e| AxiamError::network(format!("invalid {label}: {e}")))?;
    // `url` reads "https:///base" and "https:host" as naming a host.
    let named = raw
        .trim()
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.is_empty() && !rest.starts_with(['/', '\\']));
    if !named {
        return Err(AxiamError::network(format!("invalid {label}: no host")));
    }
    ensure_https(label, &url)?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_is_accepted() {
        assert!(secure_url("base_url", "HTTPS://example.com").is_ok());
    }

    #[test]
    fn plaintext_routable_host_is_rejected() {
        let err = secure_url("base_url", "http://example.com")
            .expect_err("plaintext http against a routable host must be rejected")
            .to_string();
        assert!(err.contains("https"));
        assert!(err.contains("base_url"));
    }

    #[test]
    fn plaintext_loopback_is_allowed() {
        for host in ["localhost", "127.0.0.1", "127.9.9.9", "[::1]", "LOCALHOST"] {
            assert!(
                secure_url("base_url", &format!("http://{host}")).is_ok(),
                "loopback host {host} must be allowed over plaintext for dev"
            );
        }
    }

    #[test]
    fn the_loopback_exception_is_for_http_alone() {
        assert!(secure_url("url", "ftp://localhost").is_err());
        assert!(secure_url("url", "ws://localhost").is_err());
    }
}
