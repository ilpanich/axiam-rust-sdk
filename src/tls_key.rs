//! Which curve a §6.1 client key is on (contract 1.71, CONTRACT.md §34.15 (d)).
//!
//! rustls's *ring* provider has no P-521 signer. When the provider a transport
//! signs with is ring — tonic's default, or reqwest's when an application
//! installed ring as the process default — a P-521 client identity fails while
//! the transport is built, and rustls's error does not say why. The transports
//! use this to name the curve in that error. Nothing here changes TLS state.

/// Whether a PEM private key (PKCS#8 `PRIVATE KEY` or SEC1 `EC PRIVATE KEY`)
/// is an ECDSA key on P-521 (secp521r1), for the §34.15 (d) error that
/// names the curve when a TLS stack cannot sign with it.
///
/// Reads only the key's algorithm parameters: in PKCS#8 the
/// `AlgorithmIdentifier` is `id-ecPublicKey` immediately followed by the
/// curve OID, and in SEC1 the curve OID is the `[0]` parameters member. Never
/// logs or returns key material.
pub(crate) fn client_key_is_p521(key_pem: &[u8]) -> bool {
    use base64::Engine as _;

    // OID 1.2.840.10045.2.1 (id-ecPublicKey) then OID 1.3.132.0.35 (secp521r1).
    const PKCS8_EC_P521: &[u8] = &[
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00,
        0x23,
    ];
    // `[0] { OID 1.3.132.0.35 }`, SEC1's `parameters`.
    const SEC1_P521: &[u8] = &[0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];

    let Ok(text) = std::str::from_utf8(key_pem) else {
        return false;
    };
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let needle = match line {
            "-----BEGIN PRIVATE KEY-----" => PKCS8_EC_P521,
            "-----BEGIN EC PRIVATE KEY-----" => SEC1_P521,
            _ => continue,
        };
        let body: String = lines
            .by_ref()
            .take_while(|l| !l.starts_with("-----END"))
            .collect();
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body) else {
            continue;
        };
        if der.windows(needle.len()).any(|w| w == needle) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::client_key_is_p521;

    fn pkcs8(alg: &'static rcgen::SignatureAlgorithm) -> String {
        rcgen::KeyPair::generate_for(alg).unwrap().serialize_pem()
    }

    #[test]
    fn names_p521_and_only_p521() {
        assert!(client_key_is_p521(
            pkcs8(&rcgen::PKCS_ECDSA_P521_SHA512).as_bytes()
        ));
        assert!(!client_key_is_p521(
            pkcs8(&rcgen::PKCS_ECDSA_P384_SHA384).as_bytes()
        ));
        assert!(!client_key_is_p521(
            pkcs8(&rcgen::PKCS_ECDSA_P256_SHA256).as_bytes()
        ));
        assert!(!client_key_is_p521(pkcs8(&rcgen::PKCS_ED25519).as_bytes()));
        assert!(!client_key_is_p521(b"not a key"));
    }
}
