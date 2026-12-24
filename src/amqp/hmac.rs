//! HMAC-SHA256 sign/verify for AMQP message payloads (CONTRACT.md §8).
//!
//! **Mirror, never import.** This module reproduces the algorithm in
//! `crates/axiam-amqp/src/messages.rs:35-50` byte-for-byte using only
//! external crates (`hmac`, `sha2`, `hex`) so that the SDK's HMAC output is
//! wire-compatible with the AXIAM server for the same key + canonical JSON
//! payload bytes. This crate does NOT depend on the `axiam-amqp` crate.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::AxiamError;

type HmacSha256 = Hmac<Sha256>;

/// Compute HMAC-SHA256 of the JSON-serialized message payload.
///
/// The `hmac_signature` field must be set to `None` (or omitted) before
/// serializing `payload_json` — otherwise the signature is computed over a
/// message that includes a placeholder signature, making verification
/// impossible. This matches the server's `sign_payload` doc comment
/// (`crates/axiam-amqp/src/messages.rs:31-34`).
///
/// This is the raw primitive: it signs whatever bytes it is given. To sign an
/// audit event use [`AuditEventMessage::sign`](crate::amqp::messages::AuditEventMessage::sign),
/// which refuses a reserved action first (CONTRACT.md §8) and clears the
/// signature field before serializing.
pub fn sign_payload(key: &[u8], payload_json: &[u8]) -> Result<String, AxiamError> {
    let mut mac = keyed(key)?;
    mac.update(payload_json);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify an HMAC-SHA256 signature over the canonical payload bytes.
///
/// Returns `true` if the signature matches. Uses constant-time comparison
/// internally (via the `hmac` crate's `verify_slice`).
pub fn verify_payload(
    key: &[u8],
    payload_json: &[u8],
    signature_hex: &str,
) -> Result<bool, AxiamError> {
    let mut mac = keyed(key)?;
    mac.update(payload_json);
    let expected = hex::decode(signature_hex).unwrap_or_default();
    Ok(mac.verify_slice(&expected).is_ok())
}

/// CONTRACT.md §8 rule 1: HMAC accepts a key of zero bytes, so an unconfigured
/// key would accept whatever anybody signs with it. Refuse it.
pub(crate) fn require_key(key: &[u8]) -> Result<(), AxiamError> {
    if key.is_empty() {
        return Err(crate::management::error::local_refusal(
            "amqp",
            "signing_key",
            "the signing key is empty",
        ));
    }
    Ok(())
}

fn keyed(key: &[u8]) -> Result<HmacSha256, AxiamError> {
    require_key(key)?;
    Ok(<HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length"))
}
