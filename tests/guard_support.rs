//! A mock JWKS and a signer for the contract 1.75 guard tests.

// Each test binary uses a different subset.
#![allow(dead_code)]

use axiam_sdk::token::JwksVerifier;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const TENANT: &str = "3f6b1c8e-0000-4000-8000-0000000000a1";
pub const KID: &str = "c175-kid";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// An Ed25519 key drawn at random for one test: no key literal.
pub struct Key {
    seed: [u8; 32],
}

impl Key {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self { seed }
    }

    /// The JWK, without an `alg` member.
    pub fn bare_jwk(&self) -> Value {
        let public = ed25519_dalek::SigningKey::from_bytes(&self.seed).verifying_key();
        json!({"kty": "OKP", "crv": "Ed25519", "kid": KID,
               "x": URL_SAFE_NO_PAD.encode(public.to_bytes())})
    }

    pub fn jwk(&self) -> Value {
        let mut jwk = self.bare_jwk();
        jwk["alg"] = json!("EdDSA");
        jwk
    }

    /// Sign the raw `claims`, so a test controls every member's JSON type.
    pub fn sign(&self, claims: &Value) -> String {
        self.sign_with_header(
            &json!({"alg": "EdDSA", "typ": "at+jwt", "kid": KID}),
            claims,
        )
    }

    pub fn sign_with_header(&self, header: &Value, claims: &Value) -> String {
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&self.seed);
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = jsonwebtoken::crypto::sign(
            input.as_bytes(),
            &EncodingKey::from_ed_der(&der),
            Algorithm::EdDSA,
        )
        .unwrap();
        format!("{input}.{signature}")
    }
}

/// The claims of an ordinary user access token for [`TENANT`].
pub fn claims() -> Value {
    json!({
        "sub": Uuid::new_v4().to_string(),
        "tenant_id": TENANT,
        "org_id": Uuid::new_v4().to_string(),
        "iss": "https://iam.example.com",
        "aud": "axiam:user",
        "iat": now(),
        "exp": now() + 300,
    })
}

pub fn with(mut claims: Value, member: &str, value: Value) -> Value {
    claims[member] = value;
    claims
}

/// Serve `keys` as the JWKS and return a verifier expecting [`TENANT`] only.
pub async fn verifier(keys: Vec<Value>) -> (MockServer, JwksVerifier) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": keys })))
        .mount(&server)
        .await;
    let url = url::Url::parse(&server.uri()).unwrap();
    let verifier = JwksVerifier::new(reqwest::Client::new(), &url)
        .unwrap()
        .expect_tenant_id(TENANT.parse().unwrap());
    (server, verifier)
}
