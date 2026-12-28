//! gRPC authorization checks: `check_access` / `batch_check` over the shared
//! lazily-connected `tonic::Channel` (CONTRACT.md §1, §5, §9).
//!
//! `AuthzGrpcClient::from_client` puts the gRPC client on the session of an
//! `AxiamClient`: one sign-in, one token, one single-flight refresh (§9) for
//! both transports, and `logout` ends both. A `grpc`-only build, with no
//! `AxiamClient`, uses `AuthzGrpcClient::new` with its own `TokenManager` and
//! refresh closure instead.
//!
//! This example is illustrative/compilable — it reads connection details
//! from environment variables and does not require a live AXIAM server to
//! `cargo build --example grpc_check_access --features "rest grpc"`.
//!
//! `AXIAM_PASSWORD` and `AXIAM_TENANT_ID` (the tenant's UUID, which the token
//! verifier asserts) are required; the example exits with an error when one is
//! unset.
//!
//! Run: `cargo run --example grpc_check_access --features "rest grpc"`

use axiam_sdk::client::AxiamClient;
use axiam_sdk::grpc::{AuthzGrpcClient, CheckAccessRequest, UserInfoGrpcClient, build_channel};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_url =
        std::env::var("AXIAM_BASE_URL").unwrap_or_else(|_| "https://localhost:8443".to_string());
    let grpc_url =
        std::env::var("AXIAM_GRPC_URL").unwrap_or_else(|_| "https://localhost:9443".to_string());
    let tenant_id: Uuid = std::env::var("AXIAM_TENANT_ID")
        .map_err(|_| "AXIAM_TENANT_ID must be set")?
        .parse()?;
    // CONTRACT.md §5.1: a password sign-in names the organization.
    let org_slug = std::env::var("AXIAM_ORG_SLUG").unwrap_or_else(|_| "acme".to_string());
    let email = std::env::var("AXIAM_EMAIL").unwrap_or_else(|_| "user@example.com".to_string());
    let password = std::env::var("AXIAM_PASSWORD").map_err(|_| "AXIAM_PASSWORD must be set")?;

    let client = AxiamClient::builder()
        .base_url(&base_url)?
        .tenant_id(tenant_id)
        .org_slug(&org_slug)
        .build()?;
    let login = client.login(&email, &password).await?;
    if login.mfa_required {
        eprintln!("MFA is required for this account — see examples/login_mfa.rs first.");
        return Ok(());
    }

    // §6: strict TLS is always on; `connect_lazy` performs no network I/O —
    // the actual TCP+TLS handshake happens on the first RPC.
    let channel = build_channel(&grpc_url, &client.grpc_channel_config())?;

    // On UNAUTHENTICATED the client's own refresh runs, once for REST and
    // gRPC together.
    let grpc_client = AuthzGrpcClient::from_client(channel.clone(), &client, tenant_id);

    let resource_id = std::env::var("AXIAM_RESOURCE_ID")
        .ok()
        .and_then(|s| Uuid::parse_str(&s).ok())
        .unwrap_or_else(Uuid::new_v4);
    // Ask about the signed-in user unless told otherwise; asking about another
    // subject needs `authz:check_as`.
    let subject_id = match std::env::var("AXIAM_SUBJECT_ID") {
        Ok(id) => Uuid::parse_str(&id)?,
        Err(_) => {
            // The same session answers who is signed in.
            let who = UserInfoGrpcClient::from_client(channel.clone(), &client, tenant_id);
            Uuid::parse_str(&who.get_user_info().await?.sub)?
        }
    };

    // CheckAccess (CONTRACT.md §1).
    let decision = grpc_client
        .check_access(CheckAccessRequest {
            tenant_id,
            subject_id,
            action: "resource:read".to_string(),
            resource_id,
            scope: None,
        })
        .await?;
    println!(
        "gRPC CheckAccess -> allowed: {}, reason: {:?}",
        decision.allowed, decision.reason
    );

    // BatchCheckAccess — results preserve input order (CONTRACT.md §1).
    let batch = vec![
        CheckAccessRequest {
            tenant_id,
            subject_id,
            action: "resource:read".to_string(),
            resource_id,
            scope: None,
        },
        CheckAccessRequest {
            tenant_id,
            subject_id,
            action: "resource:delete".to_string(),
            resource_id,
            scope: Some("admin".to_string()),
        },
    ];
    let results = grpc_client.batch_check(batch).await?;
    for (i, decision) in results.iter().enumerate() {
        println!(
            "gRPC BatchCheckAccess[{i}] -> allowed: {}",
            decision.allowed
        );
    }

    Ok(())
}
