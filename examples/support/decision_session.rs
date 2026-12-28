//! The session a resource server asks AXIAM for decisions with.
//!
//! A route guard asks about the **request's** user (`subject_id`), but the
//! call is made by the application, so the application has to be signed in,
//! as an account of its own whose role grants `authz:check_as`. A client that
//! never signed in is refused, and every guarded request fails closed.

use std::time::Duration;

use axiam_sdk::client::AxiamClient;
use uuid::Uuid;

/// Sign in from `AXIAM_ORG_SLUG`, `AXIAM_SERVICE_EMAIL` and
/// `AXIAM_SERVICE_PASSWORD`, and keep the session alive.
pub async fn sign_in(
    base_url: &str,
    tenant_id: Uuid,
) -> Result<AxiamClient, Box<dyn std::error::Error>> {
    let mut builder = AxiamClient::builder()
        .base_url(base_url)?
        .tenant_id(tenant_id)
        .org_slug(env("AXIAM_ORG_SLUG")?);
    // The OAuth2 client of a resource server that also mints a PAT.
    if let (Ok(id), Ok(secret)) = (env("AXIAM_OIDC_CLIENT_ID"), env("AXIAM_OIDC_CLIENT_SECRET")) {
        builder = builder.oidc_client_id(id).oidc_client_secret(secret);
    }
    let client = builder.build()?;
    let login = client
        .login(
            &env("AXIAM_SERVICE_EMAIL")?,
            &env("AXIAM_SERVICE_PASSWORD")?,
        )
        .await?;
    if login.mfa_required || login.mfa_setup_required {
        return Err("the application's own account must not require MFA".into());
    }

    // The access token is short-lived (15 minutes) and a REST check does not
    // refresh it on its own.
    let session = client.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10 * 60)).await;
            if let Err(error) = session.refresh().await {
                eprintln!("could not refresh the application's session: {error}");
            }
        }
    });
    Ok(client)
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set"))
}
