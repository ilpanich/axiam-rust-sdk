//! Actix-Web route guards: the `AxiamUser` `FromRequest` extractor (§10) plus
//! the declarative authorization attribute macros (§11).
//!
//! Demonstrates, in one app:
//!
//! - building a [`axiam_sdk::token::GuardVerifier`] with `into_guard()`, which
//!   refuses a verifier with no expected audience, and registering it and a
//!   signed-in [`axiam_sdk::client::AxiamClient`] as `app_data`;
//! - [`axiam_sdk::middleware::AxiamUser`] as a plain handler parameter (§10):
//!   the extractor reads the session from the `axiam_access` cookie (falling
//!   back to `Authorization: Bearer`), verifies it locally against the cached
//!   JWKS (no AXIAM-server round-trip), and injects
//!   `{ user_id, tenant_id, roles }` — 401/403 automatically on failure;
//! - `#[require_auth]` (§11): require an authenticated identity;
//! - `#[require_access(action = "read", resource_param = "id")]` (§11):
//!   additionally require the authenticated caller to pass an AXIAM
//!   authorization check for `read` on the `{id}` path resource — the check is
//!   issued with `subject_id = <the request user's id>`, and maps deny → 403,
//!   bad/absent UUID → 400, authz transport failure → 503 (fail closed);
//! - `#[require_role("admin")]` (§11): a local, no-round-trip role check.
//!
//! UMA permission tokens (RPT) are refused; see `uma_resource_server.rs` for
//! the opt-in.
//!
//! This example is illustrative/compilable — it starts a real Actix-Web server
//! bound to `AXIAM_LISTEN_ADDR` (default `127.0.0.1:8080`) and does not require
//! a live AXIAM server to `cargo build --example actix_route_guard --features
//! actix,macros`. Serving real traffic requires `AXIAM_TENANT_ID`,
//! `AXIAM_ORG_SLUG` and the application's own `AXIAM_SERVICE_EMAIL` and
//! `AXIAM_SERVICE_PASSWORD` (see `support/decision_session.rs`), and a
//! reachable `AXIAM_BASE_URL`.
//!
//! Run: `cargo run --example actix_route_guard --features actix,macros`

#[path = "support/decision_session.rs"]
mod decision_session;

use actix_web::{App, HttpServer, web};
use axiam_sdk::middleware::AxiamUser;
use axiam_sdk::token::JwksVerifier;
use axiam_sdk::{require_access, require_auth, require_role};

/// §10: a route guarded only by the `AxiamUser` extractor — Actix rejects the
/// request with 401/403 automatically if extraction fails.
async fn protected_resource(user: AxiamUser) -> String {
    format!(
        "Hello, user {} (tenant {}) — roles: {:?}",
        user.user_id, user.tenant_id, user.roles
    )
}

/// §11 `require_auth`: identical guarantee to `protected_resource`, expressed
/// declaratively. The handler needs no `AxiamUser` parameter of its own.
#[require_auth]
async fn whoami() -> &'static str {
    "you are authenticated"
}

/// §11 `require_access`: requires the authenticated caller to pass a `read`
/// check on the resource named by the `{id}` path parameter. The handler may
/// still declare its own `AxiamUser` to use the identity in its body — the
/// macro injects an independent extractor for the guard.
#[require_access(action = "read", resource_param = "id")]
async fn get_document(user: AxiamUser) -> String {
    format!("user {} is authorized to read this document", user.user_id)
}

/// §11 `require_role`: a local check against the verified token's `roles`
/// claim (no server round-trip), which the server emits only when the client
/// requested the `roles` scope; it fails closed without it. Never derived from
/// `scope` (use `require_scope` for that). Not a substitute for a
/// resource-level `require_access` check.
#[require_role("admin")]
async fn admin_panel() -> &'static str {
    "welcome to the admin panel"
}

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_url =
        std::env::var("AXIAM_BASE_URL").unwrap_or_else(|_| "https://localhost:8443".to_string());
    let listen_addr =
        std::env::var("AXIAM_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());

    let base_url_parsed = url::Url::parse(&base_url)?;
    // CONTRACT.md §10.1 rule 4: a route guard MUST know which tenant it is
    // guarding. `/oauth2/jwks` is organization-wide, so a valid signature
    // proves only "some tenant in this org". Rule 6: it MUST also state its
    // audience — `axiam:user` for a service that serves people, `axiam:m2m`
    // for one that serves machines. `into_guard` refuses a verifier without.
    let tenant_id: uuid::Uuid = std::env::var("AXIAM_TENANT_ID")
        .map_err(|_| "AXIAM_TENANT_ID is required: the §10 guard asserts it on every token")?
        .parse()?;
    let guard_verifier = JwksVerifier::new(reqwest::Client::new(), &base_url_parsed)?
        .expect_tenant_id(tenant_id)
        .expect_audience("axiam:user")
        .into_guard()?;

    // The `AxiamClient` the `#[require_access]` guard asks with: the
    // application's own session. The guard sends the request user's id as
    // `subject_id`, so the decision is about the end user (§11.2).
    let client = decision_session::sign_in(&base_url, tenant_id).await?;

    // `web::Data<T>` is `Arc`-backed: build each once here, then `.clone()` the
    // cheap handles into every worker's factory closure below.
    let jwks_data = web::Data::new(guard_verifier);
    let client_data = web::Data::new(client);

    println!("Listening on http://{listen_addr}");
    println!("  GET /protected          requires an AXIAM session (§10 extractor)");
    println!("  GET /whoami             requires an AXIAM session (#[require_auth])");
    println!("  GET /documents/{{id}}     requires `read` on {{id}} (#[require_access])");
    println!("  GET /admin              requires the `admin` role (#[require_role])");

    HttpServer::new(move || {
        App::new()
            .app_data(jwks_data.clone())
            .app_data(client_data.clone())
            .route("/protected", web::get().to(protected_resource))
            .route("/whoami", web::get().to(whoami))
            .route("/documents/{id}", web::get().to(get_document))
            .route("/admin", web::get().to(admin_panel))
    })
    .bind(&listen_addr)?
    .run()
    .await?;
    Ok(())
}
