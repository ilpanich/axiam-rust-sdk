//! Linking a sign-in provider to an existing account — CONTRACT.md §38
//! (contract 1.74), the browser operations of row 1.
//!
//! These four operations act on the account of the person who is **signed in**.
//! They are not §27 management operations (the registry excludes them, §27.0)
//! and sit on the client beside the §25 account-lifecycle operations. The
//! administrator's invitation (row 2) is `users.invite_provider_link` in the
//! management layer.
//!
//! # What the SDK does not do (rules 9–13)
//!
//! * It does not run the browser leg. [`AxiamClient::start_provider_link`]
//!   returns `authorize_url` and `state`; the application sends the browser
//!   there and, at its `redirect_uri`, passes the returned `state` and `code`
//!   to [`AxiamClient::complete_provider_link`]. No URL is opened, no redirect
//!   followed, no PKCE or nonce generated (the server holds them), and
//!   `redirect_uri` is passed verbatim.
//! * It accepts a **console sign-in** only. A token minted for an OAuth2 client
//!   (every token from §12, §14, §33 or §37) is refused `403`; the SDK does not
//!   try another credential it holds.
//! * Start and complete must go through **the same client**: the start response
//!   sets the `__Host-axiam_fed_bind` binding cookie into this client's cookie
//!   jar and the completion is refused `401` without it.
//! * Nothing here is retried, on any status, and a `409` is never turned into an
//!   unlink and re-link.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AxiamError;
use crate::Sensitive;
use crate::client::AxiamClient;
use crate::management::error::from_management_status;
use crate::rest::auth::{CsrfHeaderExt, TenantHeadersExt, deser_err};

const LINKS_PATH: &str = "/api/v1/users/me/federation-links";
const START_PATH: &str = "/api/v1/users/me/federation-links/start";
const COMPLETE_PATH: &str = "/api/v1/users/me/federation-links/complete";

/// A provider account linked to the signed-in account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LinkedProvider {
    /// The link's id; pass it to [`AxiamClient::unlink_provider`].
    pub id: Uuid,
    /// The provider configuration the link belongs to.
    pub federation_config_id: Uuid,
    /// The provider's display name.
    pub provider_name: String,
    /// The provider's kind, decoded openly: a value this SDK does not know is
    /// kept verbatim.
    pub provider_kind: String,
    /// The linked account as its owner can recognise it: the email the provider
    /// reported, or its subject masked to the last four characters. Show it to
    /// the person before calling the link done (§38.1 rule 3).
    pub external_account: String,
    /// The email the provider reported, when it did.
    #[serde(default)]
    pub external_email: Option<String>,
    /// When the link was made.
    pub created_at: String,
}

/// A provider the signed-in account could link.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LinkableProvider {
    /// The provider configuration id.
    pub id: Uuid,
    /// The provider's display name.
    pub provider_name: String,
    /// The provider's kind, decoded openly.
    pub provider_kind: String,
    /// The provider's protocol, decoded openly.
    pub protocol: String,
    /// Whether the browser link (`start`/`complete`) works for it.
    pub linkable_in_browser: bool,
    /// Whether the native ID-token link works for it.
    pub linkable_with_native_token: bool,
}

/// The answer of [`AxiamClient::list_my_provider_links`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MyProviderLinks {
    /// Providers already linked.
    pub links: Vec<LinkedProvider>,
    /// Providers that could be linked.
    pub providers: Vec<LinkableProvider>,
}

/// The answer of [`AxiamClient::start_provider_link`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProviderLinkStart {
    /// Where the application sends the browser. Not a secret.
    pub authorize_url: String,
    /// The single-use state; pass it, with the provider's `code`, to
    /// [`AxiamClient::complete_provider_link`].
    pub state: String,
    /// Seconds the state stays valid.
    pub expires_in_secs: u64,
}

/// The outcome of a completed link.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProviderLinkResult {
    /// The link. Surface `link.external_account` to the person (§38.1 rule 13).
    pub link: LinkedProvider,
    /// `true` when the identity was already linked to this account. A success,
    /// not an error (§38.1 rule 12).
    pub already_linked: bool,
}

#[derive(Serialize)]
struct StartBody<'a> {
    federation_config_id: Uuid,
    redirect_uri: &'a str,
    current_password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_token: Option<&'a str>,
}

#[derive(Serialize)]
struct CompleteBody<'a> {
    state: &'a str,
    code: &'a str,
}

#[derive(Serialize)]
struct UnlinkBody<'a> {
    current_password: &'a str,
}

impl AxiamClient {
    /// `GET /api/v1/users/me/federation-links` (CONTRACT.md §38) — the
    /// providers linked to the signed-in account and those it could link.
    ///
    /// Console sign-in only (§38.1 rule 9): `403` for an OAuth2-client token.
    pub async fn list_my_provider_links(&self) -> Result<MyProviderLinks, AxiamError> {
        self.ensure_open()?;
        let response = self
            .link_send::<()>(
                "federation_links.list",
                Method::GET,
                LINKS_PATH.to_string(),
                None,
            )
            .await?;
        response.json().await.map_err(deser_err)
    }

    /// `POST /api/v1/users/me/federation-links/start` (CONTRACT.md §38) — begin
    /// linking a provider; the SDK does not run the browser leg.
    ///
    /// `redirect_uri` must be on the deployment's SPA origin list and is sent
    /// verbatim. `current_password` is the step-up (§38.1 rule 2) and
    /// `invitation_token` the mailed invitation's secret, when there is one.
    /// The response sets the browser-binding cookie into **this client's**
    /// cookie jar: complete the link through the same client.
    ///
    /// Console sign-in only. Never retried.
    pub async fn start_provider_link(
        &self,
        federation_config_id: Uuid,
        redirect_uri: &str,
        current_password: &Sensitive<String>,
        invitation_token: Option<&Sensitive<String>>,
    ) -> Result<ProviderLinkStart, AxiamError> {
        self.ensure_open()?;
        let body = StartBody {
            federation_config_id,
            redirect_uri,
            current_password: current_password.expose(),
            invitation_token: invitation_token.map(|t| t.expose().as_str()),
        };
        let response = self
            .link_send(
                "federation_links.start",
                Method::POST,
                START_PATH.to_string(),
                Some(&body),
            )
            .await?;
        response.json().await.map_err(deser_err)
    }

    /// `POST /api/v1/users/me/federation-links/complete` (CONTRACT.md §38) —
    /// finish a link with the `state` [`Self::start_provider_link`] returned and
    /// the `code` the provider handed the redirect.
    ///
    /// Must go through the client that started the link (the binding cookie
    /// lives in its jar); a missing cookie is `401`. `already_linked: true` is a
    /// success. Never retried.
    pub async fn complete_provider_link(
        &self,
        state: &str,
        code: &Sensitive<String>,
    ) -> Result<ProviderLinkResult, AxiamError> {
        self.ensure_open()?;
        let body = CompleteBody {
            state,
            code: code.expose(),
        };
        let response = self
            .link_send(
                "federation_links.complete",
                Method::POST,
                COMPLETE_PATH.to_string(),
                Some(&body),
            )
            .await?;
        response.json().await.map_err(deser_err)
    }

    /// `DELETE /api/v1/users/me/federation-links/{link_id}` (CONTRACT.md §38) —
    /// remove a link. The step-up password travels as a JSON body on the
    /// `DELETE`. `409` when it would remove the last way in; never retried.
    pub async fn unlink_provider(
        &self,
        link_id: Uuid,
        current_password: &Sensitive<String>,
    ) -> Result<(), AxiamError> {
        self.ensure_open()?;
        let body = UnlinkBody {
            current_password: current_password.expose(),
        };
        self.link_send(
            "federation_links.unlink",
            Method::DELETE,
            format!("{LINKS_PATH}/{link_id}"),
            Some(&body),
        )
        .await?;
        Ok(())
    }

    /// One request: no §16 retry, no fallback credential. The list is
    /// refreshed once on a `401`; the four others are sent exactly once
    /// (§38.1 rule 12). Statuses map per §38.2.
    async fn link_send<B: Serialize>(
        &self,
        operation: &'static str,
        method: Method,
        path: String,
        body: Option<&B>,
    ) -> Result<reqwest::Response, AxiamError> {
        self.ensure_not_logged_out()?;
        // Only the list is a read; it is refreshed and replayed like one.
        let read = method == Method::GET;
        let http = if read { self.http_read() } else { self.http() };
        let build = || {
            let request = http
                .request(method.clone(), self.url(&path))
                .maybe_csrf_header(self)
                .session_credential_of(self)
                .tenant_headers_of(self);
            match body {
                Some(body) => request.json(body),
                None => request,
            }
        };
        let response = if read {
            self.send_replayed(build).await?
        } else {
            self.send_current(build())
                .await
                .map_err(|e| AxiamError::Network {
                    message: format!("{operation}: request failed: {e}"),
                    source: Some(Box::new(e)),
                })?
        };
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(response);
        }
        let text = response.text().await.unwrap_or_default();
        Err(from_management_status(operation, status, text))
    }
}
