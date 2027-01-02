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

use crate::wire::NoUrl as _;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AxiamError;
use crate::Sensitive;
use crate::client::AxiamClient;
use crate::management::error::from_management_status;
use crate::oidc::CallbackReturn;
use crate::rest::account::SecondFactorProof;
use crate::rest::auth::{CsrfHeaderExt, TenantHeadersExt, deser_err};

const LINKS_PATH: &str = "/api/v1/users/me/federation-links";
const START_PATH: &str = "/api/v1/users/me/federation-links/start";
const COMPLETE_PATH: &str = "/api/v1/users/me/federation-links/complete";
const OFFER_PATH: &str = "/api/v1/auth/federation/link-offer";
const OFFER_DECLINE_PATH: &str = "/api/v1/auth/federation/link-offer/decline";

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
    /// Whether a new sign-in at this provider can confirm a change (contract
    /// 1.75). `None`, from an older server, means unknown.
    #[serde(default)]
    pub can_step_up: Option<bool>,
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
    /// How the account confirms a change (contract 1.75): `password`,
    /// `provider`, `unavailable` or a method added later. `None` from an older
    /// server.
    #[serde(default)]
    pub step_up: Option<String>,
    /// With `unavailable`: how the account can get a password (`reset_mail`,
    /// `verify_email_first`, `administrator` or a route added later).
    #[serde(default)]
    pub first_password: Option<String>,
    /// `true` when a provider manages the accounts it signs in: the account
    /// changes none of its links itself, and those calls are refused with
    /// reason code `managed_by_provider`. Only an administrator can change
    /// them (an invitation still works, so nothing is refused locally).
    /// `false` from a server that does not send it.
    #[serde(default)]
    pub managed: bool,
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

/// What confirms a change to the account's provider links (CONTRACT.md §38,
/// contract 1.75): the current password, or the step-up token of
/// [`AxiamClient::complete_provider_link_step_up`]. It holds exactly one of the
/// two and shows neither.
#[derive(Clone)]
pub struct LinkProof(Proof);

#[derive(Clone)]
enum Proof {
    Password(Sensitive<String>),
    StepUpToken(Sensitive<String>),
}

impl LinkProof {
    /// The caller's current password, sent as `current_password`.
    pub fn password(password: Sensitive<String>) -> Self {
        Self(Proof::Password(password))
    }

    /// The token of a step-up at a provider, sent as `step_up_token`.
    pub fn step_up_token(token: Sensitive<String>) -> Self {
        Self(Proof::StepUpToken(token))
    }

    /// `(current_password, step_up_token)` of an optional proof.
    pub(crate) fn parts(proof: Option<&Self>) -> (Option<String>, Option<String>) {
        match proof.map(|p| &p.0) {
            Some(Proof::Password(value)) => (Some(value.expose().clone()), None),
            Some(Proof::StepUpToken(value)) => (None, Some(value.expose().clone())),
            None => (None, None),
        }
    }

    fn members(&self) -> ProofMembers<'_> {
        match &self.0 {
            Proof::Password(value) => ProofMembers {
                current_password: Some(value.expose()),
                step_up_token: None,
            },
            Proof::StepUpToken(value) => ProofMembers {
                current_password: None,
                step_up_token: Some(value.expose()),
            },
        }
    }
}

impl std::fmt::Debug for LinkProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkProof(<redacted>)")
    }
}

#[derive(Serialize)]
struct ProofMembers<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    current_password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_up_token: Option<&'a str>,
}

/// The answer of [`AxiamClient::complete_provider_link_step_up`].
#[derive(Debug, Clone)]
pub struct ProviderLinkStepUp {
    /// The token that takes the password's place
    /// ([`LinkProof::step_up_token`]), good for one change.
    pub step_up_token: Sensitive<String>,
    /// Seconds until it expires.
    pub expires_in_secs: u64,
}

/// Who the link offer of a refused sign-in would link, as the provider reported
/// it (CONTRACT.md §38.3).
///
/// Show the person both `external_name` (when present) and `external_account`:
/// the address is that of the existing account too, so alone it does not show
/// whose provider account this is. An offer does not mean that the account has
/// a password.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProviderLinkOffer {
    /// The provider's display name.
    pub provider_name: String,
    /// The provider's kind, decoded openly.
    pub provider_kind: String,
    /// The provider.
    #[serde(default)]
    pub federation_config_id: Option<Uuid>,
    /// The account at the provider.
    pub external_account: String,
    /// The provider's name for the person, when it gave one.
    #[serde(default)]
    pub external_name: Option<String>,
    /// The address, to fill in on the sign-in page.
    pub email: String,
    /// The organization to sign in to.
    pub org_slug: String,
    /// The tenant, or `None` for the organization's own scope.
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Seconds until the offer expires.
    pub expires_in_secs: u64,
}

#[derive(Serialize)]
struct StepUpStartBody<'a> {
    link_id: Uuid,
    redirect_uri: &'a str,
}

#[derive(Deserialize)]
struct StepUpWire {
    step_up_token: String,
    expires_in_secs: u64,
}

#[derive(Serialize)]
struct ProofStartBody<'a> {
    federation_config_id: Uuid,
    redirect_uri: &'a str,
    #[serde(flatten)]
    proof: ProofMembers<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_token: Option<&'a str>,
}

#[derive(Serialize)]
struct OfferBody<'a> {
    offer: &'a str,
    #[serde(flatten)]
    proof: Option<ProofMembers<'a>>,
}

#[derive(Serialize)]
struct WithFactor<B> {
    #[serde(flatten)]
    body: B,
    factor_proof: serde_json::Value,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    callback_config_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<&'a str>,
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
        response.json().await.no_url().map_err(deser_err)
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
        response.json().await.no_url().map_err(deser_err)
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
        self.complete_provider_link_with_return(state, code, CallbackReturn::default())
            .await
    }

    /// [`Self::complete_provider_link`] with the provider the browser came back from and the
    /// `iss` it carried (§12.1 rule 12e). Sent once.
    pub async fn complete_provider_link_with_return(
        &self,
        state: &str,
        code: &Sensitive<String>,
        came_back: CallbackReturn,
    ) -> Result<ProviderLinkResult, AxiamError> {
        self.ensure_open()?;
        let body = CompleteBody {
            state,
            code: code.expose(),
            callback_config_id: came_back.callback_config_id.as_deref(),
            iss: came_back.iss.as_deref(),
        };
        let response = self
            .link_send(
                "federation_links.complete",
                Method::POST,
                COMPLETE_PATH.to_string(),
                Some(&body),
            )
            .await?;
        response.json().await.no_url().map_err(deser_err)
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

    /// `POST /api/v1/users/me/federation-links/step-up/start` (contract 1.75)
    /// — a new sign-in at a provider that is already linked, to confirm a change
    /// without a password.
    ///
    /// Send the browser to `authorize_url` and finish with
    /// [`Self::complete_provider_link_step_up`] **on this same client**: the
    /// start sets the browser-binding cookie. A `403` `step_up_unavailable`
    /// says why in [`AxiamError::reason_code`]. Sent once.
    pub async fn start_provider_link_step_up(
        &self,
        link_id: Uuid,
        redirect_uri: &str,
    ) -> Result<ProviderLinkStart, AxiamError> {
        self.ensure_open()?;
        let body = StepUpStartBody {
            link_id,
            redirect_uri,
        };
        let response = self
            .link_send(
                "federation_links.step_up_start",
                Method::POST,
                format!("{LINKS_PATH}/step-up/start"),
                Some(&body),
            )
            .await?;
        response.json().await.no_url().map_err(deser_err)
    }

    /// `POST /api/v1/users/me/federation-links/step-up/complete` (contract
    /// 1.75) — the token to pass, as [`LinkProof::step_up_token`], to one
    /// change. Sent once.
    pub async fn complete_provider_link_step_up(
        &self,
        state: &str,
        code: &Sensitive<String>,
    ) -> Result<ProviderLinkStepUp, AxiamError> {
        self.complete_provider_link_step_up_with_return(state, code, CallbackReturn::default())
            .await
    }

    /// [`Self::complete_provider_link_step_up`] with the provider the browser came back from and the
    /// `iss` it carried (§12.1 rule 12e). Sent once.
    pub async fn complete_provider_link_step_up_with_return(
        &self,
        state: &str,
        code: &Sensitive<String>,
        came_back: CallbackReturn,
    ) -> Result<ProviderLinkStepUp, AxiamError> {
        self.ensure_open()?;
        let body = CompleteBody {
            state,
            code: code.expose(),
            callback_config_id: came_back.callback_config_id.as_deref(),
            iss: came_back.iss.as_deref(),
        };
        let response = self
            .link_send(
                "federation_links.step_up_complete",
                Method::POST,
                format!("{LINKS_PATH}/step-up/complete"),
                Some(&body),
            )
            .await?;
        let wire: StepUpWire = response.json().await.no_url().map_err(deser_err)?;
        Ok(ProviderLinkStepUp {
            step_up_token: Sensitive::new(wire.step_up_token),
            expires_in_secs: wire.expires_in_secs,
        })
    }

    /// [`Self::start_provider_link`] with a [`LinkProof`] in place of the
    /// password (contract 1.75). Sent once.
    pub async fn start_provider_link_with_proof(
        &self,
        federation_config_id: Uuid,
        redirect_uri: &str,
        proof: &LinkProof,
        invitation_token: Option<&Sensitive<String>>,
    ) -> Result<ProviderLinkStart, AxiamError> {
        self.ensure_open()?;
        let body = ProofStartBody {
            federation_config_id,
            redirect_uri,
            proof: proof.members(),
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
        response.json().await.no_url().map_err(deser_err)
    }

    /// [`Self::unlink_provider`] with a [`LinkProof`] in place of the password
    /// (contract 1.75). Sent once.
    pub async fn unlink_provider_with_proof(
        &self,
        link_id: Uuid,
        proof: &LinkProof,
    ) -> Result<(), AxiamError> {
        self.ensure_open()?;
        self.link_send(
            "federation_links.unlink",
            Method::DELETE,
            format!("{LINKS_PATH}/{link_id}"),
            Some(&proof.members()),
        )
        .await?;
        Ok(())
    }

    /// [`Self::start_provider_link_with_proof`] for an account that has a
    /// second factor (§38.1 rule 20). Sent once.
    pub async fn start_provider_link_with_factor(
        &self,
        federation_config_id: Uuid,
        redirect_uri: &str,
        proof: &LinkProof,
        factor: &SecondFactorProof,
        invitation_token: Option<&Sensitive<String>>,
    ) -> Result<ProviderLinkStart, AxiamError> {
        self.ensure_open()?;
        let body = WithFactor {
            body: ProofStartBody {
                federation_config_id,
                redirect_uri,
                proof: proof.members(),
                invitation_token: invitation_token.map(|t| t.expose().as_str()),
            },
            factor_proof: factor.wire(),
        };
        let response = self
            .link_send(
                "federation_links.start",
                Method::POST,
                START_PATH.to_string(),
                Some(&body),
            )
            .await?;
        response.json().await.no_url().map_err(deser_err)
    }

    /// [`Self::unlink_provider_with_proof`] for an account that has a second
    /// factor (§38.1 rule 20). Sent once.
    pub async fn unlink_provider_with_factor(
        &self,
        link_id: Uuid,
        proof: &LinkProof,
        factor: &SecondFactorProof,
    ) -> Result<(), AxiamError> {
        self.ensure_open()?;
        let body = WithFactor {
            body: proof.members(),
            factor_proof: factor.wire(),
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

    /// [`Self::accept_provider_link_offer`] for an account that has a second
    /// factor (§38.1 rule 20). Sent once.
    pub async fn accept_provider_link_offer_with_factor(
        &self,
        offer: &Sensitive<String>,
        proof: Option<&LinkProof>,
        factor: &SecondFactorProof,
    ) -> Result<ProviderLinkResult, AxiamError> {
        self.ensure_open()?;
        let body = WithFactor {
            body: OfferBody {
                offer: offer.expose(),
                proof: proof.map(LinkProof::members),
            },
            factor_proof: factor.wire(),
        };
        let response = self
            .link_send(
                "federation_links.accept_offer",
                Method::POST,
                format!("{LINKS_PATH}/offer/complete"),
                Some(&body),
            )
            .await?;
        response.json().await.no_url().map_err(deser_err)
    }

    /// `POST /api/v1/auth/federation/link-offer` (contract 1.75, §38.3) — who
    /// the offer of a refused sign-in would link.
    ///
    /// The offer is [`AxiamError::link_offer`]. No session is needed, but it
    /// works only on the client (cookie jar) of that sign-in. An offer that is
    /// gone is a `401` with `reason_code` `link_offer_invalid`.
    pub async fn get_provider_link_offer(
        &self,
        offer: &Sensitive<String>,
    ) -> Result<ProviderLinkOffer, AxiamError> {
        let response = self
            .offer_send("federation_links.describe_offer", OFFER_PATH, offer)
            .await?;
        response.json().await.no_url().map_err(deser_err)
    }

    /// `POST /api/v1/auth/federation/link-offer/decline` (contract 1.75) — drop
    /// the offer. Succeeds too when it is already gone. No session is needed.
    pub async fn decline_provider_link_offer(
        &self,
        offer: &Sensitive<String>,
    ) -> Result<(), AxiamError> {
        self.offer_send("federation_links.decline_offer", OFFER_DECLINE_PATH, offer)
            .await?;
        Ok(())
    }

    /// `POST /api/v1/users/me/federation-links/offer/complete` (contract 1.75)
    /// — link the offered identity to the signed-in account.
    ///
    /// Call it after an ordinary sign-in (MFA included) on the client of the
    /// refused sign-in. Pass a proof when a `403` asks for it (`reason_code`
    /// `current_password`, or `error_code` `step_up_required`). A `409` with
    /// `signed_in_to_another_account` leaves the offer usable. Sent once; show
    /// the person `link.external_account`.
    pub async fn accept_provider_link_offer(
        &self,
        offer: &Sensitive<String>,
        proof: Option<&LinkProof>,
    ) -> Result<ProviderLinkResult, AxiamError> {
        self.ensure_open()?;
        let body = OfferBody {
            offer: offer.expose(),
            proof: proof.map(LinkProof::members),
        };
        let response = self
            .link_send(
                "federation_links.accept_offer",
                Method::POST,
                format!("{LINKS_PATH}/offer/complete"),
                Some(&body),
            )
            .await?;
        response.json().await.no_url().map_err(deser_err)
    }

    /// One of the two offer routes: public, so a client that is not signed in
    /// sends them too. The cookie jar carries the browser binding.
    async fn offer_send(
        &self,
        operation: &'static str,
        path: &str,
        offer: &Sensitive<String>,
    ) -> Result<crate::wire::Response, AxiamError> {
        self.ensure_open()?;
        let body = OfferBody {
            offer: offer.expose(),
            proof: None,
        };
        let request = self
            .http()
            .post(self.url(path))
            .maybe_csrf_header(self)
            .tenant_headers_of(self)
            .json(&body);
        let response = self
            .send_current(request)
            .await
            .map_err(|e| AxiamError::Network {
                message: format!("{operation}: request failed: {e}"),
                source: Some(Box::new(e)),
            })?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(response);
        }
        let text = response.text().await.no_url().unwrap_or_default();
        Err(from_management_status(operation, status, text))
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
    ) -> Result<crate::wire::Response, AxiamError> {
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
        let text = response.text().await.no_url().unwrap_or_default();
        Err(from_management_status(operation, status, text))
    }
}
