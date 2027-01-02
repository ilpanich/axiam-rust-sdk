//! The one request path every §27 management operation goes through.
//!
//! §27.8 is explicit that the generated layer MUST sit on the SDK's existing
//! request path and MUST NOT build its own. That is what this module is: 147
//! generated operations all funnel into [`AxiamClient::management_send`], so
//! they inherit §3 (CSRF), §4 (the cookie jar), §5 (`X-Tenant-ID`), §6 (TLS),
//! §9 (single-flight refresh), §16 (retry) and §19 (telemetry) by
//! construction rather than by 147 opportunities to forget one.

use crate::wire::NoUrl as _;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::AxiamError;
use crate::client::AxiamClient;
use crate::cookies::CookieJar;
use crate::error::json_fault;
use crate::management::error::local_refusal;
use crate::rest::auth::{CsrfHeaderExt, TenantHeadersExt};
use crate::retry::{Attempt, RetryRunner, ThreadRngJitter, TokioSleeper, parse_retry_after};
use crate::telemetry::{Outcome, TelemetryEvent};

/// A caller's string as **one** path segment (RFC 3986 unreserved characters
/// stay, everything else is percent-encoded), so a `/`, `?` or `#` in it cannot
/// reach another route.
///
/// Empty, `.` and `..` are refused before any request: a URL drops or resolves
/// them whether they are encoded or not, which would name another route too.
pub(crate) fn path_segment(
    operation: &'static str,
    name: &str,
    value: &str,
) -> Result<String, AxiamError> {
    if matches!(value, "" | "." | "..") {
        return Err(local_refusal(
            operation,
            name,
            "an empty value, \".\" and \"..\" are not path segments",
        ));
    }
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}

/// The HTTP verbs this surface uses.
///
/// A closed set rather than `reqwest::Method`, because [`Self::is_read_only`]
/// is what decides §16 retry eligibility and that decision must not be
/// reachable with a verb nobody considered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    /// `GET` — the only retry-eligible verb on this surface.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH` — `directory.update` (§30.1), the registry's one sparse
    /// update that is not a `PUT`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Verb {
    fn as_str(self) -> &'static str {
        match self {
            Verb::Get => "GET",
            Verb::Post => "POST",
            Verb::Put => "PUT",
            Verb::Patch => "PATCH",
            Verb::Delete => "DELETE",
        }
    }

    /// Whether §16.2 makes this verb retry-eligible.
    ///
    /// **Only `GET`.** §27.4 rule 8 forbids treating any write here as
    /// retriable even when it looks idempotent: `certificates.generate` twice
    /// mints two certificates, and `service_accounts.rotate_secret` twice
    /// invalidates the secret the first call returned and the caller has
    /// already stored.
    fn is_read_only(self) -> bool {
        matches!(self, Verb::Get)
    }

    fn apply(self, client: &AxiamClient, url: url::Url) -> reqwest::RequestBuilder {
        let http = client.http();
        match self {
            Verb::Get => client.http_read().get(url),
            Verb::Post => http.post(url),
            Verb::Put => http.put(url),
            Verb::Patch => http.patch(url),
            Verb::Delete => http.delete(url),
        }
    }
}

/// One management call, fully resolved.
///
/// `path` is interpolated; `path_template` is not, and is what reaches
/// telemetry — §19.1 wants a bounded-cardinality label, and a template with
/// the UUIDs substituted in is a new label per call.
pub(crate) struct Call<'a> {
    /// `"users.create"` — the registry's namespace-qualified operation name.
    pub operation: &'static str,
    pub verb: Verb,
    /// `"/api/v1/users/{user_id}"`, ids **not** substituted.
    pub path_template: &'static str,
    /// The same path with ids substituted, ready to send.
    pub path: String,
    pub query: &'a [(&'static str, String)],
}

/// The `GET`s that change state, each spending a single-use token: never
/// retried (§16.2), or a lost answer is reported as a used token although the
/// request had worked.
fn spends_its_token(operation: &str) -> bool {
    matches!(
        operation,
        "privacy.cancel_delete" | "privacy.download_export"
    )
}

/// Whether the call carries something that must not be presented twice: the
/// caller's password, a second-factor or ceremony proof, or a one-time token.
fn is_single_use<B: Serialize + ?Sized>(operation: &str, body: Option<&B>) -> bool {
    matches!(
        operation,
        "federation.oidc_callback" | "privacy.cancel_delete"
    ) || body
        .and_then(|body| serde_json::to_value(body).ok())
        .is_some_and(|body| {
            [
                "current_password",
                "step_up_token",
                "factor_proof",
                "totp_code",
                "state_token",
            ]
            .iter()
            .any(|field| body.get(field).is_some_and(|v| !v.is_null()))
        })
}

/// Deserialize a response body.
fn parse<R: DeserializeOwned>(raw: &[u8]) -> Result<R, AxiamError> {
    // An empty body where one was expected is a server contract violation,
    // not a `None` — surfacing it as a parse failure names the actual
    // problem instead of handing back a defaulted struct.
    serde_json::from_slice(raw).map_err(|e| {
        AxiamError::network(format!(
            "failed to parse management response body: {}",
            json_fault(&e)
        ))
    })
}

impl AxiamClient {
    /// Send a management request and deserialize its body.
    pub(crate) async fn management_send<B, R>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
    ) -> Result<R, AxiamError>
    where
        B: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        let raw = self.management_raw(call, body, true, false).await?;
        parse(&raw)
    }

    /// Send a management request that answers `204 No Content`.
    ///
    /// Separate from [`Self::management_send`] because `()` does not
    /// deserialize from an empty body, and a `R = ()` overload that silently
    /// accepted any body would hide a server change.
    pub(crate) async fn management_send_no_content<B>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
    ) -> Result<(), AxiamError>
    where
        B: Serialize + ?Sized,
    {
        self.management_raw(call, body, true, false)
            .await
            .map(|_| ())
    }

    /// [`Self::management_send`] for an operation that needs no session
    /// (§27.4 rule 1, the registry's `authenticated: false`).
    pub(crate) async fn management_send_public<B, R>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
    ) -> Result<R, AxiamError>
    where
        B: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        let raw = self.management_raw(call, body, true, true).await?;
        parse(&raw)
    }

    /// [`Self::management_send_no_content`] for an operation that needs no
    /// session.
    pub(crate) async fn management_send_public_no_content<B>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
    ) -> Result<(), AxiamError>
    where
        B: Serialize + ?Sized,
    {
        self.management_raw(call, body, true, true)
            .await
            .map(|_| ())
    }

    /// Send a management request whose body is data for the caller, and hand
    /// it back exactly as received (§27.8, "Raw bodies").
    ///
    /// Never retried by §16, a `GET` included: `download_export` spends its
    /// link with the answer, so a retry after a broken transfer would report a
    /// `404` in place of the cause.
    pub(crate) async fn management_send_bytes<B>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
    ) -> Result<Vec<u8>, AxiamError>
    where
        B: Serialize + ?Sized,
    {
        self.management_raw(call, body, false, false).await
    }

    /// The shared body: precondition, retry envelope, and the one 401 refresh.
    async fn management_raw<B>(
        &self,
        call: Call<'_>,
        body: Option<&B>,
        retry: bool,
        public: bool,
    ) -> Result<Vec<u8>, AxiamError>
    where
        B: Serialize + ?Sized,
    {
        // §18.1 rule 4: use-after-close is an error, never a silent reconnect.
        self.ensure_open()?;
        // An operation that needs no session goes without one when there is
        // none; with one it goes as every other does.
        let anonymous = public
            && (self.ensure_not_logged_out().is_err()
                || self.token_manager().cached_access_token().is_none());
        let session = if anonymous {
            None
        } else {
            self.ensure_not_logged_out()?;
            // §9 rule 8: the request belongs to the session it is first sent
            // under. Read before the token and the cookies are.
            // Read before the token: a sign-in or logout from here on overtakes
            // this call, its retries and its replay.
            let epoch = self.session_epoch();
            let Some(sent_with) = self.token_manager().cached_access_token() else {
                return Err(AxiamError::auth(format!(
                    "{}: no active session — call login() before using the management API",
                    call.operation
                )));
            };
            Some((epoch, sent_with))
        };
        let epoch = session.as_ref().map(|(epoch, _)| *epoch);

        let url = self.management_url(&call.path, call.query)?;
        // CONTRACT.md §5.2 rule 4: a password or a single-use proof is sent
        // once, and its `401` starts no refresh.
        let single_use = is_single_use(call.operation, body);
        // Borrowed once, here: the retry runner's closure is `FnMut`, so it may
        // capture references but can never move the call or the URL into itself.
        let call = &call;
        let url = &url;

        // §16.2: only reads are retried, and only through the shared runner so
        // the backoff, jitter and `Retry-After` floor are the contract's rather
        // than this module's.
        let first = if retry && call.verb.is_read_only() && !spends_its_token(call.operation) {
            let runner = RetryRunner {
                enabled: self.retry_enabled(),
                operation: call.operation,
                telemetry: self.telemetry(),
                jitter: &ThreadRngJitter,
                sleeper: &TokioSleeper,
            };
            runner
                .run(|attempt| self.management_attempt(call, url, body, epoch, attempt))
                .await
        } else {
            self.management_attempt(call, url, body, epoch, 0)
                .await
                .map_err(|a| a.err)
        };

        match first {
            Ok(bytes) => Ok(bytes),
            // §9 rule 1: a 401 with a refresh token available means refresh
            // once and retry once. `refresh()` is itself single-flight, so a
            // burst of concurrent management calls produces one refresh wire
            // call and shares its outcome (§9 rule 2).
            // §6.1 rule 6: a device credential has no refresh token, so there
            // is nothing for the guard to spend; the `401` is the answer, and
            // `authenticate_device` again is the recovery.
            Err(err @ AxiamError::Auth { .. }) if single_use || self.holds_bearer_credential() => {
                Err(err)
            }
            Err(err @ AxiamError::Auth { .. }) => {
                // Without a session there is nothing to refresh.
                let Some((epoch, sent_with)) = session else {
                    return Err(err);
                };
                self.refresh_in(epoch, Some(sent_with)).await?;
                self.management_attempt(call, url, body, Some(epoch), 1)
                    .await
                    .map_err(|a| a.err)
            }
            Err(other) => Err(other),
        }
    }

    /// Exactly one wire attempt, with its §19 event pair.
    ///
    /// The pair is emitted **per attempt**, not per logical call: §19.2 rule 5
    /// requires a caller to be able to count real wire calls from the events.
    async fn management_attempt<B>(
        &self,
        call: &Call<'_>,
        url: &url::Url,
        body: Option<&B>,
        epoch: Option<u64>,
        attempt: u32,
    ) -> Result<Vec<u8>, Attempt>
    where
        B: Serialize + ?Sized,
    {
        let telemetry = self.telemetry();
        let method = call.verb.as_str();
        telemetry.emit(TelemetryEvent::RequestStart {
            operation: call.operation,
            method,
            path_template: call.path_template,
            attempt,
        });
        let started = crate::time::Instant::now();
        let finish = |status: Option<u16>, outcome: Outcome| {
            telemetry.emit(TelemetryEvent::RequestEnd {
                operation: call.operation,
                method,
                path_template: call.path_template,
                attempt,
                status,
                duration: started.elapsed(),
                outcome,
            });
        };

        let mut request = call
            .verb
            .apply(self, url.clone())
            // §5 rule 2: on every outgoing request, without exception — and
            // §5.2 rule 1's `X-Axiam-Tenant` when this handle acts on a tenant.
            .tenant_headers_of(self);
        if epoch.is_some() {
            request = request
                // §6.1 rule 6: a device token, when that is the credential held.
                .session_credential_of(self)
                // §3: the double-submit header rides every state-changing verb.
                .maybe_csrf_header(self);
        }
        if let Some(b) = body {
            request = request.json(b);
        }

        // The last step before the request leaves: its session, or nothing
        // (§9 rules 8 and 10).
        let sent = match epoch {
            Some(epoch) => {
                let cookies = self.request_cookies(epoch).await.map_err(Attempt::bare)?;
                AxiamClient::send_in(cookies, request).await
            }
            // No session cookie and no bearer; the answer's cookies are dropped.
            None => self.send_bare(request, CookieJar::new()).await,
        };
        let response = match sent {
            Ok(r) => r,
            Err(e) => {
                finish(None, Outcome::Failure);
                // The URL can hold a secret, `download_export`'s token, and the
                // HTTP library quotes it in its text and its debug form.
                let e = e.without_url();
                return Err(Attempt::bare(AxiamError::Network {
                    message: format!("{} request failed: {e}", call.operation),
                    source: Some(Box::new(e)),
                }));
            }
        };

        let status = response.status().as_u16();
        if !response.status().is_success() {
            // Read the hint before consuming the body — §16.1 makes it a floor
            // on the next wait.
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let message = response
                .text()
                .await
                .no_url()
                .unwrap_or_else(|_| "no response body".to_string());
            finish(Some(status), Outcome::Failure);
            return Err(Attempt {
                err: super::error::from_management_status(call.operation, status, message),
                retry_after,
            });
        }

        match response.bytes().await.no_url() {
            Ok(bytes) => {
                finish(Some(status), Outcome::Success);
                Ok(bytes.to_vec())
            }
            Err(e) => {
                finish(Some(status), Outcome::Failure);
                let e = e.without_url();
                Err(Attempt::bare(AxiamError::Network {
                    message: format!("failed to read management response body: {e}"),
                    source: Some(Box::new(e)),
                }))
            }
        }
    }

    fn management_url(
        &self,
        path: &str,
        query: &[(&'static str, String)],
    ) -> Result<url::Url, AxiamError> {
        let mut url = self.base_url().join(path).map_err(|e| {
            AxiamError::network(format!("management path {path} is not a valid URL: {e}"))
        })?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }
}
