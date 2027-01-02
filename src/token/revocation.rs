//! The optional session-revocation feed poller (CONTRACT.md §10.4, contract
//! 1.44 — AXIAM threats T-39 and T-143).
//!
//! # What this narrows, and what it is not
//!
//! An AXIAM access token is self-contained and valid for up to fifteen
//! minutes, and [`JwksVerifier`](super::jwks::JwksVerifier) verifies it
//! locally. A logout, a role removal or an account disable therefore does not
//! reach a token already in a caller's hands until it expires — §10.2 records
//! that, and the documented answer has been "route the decision through gRPC
//! introspection instead", which is correct and costs a round trip **per
//! request**.
//!
//! A deployment may publish `GET /oauth2/revocations`: the base64url-unpadded
//! SHA-256 of every session id revoked within the last access-token lifetime.
//! A guard that polls it rejects a revoked session within **one poll interval**
//! instead of one token lifetime, for one cacheable fetch per interval.
//!
//! It is **not a control**, and every rule below follows from that:
//!
//! * **Default off.** Nothing polls unless a caller attaches one.
//! * **Never on the request path.** [`RevocationFeed::is_revoked`] answers from
//!   the held set and, at most, starts one background fetch whose result the
//!   *next* caller sees. Only until the first attempt has ended does a caller
//!   wait, on that same fetch and no longer than its timeout.
//! * **Never fail closed.** An unreachable feed, a non-`200`, a body that does
//!   not parse, an `alg` this build does not know — every one of them behaves
//!   exactly as no feed at all. Not as an empty list: an empty list asserts
//!   that nothing has been revoked, which is a guard that silently honours no
//!   revocations while appearing to honour them.
//! * **It only ever rejects.** Every §10.1 rule runs first and still decides.
//!   The feed can turn an accept into a reject and never the reverse.
//! * **A token with no `sid` is never matched.** There is no session behind a
//!   client-credentials token, an RPT or a token exchange, and hashing `jti`
//!   instead would match nothing while looking like it worked.

use crate::wire::NoUrl as _;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::error::AxiamError;
use crate::time::{Duration, Instant};

/// The only digest the feed publishes, and the only one this poller accepts.
///
/// A document naming anything else is treated as unusable — exactly as an
/// unreachable feed is — rather than as a list of entries that happen not to
/// match. Silently matching nothing is how a guard ends up reporting that it
/// honours revocations while honouring none.
const SUPPORTED_ALG: &str = "SHA-256";

/// The shortest interval a caller may configure (§10.4 rule 2).
///
/// Bounded because the feed is one deployment-wide document and a fleet of
/// guards polling it at a hundred milliseconds is a load source rather than a
/// security improvement. The floor is applied by clamping, not by refusing: a
/// caller who asked for something faster gets the fastest thing on offer.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// The default interval, and the one §10.4 recommends.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// The largest number of entries kept in the cache (§10.4 rule 2).
///
/// The server bounds the document by its own revocation rate over one token
/// lifetime, so this is defence against a server that stops doing so — a cache
/// with no ceiling is an allocation an unauthenticated endpoint controls.
/// Overflow drops the **whole** set rather than truncating it: a truncated set
/// is a guard that admits some revoked sessions and reports none, which is
/// worse than a guard that admits all of them and says the feed is unusable.
pub const MAX_ENTRIES: usize = 100_000;

/// The fetch's own bound, over connect, headers and body (§10.4 rule 2).
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a document without a `ttl` is held.
const DEFAULT_TTL_SECS: u64 = 900;

/// The longest a `Retry-After` or `Cache-Control: max-age` postpones the next
/// poll, so that a header cannot switch the feed off.
const MAX_POSTPONE: Duration = Duration::from_secs(900);

/// Failures in a row before they are reported once (§10.4 rule 2).
const REPORT_AFTER: u32 = 3;

/// The feed document, as published. A document without `revoked` is unusable:
/// an empty list asserts that nothing has been revoked (§10.4 rule 3).
#[derive(Debug, serde::Deserialize)]
struct FeedDocument {
    alg: String,
    revoked: Vec<String>,
    #[serde(default)]
    ttl: Option<u64>,
}

/// What the poller currently believes, and when it last learned it.
#[derive(Debug, Default)]
struct FeedState {
    /// `None` means "never successfully fetched" — which is not the same as
    /// an empty set, and is why this is an `Option` rather than a bare
    /// `HashSet`.
    entries: Option<HashSet<String>>,
    /// When `entries` age out: the document's `ttl` after the last good fetch.
    expires_at: Option<Instant>,
    /// Sent as `If-None-Match`, with the `ttl` a `304` renews.
    etag: Option<(String, Duration)>,
    next_attempt: Option<Instant>,
    /// An attempt has ended, whatever its outcome.
    attempted: bool,
    failures: u32,
    /// The fetch under way: `true` once it has ended.
    inflight: Option<watch::Receiver<bool>>,
}

impl FeedState {
    fn held(&self) -> Option<&HashSet<String>> {
        let fresh = self.expires_at.is_none_or(|at| Instant::now() < at);
        self.entries.as_ref().filter(|_| fresh)
    }
}

/// A poller for one deployment's revocation feed.
///
/// Cheap to clone: the state is shared, so several guards built from one feed
/// poll once between them rather than once each.
#[derive(Clone)]
pub struct RevocationFeed {
    inner: Arc<FeedInner>,
}

#[derive(Clone)]
struct FeedInner {
    http_client: reqwest::Client,
    feed_url: url::Url,
    poll_interval: Duration,
    state: Arc<Mutex<FeedState>>,
}

impl std::fmt::Debug for RevocationFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationFeed")
            .field("feed_url", &self.inner.feed_url.as_str())
            .field("poll_interval", &self.inner.poll_interval)
            .finish_non_exhaustive()
    }
}

impl RevocationFeed {
    /// Poll `{base_url}/oauth2/revocations` on the default interval, with
    /// `http_client`. A client of your own has to carry your custom CA, the
    /// TLS 1.3 floor and no redirects beyond the origin; [`Self::for_client`]
    /// takes the SDK's.
    ///
    /// # Errors
    ///
    /// Only if `base_url` cannot be joined with the feed path. A deployment
    /// that does not publish the feed is not an error here — it is discovered
    /// on the first poll, and behaves as no feed at all from then on.
    pub fn new(http_client: reqwest::Client, base_url: &url::Url) -> Result<Self, AxiamError> {
        crate::url_guard::ensure_https("base_url", base_url)?;
        let feed_url = base_url
            .join("/oauth2/revocations")
            .map_err(|e| AxiamError::Network {
                message: format!("invalid revocation feed URL: {e}"),
                source: None,
            })?;
        Ok(Self {
            inner: Arc::new(FeedInner {
                http_client,
                feed_url,
                poll_interval: DEFAULT_POLL_INTERVAL,
                state: Arc::default(),
            }),
        })
    }

    /// The feed of `client`'s deployment, fetched with that client's own
    /// transport: its custom CA and TLS floor, without its session.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn for_client(client: &crate::client::AxiamClient) -> Result<Self, AxiamError> {
        Self::new(client.http_bare().clone(), client.base_url())
    }

    /// Override the poll interval, clamped to [`MIN_POLL_INTERVAL`].
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        Arc::make_mut(&mut self.inner).poll_interval = interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// The feed entry for a `sid`, as the server computes it.
    ///
    /// Base64url without padding over the claim's **exact string** — never a
    /// parsed-and-re-rendered UUID, or the answer depends on this crate's UUID
    /// parser rather than on the feed.
    #[must_use]
    pub fn entry_for(sid: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(sid.as_bytes());
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    }

    /// Has this session been revoked, as far as this poller knows?
    ///
    /// `false` whenever the answer is not a confident yes — a feed never
    /// fetched, unreachable, malformed, aged out, or simply not listing this
    /// session. The caller admits the request in all of those cases, which is
    /// §10.4 rule 3 and is the whole reason the feature is safe to turn on.
    ///
    /// When a poll is due this starts one background fetch, unless one is
    /// running, and answers from the held set at once. Before the first
    /// attempt has ended it waits for that fetch, which is bounded by 5 s.
    pub async fn is_revoked(&self, sid: &str) -> bool {
        let first = {
            let mut state = self.state();
            let due = state.next_attempt.is_none_or(|at| Instant::now() >= at);
            let flight = due.then(|| self.join_flight(&mut state));
            flight
                .or_else(|| state.inflight.clone())
                .filter(|_| !state.attempted)
        };
        if let Some(flight) = first {
            ended(flight).await;
        }
        self.state()
            .held()
            .is_some_and(|set| set.contains(&Self::entry_for(sid)))
    }

    /// Fetch now, whatever the interval says, or wait for the fetch under way.
    /// For tests and for a caller that wants the first poll to have happened
    /// before it starts serving.
    pub async fn refresh(&self) {
        let flight = self.join_flight(&mut self.state());
        ended(flight).await;
    }

    fn state(&self) -> MutexGuard<'_, FeedState> {
        self.inner.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The fetch under way, or a new one in a task of its own: it belongs to
    /// the feed, so a caller that goes away does not stop it.
    fn join_flight(&self, state: &mut FeedState) -> watch::Receiver<bool> {
        if let Some(flight) = &state.inflight
            && !*flight.borrow()
            && flight.has_changed().is_ok()
        {
            return flight.clone();
        }
        let (done, flight) = watch::channel(false);
        let feed = Arc::clone(&self.inner);
        let held_etag = state.etag.clone();
        let task = async move {
            let outcome = fetch_bounded(&feed, held_etag.as_ref()).await;
            record(&feed, outcome);
            let _ = done.send(true);
        };
        #[cfg(not(target_arch = "wasm32"))]
        tokio::spawn(task);
        #[cfg(target_arch = "wasm32")]
        wasm_bindgen_futures::spawn_local(task);
        state.inflight = Some(flight.clone());
        flight
    }
}

async fn ended(mut flight: watch::Receiver<bool>) {
    let _ = flight.wait_for(|done| *done).await;
}

/// One good answer: a new set, or `None` for a `304` that renews the held one.
struct Fetched {
    entries: Option<HashSet<String>>,
    ttl: Duration,
    etag: Option<String>,
    max_age: Option<Duration>,
}

/// Why a fetch gave nothing, and how long the server asked to be left alone.
struct Failed {
    reason: &'static str,
    retry_after: Option<Duration>,
}

impl From<&'static str> for Failed {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            retry_after: None,
        }
    }
}

/// Apply an attempt's outcome. A failure leaves the held set in place: it ages
/// out with its `ttl` rather than being dropped on the first hiccup, so a blip
/// does not un-revoke a session the guard already knows about.
fn record(feed: &FeedInner, outcome: Result<Fetched, Failed>) {
    let mut state = feed.state.lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    let postpone = match outcome {
        Ok(fetched) => {
            if state.failures >= REPORT_AFTER {
                tracing::info!(target: "axiam_sdk::revocation", "the revocation feed answers again");
            }
            state.failures = 0;
            if let Some(entries) = fetched.entries {
                state.entries = Some(entries);
                state.etag = fetched.etag.map(|etag| (etag, fetched.ttl));
            }
            state.expires_at = now.checked_add(fetched.ttl);
            fetched.max_age
        }
        Err(failed) => {
            state.failures = state.failures.saturating_add(1);
            if state.failures == REPORT_AFTER {
                tracing::warn!(
                    target: "axiam_sdk::revocation",
                    reason = failed.reason,
                    "the revocation feed failed three times in a row; guards keep the held set until \
                     it ages out, then behave as without the feed"
                );
            }
            failed.retry_after
        }
    };
    let wait = postpone
        .unwrap_or_default()
        .min(MAX_POSTPONE)
        .max(feed.poll_interval);
    state.next_attempt = now.checked_add(wait);
    state.attempted = true;
}

/// On wasm32 there is no tokio timer, so the request carries the bound itself.
async fn fetch_bounded(
    feed: &FeedInner,
    held_etag: Option<&(String, Duration)>,
) -> Result<Fetched, Failed> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::timeout(FETCH_TIMEOUT, fetch(feed, held_etag))
            .await
            .unwrap_or_else(|_| Err("the fetch timed out".into()))
    }
    #[cfg(target_arch = "wasm32")]
    fetch(feed, held_etag).await
}

/// One fetch. Every kind of failure leaves the feed as it was — see the module
/// docs on why "unusable" must not collapse into "empty".
async fn fetch(
    feed: &FeedInner,
    held_etag: Option<&(String, Duration)>,
) -> Result<Fetched, Failed> {
    use reqwest::header;

    let mut request = feed.http_client.get(feed.feed_url.clone());
    #[cfg(target_arch = "wasm32")]
    {
        request = request.timeout(FETCH_TIMEOUT);
    }
    if let Some((etag, _)) = held_etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let response = request
        .send()
        .await
        .no_url()
        .map_err(|_| Failed::from("the request failed"))?;
    let text =
        |name: header::HeaderName| response.headers().get(name).and_then(|v| v.to_str().ok());
    let max_age = text(header::CACHE_CONTROL).and_then(|value| {
        value.split(',').find_map(|directive| {
            let seconds = directive.trim().strip_prefix("max-age=")?;
            seconds.parse().ok().map(Duration::from_secs)
        })
    });
    if response.status() == reqwest::StatusCode::NOT_MODIFIED
        && let Some((_, ttl)) = held_etag
    {
        return Ok(Fetched {
            entries: None,
            ttl: *ttl,
            etag: None,
            max_age,
        });
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(Failed {
            reason: "the status was not 200",
            retry_after: text(header::RETRY_AFTER).and_then(crate::retry::parse_retry_after),
        });
    }
    let etag = text(header::ETAG).map(str::to_owned);
    let document: FeedDocument = response
        .json()
        .await
        .no_url()
        .map_err(|_| Failed::from("the body is no feed document"))?;
    if document.alg != SUPPORTED_ALG {
        return Err("the feed's alg is not SHA-256".into());
    }
    if document.revoked.len() > MAX_ENTRIES {
        return Err("the feed has too many entries".into());
    }
    Ok(Fetched {
        entries: Some(document.revoked.into_iter().collect()),
        ttl: Duration::from_secs(document.ttl.unwrap_or(DEFAULT_TTL_SECS)),
        etag,
        max_age,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire format, pinned against the server's own vector. Eleven SDKs
    /// compute this independently; a change here is a change every one of them
    /// silently stops matching, which presents as "revocation stopped working"
    /// with nothing failing.
    #[test]
    fn the_entry_is_base64url_unpadded_sha256_of_the_claim_string() {
        let entry = RevocationFeed::entry_for("6f3e0a5c-1b2d-4e8f-9a7b-0c1d2e3f4a5b");
        assert_eq!(entry, "i9N2lYMTV4FhA0husWjGYCqJXXTb7_fMBuomhWjSsgQ");
        assert_eq!(entry.len(), 43);
        assert!(!entry.contains('+') && !entry.contains('/') && !entry.contains('='));
    }

    /// The claim is hashed as read. Parsing it to a UUID first and rendering
    /// it back would make the answer depend on this crate's parser rather than
    /// on the feed — and would quietly stop matching for any rendering the
    /// server does not use.
    #[test]
    fn the_entry_never_normalises_the_claim() {
        assert_ne!(
            RevocationFeed::entry_for("6F3E0A5C-1B2D-4E8F-9A7B-0C1D2E3F4A5B"),
            RevocationFeed::entry_for("6f3e0a5c-1b2d-4e8f-9a7b-0c1d2e3f4a5b"),
        );
    }

    #[test]
    fn the_poll_interval_is_clamped_rather_than_refused() {
        let client = reqwest::Client::new();
        let base = url::Url::parse("https://iam.example.test").unwrap();
        let feed = RevocationFeed::new(client, &base)
            .unwrap()
            .with_poll_interval(Duration::from_millis(1));
        assert_eq!(feed.inner.poll_interval, MIN_POLL_INTERVAL);
    }

    /// The `Debug` carries the URL and the interval and nothing that could be
    /// a session identifier — the cached set is the one thing in here that is
    /// derived from user data.
    #[test]
    fn the_debug_never_renders_the_cached_set() {
        let client = reqwest::Client::new();
        let base = url::Url::parse("https://iam.example.test").unwrap();
        let feed = RevocationFeed::new(client, &base).unwrap();
        let rendered = format!("{feed:?}");
        assert!(rendered.contains("oauth2/revocations"));
        assert!(!rendered.contains("entries"));
    }
}
