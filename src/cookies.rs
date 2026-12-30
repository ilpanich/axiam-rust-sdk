//! The cookie store, and the one place the browser's differs from everyone
//! else's.
//!
//! # Why an abstraction rather than `reqwest::cookie::Jar` directly
//!
//! On every native target this SDK keeps a per-client
//! [`reqwest::cookie::Jar`] — deliberately per-client rather than
//! process-global, so two `AxiamClient`s cannot leak sessions into each other
//! — and reads `axiam_access`, `axiam_refresh` and `axiam_csrf` straight out of
//! it after a login (§3, §4).
//!
//! In a browser none of that is possible or wanted:
//!
//! * reqwest's `cookies` feature does not exist on `wasm32`. It drives an
//!   in-process jar, and a `fetch` call would ignore it.
//! * The browser attaches the cookies itself, from its own store, once the
//!   request is made with `credentials: include`.
//! * `axiam_access` and `axiam_refresh` are `HttpOnly`. Page script, wasm
//!   included, cannot read them, by design.
//!
//! So the browser build knows a session by what the server says of it (the
//! `user` of a sign-in, or `GET /api/v1/auth/me`) and holds a
//! mark of its own where the native build holds the access token.
//!
//! The one value it needs back is the CSRF token, which is not secret (§3). The
//! server sends it as the `X-CSRF-Token` response header of a sign-in, of a
//! refresh and of `GET /api/v1/auth/me`; the jar keeps the last one, in memory. On the API's own origin the
//! `axiam_csrf` cookie is readable and comes first: it survives a page reload,
//! and another tab may have renewed the session. Across origins there is only
//! the header.

use std::sync::Arc;

use crate::sensitive::Sensitive;

// The cookie names live in `token::manager` alongside the rest of the §3/§4
// wire vocabulary; re-declaring them here would be a second place for them to
// drift.
use crate::token::manager::COOKIE_CSRF;
#[cfg(not(target_arch = "wasm32"))]
use crate::token::manager::{COOKIE_ACCESS, COOKIE_REFRESH};

// ---------------------------------------------------------------------------
// Native
// ---------------------------------------------------------------------------

/// The cookie store of one session.
///
/// A new session gets a new one (§9 rule 8): the answer to a request of an
/// earlier session sets its cookies in that session's store, which nothing
/// reads any more. Cheap to clone — an `Arc` on native and a unit on wasm.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct CookieJar {
    inner: Arc<reqwest::cookie::Jar>,
}

#[cfg(not(target_arch = "wasm32"))]
impl CookieJar {
    /// A fresh, empty jar.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Take over the federation browser-binding cookie of `from`: it belongs
    /// to a sign-in still to be completed, not to the session a new sign-in
    /// replaces. A logout does not take it over.
    pub(crate) fn carry_binding(&self, from: &CookieJar, base_url: &url::Url) {
        for (name, attributes) in [
            ("__Host-axiam_fed_bind", "; Path=/; Secure"),
            ("axiam_fed_bind", "; Path=/"),
        ] {
            if self.cookie(base_url, name).is_none()
                && let Some(value) = from.cookie(base_url, name)
            {
                self.inner
                    .add_cookie_str(&format!("{name}={value}{attributes}"), base_url);
            }
        }
    }

    /// The `Cookie` header for a request to `url`.
    pub(crate) fn header(&self, url: &url::Url) -> Option<reqwest::header::HeaderValue> {
        use reqwest::cookie::CookieStore;

        self.inner.cookies(url)
    }

    /// The `Cookie` header for a sign-in to `url`: what [`Self::header`] holds
    /// without the session's own three cookies.
    pub(crate) fn header_without_session(&self, url: &url::Url) -> reqwest::header::HeaderValue {
        let held = self.header(url);
        let kept: Vec<&str> = held
            .as_ref()
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .map(str::trim)
            .filter(|pair| {
                let name = pair.split('=').next().unwrap_or_default();
                !pair.is_empty() && ![COOKIE_ACCESS, COOKIE_REFRESH, COOKIE_CSRF].contains(&name)
            })
            .collect();
        let mut header = reqwest::header::HeaderValue::from_str(&kept.join("; "))
            .unwrap_or_else(|_| reqwest::header::HeaderValue::from_static(""));
        header.set_sensitive(true);
        header
    }

    /// Keep the cookies a response from `url` set.
    pub(crate) fn store(&self, headers: &reqwest::header::HeaderMap, url: &url::Url) {
        use reqwest::cookie::CookieStore;

        let mut set = headers.get_all(reqwest::header::SET_COOKIE).iter();
        self.inner.set_cookies(&mut set, url);
    }

    /// The `axiam_access` cookie, wrapped in [`Sensitive`] the moment it is
    /// read.
    pub(crate) fn access_token(&self, base_url: &url::Url) -> Option<Sensitive<String>> {
        self.cookie(base_url, COOKIE_ACCESS).map(Sensitive::new)
    }

    /// The `axiam_refresh` cookie. Note the caller must pass the **refresh
    /// endpoint's** URL, not the base: that cookie is `Path`-scoped to
    /// `/api/v1/auth/refresh`, and a jar read scoped to any other path returns
    /// nothing (RFC 6265 path matching).
    pub(crate) fn refresh_token(&self, refresh_url: &url::Url) -> Option<Sensitive<String>> {
        self.cookie(refresh_url, COOKIE_REFRESH).map(Sensitive::new)
    }

    /// The `axiam_csrf` cookie. Not wrapped in [`Sensitive`] — it is
    /// deliberately readable (§3) and is not a secret.
    pub(crate) fn csrf_token(&self, base_url: &url::Url) -> Option<String> {
        self.cookie(base_url, COOKIE_CSRF)
    }

    fn cookie(&self, url: &url::Url, name: &str) -> Option<String> {
        let header = self.header(url)?;
        let raw = header.to_str().ok()?;
        let prefix = format!("{name}=");
        raw.split(';')
            .map(str::trim)
            .find_map(|kv| kv.strip_prefix(&prefix))
            .map(str::to_string)
    }
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

/// The CSRF token that goes with the browser's cookies.
///
/// The browser owns the cookie store and it has one, so a sign-in and the
/// session before it share a jar here. A clone is the same jar.
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Default)]
pub struct CookieJar {
    held: Arc<std::sync::Mutex<Held>>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Default)]
struct Held {
    csrf: Option<String>,
    /// Who signed in here, as far as this client knows.
    user: Option<uuid::Uuid>,
}

#[cfg(target_arch = "wasm32")]
impl CookieJar {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Nothing to carry: the browser keeps the cookie.
    pub(crate) fn carry_binding(&self, _from: &CookieJar, _base_url: &url::Url) {}

    /// What stands for the access cookie; see [`session_mark`].
    pub(crate) fn access_token(&self, _base_url: &url::Url) -> Option<Sensitive<String>> {
        Some(session_mark())
    }

    /// What stands for the refresh cookie: whether the browser holds one, only
    /// the server can say.
    pub(crate) fn refresh_token(&self, _refresh_url: &url::Url) -> Option<Sensitive<String>> {
        Some(session_mark())
    }

    /// Forget the CSRF token and the user.
    pub(crate) fn clear(&self) {
        *self.held() = Held::default();
    }

    /// Note whose session the browser holds; `None` when that is not known.
    pub(crate) fn set_user(&self, user: Option<uuid::Uuid>) {
        self.held().user = user;
    }

    /// Whether a session of `user` can be the one this client signed in.
    pub(crate) fn is_of(&self, user: uuid::Uuid) -> bool {
        self.held().user.is_none_or(|held| held == user)
    }

    /// Forget the CSRF token, and keep the user.
    pub(crate) fn forget_csrf(&self) {
        self.held().csrf = None;
    }

    /// Keep the CSRF token of an answer that carries one.
    pub(crate) fn store(&self, headers: &reqwest::header::HeaderMap) {
        if let Some(token) = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
        {
            self.held().csrf = Some(token.to_owned());
        }
    }

    /// The CSRF token to echo to `base_url`, if one is known.
    pub(crate) fn csrf_token(&self, base_url: &url::Url) -> Option<String> {
        crate::wire::page_cookie(base_url, COOKIE_CSRF).or_else(|| self.held().csrf.clone())
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What stands for the access token where nobody can read it: a different value
/// after every sign-in and every refresh, so that the §9 guard can tell a
/// renewed session from a spent one. It is no credential and is never sent.
#[cfg(target_arch = "wasm32")]
fn session_mark() -> Sensitive<String> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    Sensitive::new(format!("browser session {number}"))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn url(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    fn jar_with(cookies: &[&str], at: &str) -> CookieJar {
        let jar = CookieJar::new();
        let target = url(at);
        for c in cookies {
            jar.inner.add_cookie_str(c, &target);
        }
        jar
    }

    #[test]
    fn reads_each_cookie_by_name() {
        let jar = jar_with(
            &["axiam_access=at-1; Path=/", "axiam_csrf=csrf-1; Path=/"],
            "https://axiam.example/",
        );
        let base = url("https://axiam.example/");
        assert_eq!(
            jar.access_token(&base).map(|s| s.expose().to_string()),
            Some("at-1".into())
        );
        assert_eq!(jar.csrf_token(&base), Some("csrf-1".into()));
    }

    #[test]
    fn a_missing_cookie_is_none_rather_than_an_error() {
        let jar = CookieJar::new();
        assert!(jar.access_token(&url("https://axiam.example/")).is_none());
        assert!(jar.csrf_token(&url("https://axiam.example/")).is_none());
    }

    #[test]
    fn the_refresh_cookie_is_only_visible_at_its_own_path() {
        // `axiam_refresh` is Path-scoped to /api/v1/auth/refresh. Reading the
        // jar against the base URL returns nothing (RFC 6265 path matching) —
        // the bug that once made every refresh fall back to a re-login.
        let jar = jar_with(
            &["axiam_refresh=rt-1; Path=/api/v1/auth/refresh"],
            "https://axiam.example/api/v1/auth/refresh",
        );
        assert!(jar.refresh_token(&url("https://axiam.example/")).is_none());
        assert_eq!(
            jar.refresh_token(&url("https://axiam.example/api/v1/auth/refresh"))
                .map(|s| s.expose().to_string()),
            Some("rt-1".into())
        );
    }
}
