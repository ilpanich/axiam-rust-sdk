//! How a request that belongs to a session leaves, and what it is answered with.
//!
//! Natively this is `reqwest`. In a browser it is the SDK's own call of `fetch`, because
//! `reqwest` has no way to refuse a redirect there: `fetch` would follow one to any host with the
//! `X-CSRF-Token` header on it.

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use reqwest::{Error, Response};

/// The one conversion of an error of the HTTP library, applied to every request
/// and every body read before anything looks at the error: a URL can hold a
/// secret, the export token in its path or the reset token in its query, and
/// the library quotes it in the error's text and debug form.
pub(crate) trait NoUrl {
    fn no_url(self) -> Self;
}

impl<T> NoUrl for Result<T, reqwest::Error> {
    fn no_url(self) -> Self {
        self.map_err(reqwest::Error::without_url)
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) use browser::{Error, Response, after, page_cookie, send};

#[cfg(target_arch = "wasm32")]
mod browser {
    use std::time::Duration;

    use reqwest::StatusCode;
    use reqwest::header::{COOKIE, HeaderMap, HeaderName, HeaderValue};
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    /// The bound on one request, its body included: `fetch` sets none (CONTRACT.md §9 rule 10).
    const DEADLINE: Duration = Duration::from_secs(30);

    #[wasm_bindgen]
    extern "C" {
        // The globals that a page and a worker share.
        #[wasm_bindgen(js_name = fetch)]
        fn js_fetch(request: &web_sys::Request) -> js_sys::Promise;
        #[wasm_bindgen(js_name = setTimeout)]
        fn set_timeout(handler: &js_sys::Function, millis: i32) -> JsValue;
        #[wasm_bindgen(js_name = clearTimeout)]
        fn clear_timeout(id: &JsValue);
    }

    /// A request that failed without an answer, or whose answer could not be read.
    #[derive(Debug)]
    pub(crate) struct Error(String);

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for Error {}

    impl<T> super::NoUrl for Result<T, Error> {
        fn no_url(self) -> Self {
            self
        }
    }

    impl Error {
        /// As `reqwest::Error::without_url`: a `reqwest` error loses its URL
        /// on the way in, and what `fetch` says holds none.
        pub(crate) fn without_url(self) -> Self {
            self
        }
    }

    impl From<JsValue> for Error {
        fn from(value: JsValue) -> Self {
            Self(match value.dyn_ref::<js_sys::Error>() {
                Some(error) => String::from(error.message()),
                None => value
                    .as_string()
                    .unwrap_or_else(|| "the browser gave no reason".to_owned()),
            })
        }
    }

    impl From<reqwest::Error> for Error {
        fn from(error: reqwest::Error) -> Self {
            Self(error.without_url().to_string())
        }
    }

    /// Aborts the request when dropped, and before that when the deadline passes.
    struct Deadline {
        abort: web_sys::AbortController,
        timer: JsValue,
        _expire: Closure<dyn FnMut()>,
    }

    impl Deadline {
        fn new(after: Duration) -> Result<Self, Error> {
            let abort = web_sys::AbortController::new()?;
            let expired = abort.clone();
            let expire = Closure::<dyn FnMut()>::new(move || {
                expired.abort_with_reason(&"the request did not finish in time".into());
            });
            let timer = set_timeout(expire.as_ref().unchecked_ref(), millis(after));
            Ok(Self {
                abort,
                timer,
                _expire: expire,
            })
        }
    }

    impl Drop for Deadline {
        fn drop(&mut self) {
            clear_timeout(&self.timer);
            self.abort.abort();
        }
    }

    enum Body {
        Fetched(web_sys::Response, #[allow(dead_code)] Deadline),
        Reqwest(reqwest::Response),
        Read(Vec<u8>),
    }

    /// An answer. The methods are those of `reqwest::Response` that the SDK uses.
    pub(crate) struct Response {
        status: StatusCode,
        headers: HeaderMap,
        body: Body,
    }

    /// A request without a session still goes through `reqwest`.
    impl From<reqwest::Response> for Response {
        fn from(response: reqwest::Response) -> Self {
            Self {
                status: response.status(),
                headers: response.headers().clone(),
                body: Body::Reqwest(response),
            }
        }
    }

    impl Response {
        /// The answer to a request whose session is over: a `401`, which every caller already
        /// takes for one. Whatever the server said is not this session's.
        pub(crate) fn session_over() -> Self {
            Self {
                status: StatusCode::UNAUTHORIZED,
                headers: HeaderMap::new(),
                body: Body::Read(
                    b"the session was replaced or ended while the request was on the wire; \
                      its answer was discarded"
                        .to_vec(),
                ),
            }
        }

        /// This answer, and whether it is the server's refusal of the CSRF token: a `403` that
        /// says nothing about what the person may do.
        pub(crate) async fn csrf_refused(self) -> Result<(Self, bool), Error> {
            if self.status != StatusCode::FORBIDDEN {
                return Ok((self, false));
            }
            #[derive(serde::Deserialize)]
            struct Refusal {
                error: String,
                message: String,
            }
            let (status, headers) = (self.status, self.headers.clone());
            let bytes = self.bytes().await?;
            let refused = serde_json::from_slice(&bytes).is_ok_and(|body: Refusal| {
                body.error == "authorization_denied"
                    && body.message.ends_with("CSRF validation failed")
            });
            let answer = Self {
                status,
                headers,
                body: Body::Read(bytes),
            };
            Ok((answer, refused))
        }

        pub(crate) fn status(&self) -> StatusCode {
            self.status
        }

        pub(crate) fn headers(&self) -> &HeaderMap {
            &self.headers
        }

        pub(crate) async fn bytes(self) -> Result<Vec<u8>, Error> {
            match self.body {
                Body::Fetched(response, _deadline) => {
                    let buffer = JsFuture::from(response.array_buffer()?).await?;
                    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
                }
                Body::Reqwest(response) => Ok(response.bytes().await?.to_vec()),
                Body::Read(bytes) => Ok(bytes),
            }
        }

        pub(crate) async fn text(self) -> Result<String, Error> {
            Ok(String::from_utf8_lossy(&self.bytes().await?).into_owned())
        }

        pub(crate) async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, Error> {
            // The error of `serde_json` can quote the body, which can hold a secret.
            serde_json::from_slice(&self.bytes().await?).map_err(|e| {
                Error(format!(
                    "not the expected JSON at line {} column {}",
                    e.line(),
                    e.column()
                ))
            })
        }
    }

    /// Send `request` with the browser's cookies for its origin, or without them when the caller
    /// asked for none with an empty `Cookie` header, as it does natively.
    ///
    /// A redirect is followed for a `GET` only, if `follow` allows it and it stays on the origin
    /// it started from. A `GET` carries no CSRF token: it needs none.
    pub(crate) async fn send(
        mut request: reqwest::Request,
        follow: bool,
    ) -> Result<Response, Error> {
        let read = request.method() == reqwest::Method::GET;
        let without_cookies = request.headers_mut().remove(COOKIE).is_some();
        if read {
            request.headers_mut().remove("x-csrf-token");
        }

        let init = web_sys::RequestInit::new();
        init.set_method(request.method().as_str());
        init.set_credentials(if without_cookies {
            web_sys::RequestCredentials::Omit
        } else {
            web_sys::RequestCredentials::Include
        });
        init.set_redirect(if read && follow {
            web_sys::RequestRedirect::Follow
        } else {
            web_sys::RequestRedirect::Error
        });
        let headers = web_sys::Headers::new()?;
        for (name, value) in request.headers() {
            let value = value
                .to_str()
                .map_err(|_| Error(format!("the {name} header is not text")))?;
            headers.append(name.as_str(), value)?;
        }
        init.set_headers(&headers);
        if let Some(body) = request.body().and_then(reqwest::Body::as_bytes) {
            init.set_body(&js_sys::Uint8Array::from(body));
        }
        let deadline = Deadline::new(request.timeout().copied().unwrap_or(DEADLINE))?;
        init.set_signal(Some(&deadline.abort.signal()));

        let origin = request.url().origin();
        let request = web_sys::Request::new_with_str_and_init(request.url().as_str(), &init)?;
        let response: web_sys::Response = JsFuture::from(js_fetch(&request)).await?.dyn_into()?;
        if response.redirected()
            && !url::Url::parse(&response.url()).is_ok_and(|url| url.origin() == origin)
        {
            return Err(Error("redirected to another origin".to_owned()));
        }
        Ok(Response {
            status: StatusCode::from_u16(response.status())
                .map_err(|_| Error("the answer has no status".to_owned()))?,
            headers: readable_headers(&response)?,
            body: Body::Fetched(response, deadline),
        })
    }

    /// The headers the browser shows: across origins, only those the server exposes.
    fn readable_headers(response: &web_sys::Response) -> Result<HeaderMap, Error> {
        let mut headers = HeaderMap::new();
        for entry in response.headers().entries() {
            let entry: js_sys::Array = entry?.unchecked_into();
            if let (Some(name), Some(value)) = (entry.get(0).as_string(), entry.get(1).as_string())
                && let Ok(name) = HeaderName::try_from(name)
                && let Ok(value) = HeaderValue::try_from(value)
            {
                headers.append(name, value);
            }
        }
        Ok(headers)
    }

    /// The cookie `name` as this page can read it, if the page's own origin is that of `api`:
    /// elsewhere a cookie of that name belongs to somebody else. A worker reads no cookie.
    pub(crate) fn page_cookie(api: &url::Url, name: &str) -> Option<String> {
        let window = web_sys::window()?;
        let origin = window.location().origin().ok()?;
        if api.origin().ascii_serialization() != origin {
            return None;
        }
        let document: web_sys::HtmlDocument = window.document()?.dyn_into().ok()?;
        let cookies = document.cookie().ok()?;
        cookies.split(';').find_map(|pair| {
            let (held, value) = pair.trim().split_once('=')?;
            (held == name && !value.is_empty()).then(|| value.to_owned())
        })
    }

    /// Resolve after `delay`. There is no tokio timer here.
    pub(crate) fn after(delay: Duration) -> impl Future<Output = ()> + Send {
        let (send, receive) = tokio::sync::oneshot::channel();
        let done = Closure::once_into_js(move || {
            let _ = send.send(());
        });
        set_timeout(done.unchecked_ref(), millis(delay));
        async move {
            let _ = receive.await;
        }
    }

    fn millis(duration: Duration) -> i32 {
        i32::try_from(duration.as_millis()).unwrap_or(i32::MAX)
    }
}
