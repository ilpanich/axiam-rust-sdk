# axiam-sdk-wasm

The AXIAM Rust SDK, compiled to WebAssembly and published to npm.

```bash
npm install axiam-sdk-wasm
```

```js
// The published package is wasm-pack's `bundler` target: webpack, Vite,
// Rollup and esbuild instantiate the module for you, so there is no `init()`
// to await. A `web`-target build, which you make yourself, does have one —
// see "Building from source".
import { AxiamWasmClient } from "axiam-sdk-wasm";

const client = new AxiamWasmClient(
  "https://axiam.example",                      // base URL
  "acme",                                       // organization slug
  "default",                                    // tenant slug
);

// OPAQUE login (RFC 9807) — the password never leaves the browser.
await client.loginOpaque("alice", "correct horse battery staple");

if (await client.can("documents:read", "3f8a…-uuid")) {
  renderDocument();
}
```

From 1.0.0 the package is stable and follows semantic versioning, in lockstep
with the `axiam-sdk` crate it is built from: `latest` names the newest stable
release, a breaking change waits for 2.0.0, and security fixes ship in `1.1.x`.

## Coming from 1.0.0-alpha31 or earlier?

Those releases spoke **SRP-6a**. AXIAM replaced SRP with **OPAQUE (RFC 9807)**
in 1.0.0-alpha34 and removed SRP from the platform entirely, so the three
methods that named it are gone rather than deprecated:

| alpha31 and earlier | now |
|---|---|
| `loginSrp(user, password)` | `loginOpaque(user, password)` |
| `srpEnrollment(identity, password, group, kdf, iterations, …)` | `await opaqueEnrollment(password)` |
| `srpAvailable()` | `opaqueAvailable()` |

`opaqueEnrollment` is asynchronous and takes only a password. It is
asynchronous because a registration record is sealed under the server's
oblivious PRF, so there is no offline computation that produces a valid one —
it performs a `register/start` round trip. It takes no identity because the
server names the credential identifier, which removes the alpha31 failure mode
where enrolling with an email produced a verifier no login could satisfy.

This is a server-side break too, not only an SDK rename: an SRP verifier cannot
be converted into an OPAQUE record, so accounts re-enroll. See CONTRACT.md §23
and the CHANGELOG for the full account.

## Which package do I want?

This is **not** a replacement for [`axiam-sdk`](https://www.npmjs.com/package/axiam-sdk),
the TypeScript SDK. They are different trade-offs:

| | `axiam-sdk` (TypeScript) | `axiam-sdk-wasm` (this) |
|---|---|---|
| Payload | ~40 KB gzipped | ~540 KB gzipped |
| Transports | REST, gRPC-web, AMQP | REST only |
| Types | native `.d.ts` | generated `.d.ts` |
| Tree-shakes | yes | no — wasm is one blob |
| Shares code with | itself | the Rust server and SDK |

Reach for this one when you want the *same* implementation the Rust SDK and
the AXIAM server run — the OPAQUE implementation, the token handling, the decision memo
are literally the same compiled code, not a second implementation that has to be
kept in agreement. Reach for the TypeScript SDK when payload size matters, which
for most web applications it does.

## What is in it

The whole exported surface, which is the REST surface a browser can use:

- `new AxiamWasmClient(baseUrl, orgSlug, tenantSlug)`,
  `AxiamWasmClient.withIds(baseUrl, orgId, tenantId)`, and `close()`
- `login`, `loginOpaque`, `verifyMfa`, `restoreSession`, `refresh`, `logout`
- `checkAccess`, `can`, `batchCheck` (with the client-side decision memo)
- `opaqueEnrollment`, `opaqueAvailable`
- `sdkVersion()`, module-level

`axiam_sdk_wasm.d.ts` ships with the package and documents each of them; that
file is generated from the Rust doc comments, so it cannot drift from the code
it describes.

## What is not, and why

| Missing | Reason |
|---|---|
| gRPC | A browser has no sockets |
| AMQP, the reactor runtime | Same |
| Actix middleware / route guards | They guard a server; there is no server here |
| Local JWKS verification, the §12 OIDC relying-party helpers | Compiled into the module but not exported across the wasm boundary: session tokens arrive as `HttpOnly` cookies, so page script never holds a token to verify locally |
| mTLS (`with_client_cert`) | The browser picks the client certificate, not page script |
| Custom CA roots (`with_custom_ca`) | The browser owns the trust store |
| TLS 1.3 minimum (CONTRACT.md §6.3) | `fetch` exposes no protocol-version knob: the floor is **enforced by the platform** (the browser's own TLS policy), not by this module (§6.3 rule 4) |
| A configurable request timeout | `fetch` has none; a request of a session is given up after 30 seconds |

The two capabilities a caller could plausibly *ask* for and silently not get —
mTLS and custom CA — return a typed error rather than being ignored, so a
misconfiguration is visible rather than a security assumption that quietly does
not hold.

## Cookies, CORS, and sessions

Tokens arrive as `HttpOnly` cookies and the browser stores them. That is
**stronger** than the native SDK's in-process jar, where `HttpOnly` means
nothing: page script, including this module, genuinely cannot read them.

So the client learns who signed in from the server's answer. After a page reload
the cookies are still there and the client is new; ask for the session:

```js
const user = await client.restoreSession();   // { userId, username, email, tenantId, orgId }
if (!user) showSignInForm();
```

An access token lives 15 minutes, and a `401` renews it with one refresh however
many calls met it. The refresh names the organization and the tenant by UUID. A
client built from slugs learns them from a sign-in or from `restoreSession()`; to
renew an expired session **after a reload** as well, keep the two ids and build the client from them:

```js
const client = AxiamWasmClient.withIds("https://axiam.example", orgId, tenantId);
```

When the session is over, every call rejects with an authentication error, also
where the server answers `403` because the CSRF cookie went with the session.

`logout()` always reaches the server, also when a sign-in was rejected here but
accepted there. If it rejects, the server may still hold the session: do not tell
the person that they are signed out, and let them try again.

### Several tabs

The browser has one set of session cookies for all tabs and all clients:

- **Somebody else signs in, in another tab.** From then on the calls of this tab
  are made, and answered, for that person (on another origin than the API's they are
  refused). The page is not told. Call
  `restoreSession()` when the tab gets the focus back, and compare `userId`:

  ```js
  document.addEventListener("visibilitychange", async () => {
    if (document.visibilityState !== "visible") return;
    const user = await client.restoreSession();
    if (user?.userId !== shown.userId) location.reload();
  });
  ```

- **Two tabs renew the session at the same moment.** A refresh token works once,
  so one of them is refused, and its `can`, `checkAccess` or `refresh` rejects
  with an authentication error although the session is alive. Before you show the
  sign-in form, call `restoreSession()`: it asks who is signed in once more.

Clients of one page take turns with sign-in, refresh and logout, but use one client
per page all the same: a sign-in on one is not seen by the other.

### Another origin

The page may be on the API's own origin, or on another origin **of the same site**
(`app.example.com` with `iam.example.com`) that is on the server's CORS list. The
server must then

- answer with `Access-Control-Allow-Credentials: true` and that exact origin,
- expose the `X-CSRF-Token` and `Retry-After` response headers, and
- allow the request headers `Content-Type`, `X-CSRF-Token` and `X-Tenant-ID`.

Where one of these is missing, the browser withholds the answer or does not send
the request at all, and the package reports a failed request. On another *site*
there is no session, because the cookies are `SameSite=Strict`.

The page cannot read the API's CSRF cookie there, so the package takes the value
from the answer to a sign-in, a refresh or `restoreSession()`. One limit remains:
after a reload, a session whose access token has expired cannot be renewed, and
`restoreSession()` gives `undefined` for it. The person signs in again. On the
API's own origin, for example behind a reverse proxy, there is no such limit.

That person only **looks** signed out. The session is still alive on the server,
its refresh cookie is still in the browser, and this page cannot end it: it has no
CSRF token to sign out with. On a shared computer this matters. Where you show the
sign-in form on another origin, also offer a link to the sign-out on AXIAM's own
origin (AXIAM's web interface, or the sign-out page you run there).

## OPAQUE in a browser: the honest limit

`loginOpaque` keeps the password inside the wasm module. A TLS-terminating proxy,
an accidentally verbose access log, or a server-side heap dump never sees it,
because the server never has it.

It does **not** protect you against a compromised AXIAM server. That server also
serves the page that loads this module, and could serve one that posts the
password instead. Browser OPAQUE defends against the infrastructure between you and
AXIAM, not against AXIAM. Do not tell your users otherwise.

### It blocks

`loginOpaque` runs the tenant's KDF — Argon2id at 19 MiB by default. That is tens
to hundreds of milliseconds of synchronous work, and the cost is the point: it
is what makes a stolen record expensive to attack offline. In a page that must
stay responsive, run this module in a Web Worker.

## Building from source

```bash
cd axiam-sdk-wasm
wasm-pack build --target web    --out-dir pkg-web    --release
wasm-pack build --target bundler --out-dir pkg-bundler --release
wasm-pack build --target nodejs --out-dir pkg-node   --release

# Always run this against what you built:
node scripts/wasm-smoke.mjs pkg-node

# Sessions, in Chromium, against a stub server or a real one
# (AXIAM_BROWSER_TEST_URL; see the head of the test file):
wasm-pack build tests/opaque-server --target nodejs --out-dir pkg --dev
cd tests/browser && npm ci --ignore-scripts && npx playwright install chromium && npm test
```

The `web` target is the one that exports a default `init()`, because nothing
instantiates the module for you there:

```js
import init, { AxiamWasmClient } from "./pkg-web/axiam_sdk_wasm.js";

await init();                                   // loads the .wasm module
```

`examples/browser-opaque-login.html` is a runnable page built on that target.

The smoke test is not optional ceremony. It imports the built artifact and
runs a complete OPAQUE exchange *through* it, because "wasm-pack
succeeded" is not evidence that the module works — see the `wasm-opt` note in
`Cargo.toml` for the concrete case where it built cleanly and was broken.

`getrandom` needs a build flag for the browser CSPRNG:

```bash
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' wasm-pack build …
```

## Versioning

This package's version tracks `axiam-sdk` exactly. `sdkVersion()` reports the
version of the crate actually compiled into the artifact you loaded, rather than
a build-time constant that could drift from it.

## Conformance

This SDK conforms to CONTRACT.md §1–§10 and §23, minus the sections that require
a transport a browser does not have (§8b AMQP, §10.2/§10.3 gRPC, §22 reactors).
