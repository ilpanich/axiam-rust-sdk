# axiam-sdk (Rust)

[![SDK CI — Rust](https://github.com/ilpanich/axiam-rust-sdk/actions/workflows/sdk-ci-rust.yml/badge.svg)](https://github.com/ilpanich/axiam-rust-sdk/actions/workflows/sdk-ci-rust.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-rust-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-rust-sdk?branch=main)
[![crates.io](https://img.shields.io/crates/v/axiam-sdk.svg)](https://crates.io/crates/axiam-sdk)
[![docs.rs](https://docs.rs/axiam-sdk/badge.svg)](https://docs.rs/axiam-sdk)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official Rust client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

## Package identity

- **Crate:** `axiam-sdk`
- **Repository:** [github.com/ilpanich/axiam-rust-sdk](https://github.com/ilpanich/axiam-rust-sdk)
- **Registry:** [crates.io/crates/axiam-sdk](https://crates.io/crates/axiam-sdk)
- **API docs:** [docs.rs/axiam-sdk](https://docs.rs/axiam-sdk) — built automatically by docs.rs on each release
- **License:** Apache-2.0
- **MSRV:** Rust 1.89 (`rust-version = "1.89"` in `Cargo.toml`, enforced in CI) — see [Supported Rust versions](#supported-rust-versions)

## Supported Rust versions

| | Toolchain | Why this one |
|---|---|---|
| **Floor** | 1.89 | `rust-version` in `Cargo.toml`. Exposed as `supported_versions::MIN_RUST_VERSION`. Edition 2024 sets the hard lower bound at 1.85. |
| **Newest** | `stable` | Tracked, not pinned. Exposed as `supported_versions::NEWEST_TESTED`. |

**The crate is built against the floor, and against current stable.** The gating
matrix in `sdk-ci-rust.yml` runs the full suite on **both** (D-10). Style gates —
`cargo fmt`, `clippy -D warnings` — run on stable only, deliberately: clippy's lint
set grows with every release, so running it under the pinned MSRV compiler would turn
each new lint into a spurious MSRV-job failure. The MSRV job's job is to prove the
crate still *compiles* on 1.89.

Rust enforces the floor better than most ecosystems do, and there is genuinely
nothing to preflight there: `rust-version` is a hard constraint Cargo checks during
resolution, so a consumer on an older toolchain gets a message naming this crate and
the version it needs, rather than a compile error deep in someone else's source.

The upper end has no enforcement anywhere, because there is no "maximum Rust" to
declare. Code that compiles on the MSRV keeps compiling on newer toolchains almost
always — and "almost" is where new `deny`-by-default lints and tightened inference
live. Only a build on a current toolchain settles it, which is what the `stable` leg
is for.

The upper leg tracks `stable` rather than a pinned version on purpose. Pinning would
freeze the newest end at whatever was current the day it was written and quietly stop
testing anything after that, while still looking like a two-legged matrix.
`tests/version_policy.rs` asserts it stays `stable`, along with everything else here
— and additionally that the MSRV is high enough for the declared edition, since those
two are set independently in the same file and lowering one without the other
produces a manifest promising a toolchain the edition cannot compile on.

See [`examples/version_compatibility.rs`](./examples/version_compatibility.rs).

## Stability

`axiam-sdk` 1.0.0 was the first stable release; this is 1.1.2. Its public API and the wire contract
it speaks (CONTRACT.md, the REST, gRPC and AMQP surfaces) follow semantic versioning from 1.0.0: a
breaking change waits for 2.0.0, and security fixes ship in `1.1.x`.

**What a minor release may do.** A contract record may **add a member or widen a type** with a
minor bump: a struct gains a public field, an enum a variant, a request member loses its narrower
type (1.1.0's request `user_id` went from `Option<Uuid>` to `Option<String>`). In Rust that can
break a struct literal that names every field, or code that depended on the narrower type, so
each such change is named under "Source-breaking changes" in the [change log](CHANGELOG.md).
A **removal** — of a method, a field, a variant or a type — waits for 2.0.0.

## Contract conformance

This SDK conforms to **contract 1.77** (§34.21), the security round of AXIAM 1.10.0. The clauses
change what the SDK refuses and accepts:

- **`https` only (§6).** Plaintext is refused except `http` to `localhost`, `127.0.0.0/8` or `[::1]`,
  for the base URL, the gRPC target, a JWKS and every discovered endpoint; there is no opt-out.
  `with_custom_ca` **adds** its certificates to the system roots. An HTTP client that the caller
  supplies keeps its own TLS settings.
- **`ES384` beside `EdDSA`.** The type of the key fixes the algorithm.
- **Batches (§11.2 rule 15).** `batch_check` splits a list of more than 100 checks into requests of
  at most 100, sent in order, and returns every decision or an error. An `action` or `scope` over
  256 bytes of UTF-8 is refused by the server, never cut.
- **Guards** take a resource id only as 8-4-4-4-12. This SDK has no guard that is declared on a
  type, so the inheritance rule 14 of §11.2 has nothing to apply to.
- **Second factor (§2, §5.2).** `AuthzKind::SecondFactorRequired`, `SecondFactorProof`,
  `webauthn_step_up_start` and the `*_with_proof` / `*_with_factor` methods; see
  [Account lifecycle](#account-lifecycle-and-mfa-enrolment-25).
- **Mailed links (§25.4).** A reset or verification link carries its token in the fragment
  (`#token=`), older ones in the query (`?token=`). This SDK parses no link: a page of your own
  reads the fragment first, then the query, and removes both from the address bar.
- **Revocation feed, reactor limits, manifest drift, introspection**: see the changelog.

The second-factor operations, the callback members, `email_verified` and the server-side limits need
AXIAM 1.10.0; the other rules hold against any server.

Before it, **contract 1.76** (§34.20), the client-visible changes of AXIAM 1.9.0: the
`email_templates` namespace (eight operations) and `privacy().get_oidc_consent_client()`, optional
new model members (`tokens_valid_after`, `address_history`, `link_deletion_grace_days`, and
`algorithm` on the three passkey models), discovery members that can be absent, verification against
a JWKS with several keys, a role rebind that survives a dropped `apply`, the event consumer's tenant
check, and in the browser build a page on another origin than the API. **The nine new operations
need AXIAM 1.9.0 or later.** Everything else works against an older server too.

This SDK conforms to **contract 1.75** (§34.19), which adds to 1.74 the rules the changelog lists: only
a `204` is a logout, the webhook header rules, `client_ip` on a token exchange,
`oauth2_clients().revoke_registration_token`, and provider step-up, link offers and managed links.

This SDK conforms to **contract 1.74**: CONTRACT.md §1–§13 and §6.2, §12.7, §14, §15, §17, §19, §20,
§21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §36, §37 and §38 (browser link), with §32.7 and
§33.2 signed (including §6.1 mTLS, the §10.1 minimum
local-verification set — **including rule 9, sender-constrained tokens** — and §13 webhook
signature verification). §12 is implemented in full at its 1.38 shape: all **thirteen** operations,
including the four public "Sign in with X" entry points, on the same host object
([`AxiamClient`]) as the nine that preceded them.
The MUST-level §16 (retry policy) and §18 (deterministic shutdown) are implemented and so
are not named — a MUST is not something an SDK opts into.

§27 is implemented **in full**, both halves: the 216-operation imperative surface *and*
the §27.6 declarative manifest with its §27.7 `manifest!` form. The contract asks an SDK
that ships only one half to say which; this one ships both. (The manifest has no kind for
the four namespaces contract 1.54–1.57 added, by the contract's design; `network` from contract
1.62 is a manifest namespace here — see below.)

**Manifest pruning: not offered in any namespace** (§27.10). `plan` never emits a `Delete`, so
§27.6.2 item 6 and §27.9's "with pruning on" assertion have nothing to bind here. A role
binding's `Remove` (contract 1.75, §27.6 rule 4) is not pruning: it deletes no role, subject or
resource.

§6.2, §12.7, §14, §15, §17, §19, §20, §22, §24, §25, §26, §27, §28.12, §29, §30, §31, §32, §32.7,
§33, §36 and §37 are named rather than folded into the range because they landed after this SDK already
claimed §1–§13: widening the range silently would turn a statement that was true when written
into a different claim without anyone editing it. The §21.3.1 amendment of contract 1.58 (the
seventh `mtls_endpoint_aliases` member, `backchannel_authentication_endpoint`) is decoded and
honoured on an mTLS CIBA call, and vector A is pinned as the vendored `CONTRACT.md` prints it.
"§33.2 signed" means all three algorithms — PS256, ES256 and EdDSA (contract 1.59, §34.2 P12.7).

Contract 1.69 (§34.13) adds no operation. `verify_logout_token` selects the key by the token's
`kid` and refuses a token without one as `unknown_kid` (the server signs the logout token with its
`kid` from 1.69), and the AMQP authorization requester has no opt-out for unsigned responses: it
needs a server of 1.68 or later and logs every discarded response with the routing key and its own
tenant (see "AMQP authorization requester" below). Contract 1.68 (§34.12) is carried as well:
§10.1 rules 10-12, `roles` and `scope` read only from their own claims (§11.2 rule 11) and the
signed authorization response.

Contract 1.70 (§6.2, post-quantum key exchange) is implemented on all three transports — see
"Post-quantum key exchange" below. Contract 1.71 (§34.15, ECDSA P-384 and P-521 keys) is carried
as well. Contract 1.73 (§6.3, TLS 1.3 minimum) is implemented on all three transports — see
"TLS 1.3 minimum" below. `KeyAlgorithm` gains `EcdsaP384`
and `EcdsaP521` and decodes as an open enum (a value this SDK does not know is
`KeyAlgorithm::Unknown` holding the text, as `CertificateType` is, §27.13 rule 2); the three
requests that carry it (`ca_certificates.generate`, `ca_certificates.generate_signing_ca`,
`certificates.generate`) send the new values and refuse an `Unknown` locally with a
`ValidationError`, before any request (§34.4 R-22). For a `Server` certificate a browser will
validate, choose `EcdsaP384`: browsers refuse Ed25519 and P-521 TLS leaves. The (d)/(e) TLS
posture is under "mTLS / client certificates" below.

Contract 1.66 (§34.10) adds no operation and changes no API here. A federated sign-in is bound
to the client that started it (§12.1 rule 12b): send the start and the completion of one sign-in
through the **same `AxiamClient`** — its §4 cookie jar carries the `axiam_fed_bind` cookie, and a
completion without it is a terminal `401`. The optional `reauthenticate` start input (rule 12c) is
not exposed.

Contract 1.65 (§34.9, the platform's 1.2.0) adds **native sign-in with a provider ID token** (§37:
`login_with_provider_id_token` and `native_nonce`, see below) and the **`idp_hint`** input of
`oidc_begin` and `oidc_par` (§12.1, §26.2 rule 8); it regenerates the §27 layer (`default_idp`,
`refresh_reuse_response`, `native_login`; still 202 operations). A replayed refresh token now
ends the session server-side by default (§9): this SDK's single-flight `oidc_refresh` is what
keeps one process from causing it, and the same refresh token must never be refreshed from two
places. **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`,
`list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
`FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older
server fails to decode.

Contract 1.64 (§34.8, released as 1.1.2) adds no operation. This SDK ports its one rule: the
`device_login` loop waits out a `429 rate_limit_exceeded` on a poll (§14.2 rule 9) — `Retry-After`
as a minimum, capped at the `expires_in` deadline, counted as one interval, the interval not
raised — while a single `device_poll` still raises the `OAuthProtocolError`. The amended rules
(CONTRACT.md as of axiam `21beda0` and after) are carried too: the poll's status decides — a `5xx`
is not terminal whatever its body (`500 {"error":"server_error"}` is the §2 `NetworkError`, retried
under §16 inside the poll), any `429` is the wait, and only the `400` `slow_down` raises the
interval. A refusal at `plan` names the member and the value (§27.6.2 item 4: this SDK keeps the
value).

Contract 1.63 (§34.7, released as 1.1.1) changes no operation. This SDK sends no `axiam_*` cookie
and no `X-CSRF-Token` to any `/oauth2/*` endpoint (§6.1 rule 11, §12.1 rule 3), refuses a reserved
`tenants.` / `gdpr.` audit action in `AuditEventMessage::sign` (and in `check_action`, §8), and
refuses at `plan` an open-enum profile value it cannot send (§27.6.2 item 4). It generates no DPoP
proofs, so §21.7.4's key-lifetime rule has nothing to bind here.

Contract 1.62 (§34.6, released as 1.1.0 together with 1.61 — the never-tagged 1.0.1 is folded in)
adds one management namespace and tightens a few rules. This SDK carries all of it:

- **`client.network()`** (§36, item l): the twelve operations — `list_segments`, `create_segment`,
  `get_segment`, `replace_segment`, `delete_segment`, `list_profiles`, `create_profile`,
  `get_profile`, `replace_profile`, `delete_profile`, `get_policy`, `replace_policy` — generated
  from the registry like the rest of §27. Every write names the `version` it read and is issued
  once; a `409` carries a `reason_code`, read with `AxiamError::reason_code()`. The decision route
  `POST /api/v1/network/decide` is FreeRADIUS's, not an SDK's, and has no method.
- **`network` in a manifest** (§27.6.2, items n, u, v, w): see "Declarative management" below.
- **The device grant authenticates its client** (§14.1 rule 2, items m, t): a client configured
  with a secret sends it as `client_secret` in the form body at `device_authorize` and at every
  `device_poll`, never as `Authorization: Basic`; an mTLS client presents its certificate; a public
  client sends nothing. The poll sends `client_id`; `401 invalid_client` is terminal. This SDK
  generates no DPoP proof and no `private_key_jwt` assertion.
- **A change-taking SSF form** (§32.2, item e): `SsfStreamInput::from_stream_with(&stream,
  SsfStreamChanges { .. })` sends `events_requested` and `expected_updated_at` as read and cuts
  `events_requested` to a lowered `events_allowed`; `update_stream` documents the three meanings of
  `events_requested` (item h).
- **The request `user_id` is a plain string** (§27.11 rule 5, item i) — **source-breaking**: it is
  `Option<String>` on `CreateCertificateRequest` and `SignCertificateCsrRequest`, so a malformed
  value reaches the server and its `400` is what you see. The response `Certificate.user_id` stays
  `Option<Uuid>`.
- **Already held** (items f, g): an assigned "none" never sends `null` (`Option<String>` members are
  omitted when `None`), and `expected_updated_at` is the response's own string, byte for byte.
- **Not SDK work for this SDK** (items a – d, k, o – s): the CIBA list's rate limits, the CA
  revocation row, `slow_down`, `CibaPendingList`, the threat-model entries, the counts and the
  CRL number are server or contract text.

Contract 1.61 (§34.5) is additive and clarifying — no route, no operation, one optional member
on each of three models — and this SDK carries it on its REST transport (it has no gRPC or AMQP
message that holds these models):

- **`Certificate.user_id`** (§27.11 rule 5): `Option<Uuid>` on `Certificate` and
  `GeneratedCertificate`; a UUID decodes, `null` and an absent member both read `None` ("no
  account named"), never synthesised from `metadata`. On `CreateCertificateRequest` and
  `SignCertificateCsrRequest` a `Some` is sent exactly as given and `None` leaves the key out
  (never `null`); the SDK does not judge it, the server answers `400`.
- **`SsfStreamInput.expected_updated_at`** (§32.2, §32.3 rule 4): `Option<String>`, sent exactly
  as the stream's `updated_at` was read and absent when `None`. `SsfStreamInput::from(&SsfStream)`
  sets it to the read's `updated_at` and always carries `events_requested` as read (`Some(vec![])`
  stays `[]`; omitting it would reset a receiver's narrowing to every allowed event), so an
  update built from a read is a `409` (`is_conflict()`, never retried) if the stream was written
  since — the receiver's pause or narrowing included. If you lower `events_allowed`, cut
  `events_requested` to it.
- **`CibaPendingList.total_pending`, `truncated`** (§33.3 rule 16): not modelled — the type belongs
  to the console's `GET /api/v1/ciba/requests` route, which no registry operation returns and no
  SDK drives.

Contract 1.59 and 1.60 add no section an SDK claims (1.60's §35, certificate revocation
lists, is informative and has no SDK surface): §34 records the cross-SDK review of the
1.53 – 1.58 ports, its clarifications P1 – P12 and the answers of §34.4. This SDK follows them — `SsfReceiver::poll` records no
`jti` it does not return (P1), a `replayed` refusal is acknowledged (P2), a custom
`ReplayStore` answers `Result<bool, _>` and a store that cannot answer gives no verdict (P4, as rewritten in 1.60), `ciba_await` ends on a decisive answer or any failure after a
`200` and survives a `5xx` whatever its body (P8, P9), a §16 retry inside `ciba_await` never
waits past its deadline (P10), the SSF key cache expires within ten minutes and a failed key
fetch counts toward its once-a-minute limit (P6), and an RFC 7592 update sends no list its
read lacked (P12.4). The contract 1.60 additions are carried too: `expected_updated_at` on
`ScimTargetInput` (§31.3 rule 4), `window_minutes` on notification rules, the federation
configuration's `allow_sha1_signatures` and `idp_metadata_signing_cert_pem` and its
`update_config` null rule (§27.15), a refresh's `scope` read as the token's (§12.1), and the
four revocation and introspection discovery members (§21.5).

### Contract 1.53 – 1.58 — what this SDK ships

| Section | Here |
|---|---|
| §28.12 RFC 7592 client configuration | `read_client_registration`, `update_client_registration`, `delete_client_registration` on `AxiamClient`; `ClientRegistration` |
| §29 SAML service providers | `client.saml()` — eleven generated operations, call-site notes, `ParseSamlSpMetadata::from_url` / `from_xml` |
| §30 directory | `client.directory()` — six generated operations; `bind_secret` `Sensitive`; explicit `null` on `update` |
| §31 outbound SCIM targets | `client.scim_targets()` — six generated operations; `credential` `Sensitive` |
| §32 SSF streams | `client.ssf()` — five generated operations; `authorization_header` `Sensitive` |
| §32.7 SSF receiver helper | `axiam_sdk::ssf::SsfReceiver::{verify_set, poll}` |
| §33 CIBA | `ciba_initiate`, `ciba_poll`, `ciba_await`, `ciba_handle_ping` on `AxiamClient` |
| §33.2 signed request | `CibaRequestSigner` (PS256, ES256, EdDSA; the caller's key and algorithm) |

### Contract 1.51 — what this SDK ships, and what it declines

| Contract 1.51 item | Status here |
|---|---|
| §1.1.1 `validate_token` / `introspect_token` (gRPC) | **Shipped**: `grpc::TokenGrpcClient`. Every response field, `cnf` optional, `status()` / `verify_possession()` for §10.3 rules 1–4 |
| §5.2 rule 1 acting tenant (SHOULD) | **Shipped**: `with_acting_tenant(Uuid)` / `acting_tenant(Uuid)` / `clear_acting_tenant()`. REST-only; gRPC acts on the token's tenant |
| §6.1 rules 6–10 `authenticate_device()` | **Shipped**. Rule 7 is enforced **client-side at runtime** (`AxiamError::Auth`, zero wire calls), not in the type system — see below |
| §10.1 rule 9 in the documented guard | **Shipped**, as a fix: `JwksVerifier::verify` / `AxiamUser` refuse a bound token without evidence, and accept it with `PeerCertificate` or `verify_with_proofs` |
| §27.6.1 `resources[].metadata` | **Shipped**, whole-object equality |
| §27.6.1 two-shape role binding, `inherit` | **Shipped** on groups, users and service accounts |
| §27.6.1 `service_accounts`, §27.5 rule 5 | **Shipped**; the one-time `client_secret` is on `Outcome::CreatedServiceAccount` |
| §27.13 `Server` type, `subject_alt_names`, `inherit` | **Shipped** via the regenerated surface; `CertificateType` decodes openly |
| §27.6 `webhooks` in the manifest | **Declined**: the contract names it without specifying it, and no consumer has asked for it |

**Why §6.1 rule 7 is a runtime check here.** The contract says "where the type system
can express that, it does". Rust's could, but only by making `AxiamClient` a typestate.
`AxiamClient<WithCertificate>` would change the type of every client in every caller,
and would force every builder method to be forwarded for the sake of one operation. The
SDK uses the rule's other branch instead: the call fails with `AxiamError::Auth` before
any request, and a test pins that no request is made.

**The manifest, in §27.10's terms.** This SDK is in the full tier: resources (nested),
scopes, permissions, roles, role grants, groups, users, service accounts, resource
metadata, and group/user/service-account role bindings in both shapes. `webhooks` is not
implemented. The §27.7 `#[derive(AxiamSpec)]` form has never shipped here; `manifest!`
is the declarative form.

### Retry policy (§16)

Read-only authorization checks — `check_access`, `check_access_as`, `can`, `batch_check`
— retry transient failures under the contract's normative table: **3 attempts** (1 initial
+ 2 retries), 200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`), and
`Retry-After` honored as a **floor**.

Only failures that could plausibly succeed on a second attempt are retried — transport
errors, `408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and
is surfaced after exactly one attempt.

Nothing that changes server state is ever retried. `login`, `verify_mfa`, `refresh`,
`logout`, `oidc_exchange`, `device_authorize`, `device_login`, `token_exchange` and
`oidc_revoke` all make exactly one attempt, for two independent reasons: a transient
failure *after* the server committed is indistinguishable at the client from one before
it, and their credentials are single-use, so a retry replays a spent credential into a
hard `invalid_grant`.

```rust
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme")
    .retry_enabled(false)
    .build()?;
```

There is deliberately no knob for the attempt cap, base delay or delay cap: §16.1 forbids
raising them, and eleven SDKs agreeing on one table is the point of the section.

### Deterministic shutdown (§18)

`AxiamClient::close()` releases the client's local resources. It is idempotent, and any
call afterwards fails with an `AxiamError::Network` naming the cause rather than silently
reconnecting.

**`close()` does not log out.** It never reaches the network. The server-side session
deliberately outlives the client object — that is what lets a process restart and resume —
so a `close()` that logged out would silently end every user's session on each deploy.
Call `logout()` first if ending the session is what you want.

```rust
client.close().await;                  // local teardown only
assert!(client.can("read", id, None).await.is_err());
```

After `close()` the client holds no token and no cookie.

### A change of session (§9 rules 8 to 10)

Each session has its own cookies, CSRF token and refresh. A sign-in replaces them in one step, and
only once it has succeeded: a failed or MFA-challenged sign-in leaves the earlier session as it was.
A request, retry, auto-paged listing, manifest operation or device or CIBA polling loop belongs to
the session it started under. After a sign-in, `logout()` or `close()` it sends nothing more and
returns `AxiamError::Auth` (a closed client may answer with its own error), and the answer of an
earlier session is neither stored nor memoised. A sign-in that `logout()` or `close()` overtook
returns an error and signs nobody in; `login_opaque` then sends neither its second request nor the
password of its fallback. Sign-ins are ordered by when they were started: one that
completes after a later-started one has signed the client in returns `AxiamError::Auth` and is not
adopted, while a later one that fails does not stop an earlier one; an MFA challenge that arrives
for an older sign-in is not kept either. A REST call answered `401`, `check_access` and the account
operations (`mfa_enroll`, `resend_own_verification`, `webauthn_register_start`,
`list_my_provider_links`) included, refreshes once and is sent again.

A request that carries your current password or a single-use proof (a TOTP code, a WebAuthn
`state_token`, a provider-link or federation `state`, a reset, verification, setup or
cancellation token) is sent once: its `401` is returned and starts no refresh. A redirect is
followed only for a `GET`, and only within the origin of the base URL (scheme, host and port), or
from `http` to `https` on the default ports of the same host; any other `3xx` is a
`NetworkError` without the `Location`. A browser owns its redirects: there the SDK sees the target
of one only afterwards, an answer from another origin is then an error, and no request that carries a
CSRF token is redirected.

With the credential of `authenticate_device`, `logout()` discards it, sends nothing and succeeds:
that token names no session. An application that holds a refresh token from CIBA or the device
grant ends that grant with `revoke`.

**`logout()` ends the local session whatever the server answers** (§9 rule 9): tokens, cookies and
CSRF token are dropped at once, and until the next sign-in an authenticated call fails without a
request. It then waits for a REST refresh already on the wire (bounded by the request timeout) and
signs out what that rotated. When the access token is gone or the server answers `401`, it refreshes
once for itself and sends the logout. If a refresh already on the wire fails, a `401` included, the
logout is still sent once with the access token held. Only a `204` of the logout is success: every
other answer, and a refused refresh of its own, is returned as the error. **After a failed
`logout()` do not tell the person that they are signed out**: say that the sign-out could not be
confirmed. In a browser the `httpOnly` cookies belong to the
browser; only the server's answer expires them. The browser build therefore sends the logout even
when the client knows of no session.

### Telemetry hooks (§19)

Wire metrics without this crate depending on any metrics library:

```rust
use axiam_sdk::telemetry::TelemetryEvent;

let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme")
    .telemetry_hook(|event: &TelemetryEvent| match event {
        TelemetryEvent::RequestEnd { operation, duration, outcome, .. } => {
            metrics::histogram!("axiam.request", duration, "op" => *operation, "outcome" => format!("{outcome:?}"));
        }
        TelemetryEvent::Retry { operation, attempt, .. } => {
            metrics::counter!("axiam.retry", 1, "op" => *operation, "attempt" => attempt.to_string());
        }
        _ => {}
    })
    .build()?;
```

Three properties worth knowing:

- **A hook that panics cannot fail the operation that fired it.** Telemetry is not
  permitted to fail an authorization check.
- **No event payload can carry a token.** `TelemetryEvent` has a closed field set with no
  escape hatch — this surface exists to be shipped to a metrics backend, which is the last
  place a bearer token should land.
- **Path templates, not URLs.** `/api/v1/authz/check`, never a path with ids substituted
  in, so a metric label cannot become a cardinality bomb.

One `RequestStart`/`RequestEnd` pair is emitted **per attempt**, not per logical call, so
you can count real wire calls. The `Retry` event exists because a retried-then-succeeded
operation is otherwise invisible — a slow success with no signal that the server is
failing.

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `check_access` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```rust
let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme")
    .decision_memo_ttl(Duration::from_secs(5))   // 0 = off, which is the default
    .build()?;
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added
can still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and
> immediately re-checks is the case that breaks, and it breaks silently. If that is your
> workload, leave this off.

The TTL is clamped to 5 s rather than rejected, so asking for an hour gets you 5 s. Allows
and denies are memoized identically — asymmetric caching would leak which outcome occurred
through latency. Failures are never memoized: caching a transport error as a deny would
turn a blip into a TTL-long outage. The memo is cleared on `login`, `verify_mfa`,
`refresh` and `logout`, since entries are keyed by subject rather than by session. And the
§11 route guard's fail-closed path never consults it, so an outage cannot be papered over
with a stale allow.

### §10.1 minimum local-verification set

`JwksVerifier::verify` is the documented guard entry point and applies **every** §10.1
rule on every inbound token: `alg` filtered to `EdDSA` or `ES384` before the JWKS is consulted and then decided by the key, a REQUIRED
numeric `exp`, `nbf` honoured when present, `tenant_id` asserted against the configured
tenant, `iss`/`aud` checked when configured, all under a named 60-second
`CLOCK_SKEW_LEEWAY_SECS`. The §10 `AxiamUser` extractor and the §11 `require_auth` /
`require_access` / `require_role` / `require_scope` macros (which inject that extractor) all
route through it — there is no second verification path.

Rules 10-12 (contract 1.68) refuse what is not an access token: a `typ` that is present and not
`at+jwt` (`application/` prefix and case ignored; so an access token a pre-1.67 server minted,
`typ: JWT`, is refused and its holder refreshes), any token with a `purpose` claim, and a token
with no `kid` (key selection is by `kid` only, with no single-key fallback). They apply to access
tokens only: the ID token (§12.4), the back-channel logout token (§12.7.3) and the SSF event token
are verified by their own paths, which do not run rules 10 and 11.

`AxiamUser::roles` is `Option<Vec<String>>`: `None` when the token has no `roles` claim (or one
that is not an array of strings, which does not invalidate the token; every `require_role` then
answers 403) and `Some(vec![])` for `roles: []`. `#[require_scope("a")]` stacks:
`#[require_scope("a")] #[require_scope("b")]` requires both.

Because the `/oauth2/jwks` trust anchor is **organization-wide**, a verifier used as a
route guard MUST be told which tenant it is guarding:

```rust,ignore
let verifier = JwksVerifier::new(http, &base_url)?
    .expect_tenant_id(tenant_uuid)      // §10.1 rule 4 — required, fails closed without it
    .expect_audience("axiam:user")      // §10.1 rule 6 — required as well
    .into_guard()?;                     // refuses here, at startup, without an audience
```

The audience is what this service is: `axiam:user` for people, `axiam:m2m` for machines, its own
identifier for an OAuth2 resource server. Several are accepted with `expect_audiences`, and a
service that really takes any audience of its tenant says so with `accept_any_tenant_audience()`.
The guard extractor reads `web::Data<GuardVerifier>`, the type `into_guard` returns. UMA
permission tokens (RPT) are refused unless the verifier opts in with
`accept_permission_tokens()`; an accepted one is confined to the permissions it lists.

`JwksVerifier::verify_signature_only_unchecked` is the §10.1 raw signature-only
primitive, for integrators implementing their own policy. It checks the signature and
nothing else — never use it to guard a route.

**Rule 9, sender-constrained tokens (fixed in contract 1.51).** `verify(token)` applies
rule 9 with no evidence at all, so it **refuses** any token carrying `cnf`. That includes
every §6.1 device token, which is bound to its certificate. Until 1.51 it accepted those
as bearer tokens. To accept bound tokens, give the verifier the evidence your transport
holds:

```rust,ignore
// The certificate the TLS layer verified for this connection — never a header.
let claims = verifier
    .verify_with_proofs(token, PresentedProofs {
        certificate_thumbprint: Some(&certificate_thumbprint_s256(peer_der)),
        dpop_thumbprint: None,          // or the jkt `verify_dpop_proof` returned
    })
    .await?;
```

`AxiamUser` does this by itself when the server records the peer certificate as
`middleware::PeerCertificate` in `HttpServer::on_connect`. A deployment where the
application never sees a client certificate refuses bound tokens, as detail 3 requires.

### §10.4 the session-revocation feed (contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued and has
not expired, never that the session behind it still exists. A logout or a role removal
does not reach a token already in a caller's hands until it expires — up to fifteen
minutes. The documented answer has been "route the decision through gRPC introspection
instead", which is correct and costs a round trip **per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of sessions revoked
within the last access-token lifetime. Attach a poller and the guard rejects a revoked
session within **one poll interval** instead, for one cacheable fetch per interval:

```rust,ignore
use axiam_sdk::token::revocation::RevocationFeed;

let verifier = JwksVerifier::new(http.clone(), &base_url)?
    .expect_tenant_id(tenant_uuid)
    .expect_audience("axiam:user")
    .with_revocation_feed(RevocationFeed::for_client(&client)?);
```

**It is not a control, and every property follows from that.** It is off unless you
attach one. It is never consulted over the network on the request path — `verify` reads
the held set and, when a poll is due, starts **one** background fetch whose result the *next*
caller sees; only until the first attempt has ended do callers wait, all on that fetch and for no
longer than its 5 s timeout. The held set ages out after the document's `ttl`, `ETag`,
`Retry-After` and `Cache-Control: max-age` are honoured, and three failures in a row are logged
once (`tracing` target `axiam_sdk::revocation`). `for_client` fetches with the client's own
transport, custom CA included; `new` takes a `reqwest::Client` of yours, whose TLS is then your
responsibility. And it
**never fails closed**: an unreachable feed, a non-`200`, a body that does not parse, or
an `alg` this build does not know all behave exactly as no feed at all — not as an empty
list, which would assert that nothing has been revoked and is a guard silently honouring
no revocations while appearing to honour them. Every §10.1 rule runs first and still
decides; the feed can only ever turn an accept into a reject.

A token with no `sid` — a client-credentials token, an RPT, a token exchange — is never
matched against it. There is no session behind one, and hashing `jti` instead would match
nothing while looking like it worked.

The poll interval defaults to 30 seconds and is clamped to a 15-second floor
(`RevocationFeed::with_poll_interval`); the cached set is bounded, and a document larger
than the bound is treated as unusable rather than truncated — a truncated set is a guard
that admits some revoked sessions and reports none.

See [`CONTRACT.md`](CONTRACT.md) for the full cross-language behavioral contract. It is shared
verbatim across all seven AXIAM SDKs; the copy in this repository is the authority for this
crate's behaviour.

## Features

`axiam-sdk`'s functionality is split into Cargo features so a consumer only pulls in the
dependencies for the transports/integrations it actually uses:

| Feature | Default | Enables |
|---------|---------|---------|
| `rest` | on | `AxiamClient` REST transport: `login`/`verify_mfa`/`refresh`/`logout`, the §6.1 mTLS device login `authenticate_device`, the §5.2 acting tenant (`with_acting_tenant` / `acting_tenant` / `clear_acting_tenant`), `check_access`/`can`/`batch_check`, cookie-jar session management, local JWKS (EdDSA/ES384) verification, the CONTRACT.md §12 OIDC/SSO relying-party helpers (`oidc_discover`, `oidc_begin`, `oidc_exchange`, `oidc_refresh`, `login_client_credentials`, `introspect`, `revoke`, `sso_start`, `sso_complete`, `sso_providers`, `sso_start_oauth2`, `sso_complete_oauth2`, `sso_complete_handoff`), the §12.7 logout helpers (`logout_url`, `verify_logout_token`), the §14 device grant (`device_authorize`, `device_poll`, `device_login`) and the §15 `token_exchange` |
| `grpc` | on | `AuthzGrpcClient` gRPC transport: `check_access`/`batch_check`; `UserInfoGrpcClient` gRPC `get_user_info` (OIDC identity read, CONTRACT §1.1); `TokenGrpcClient` gRPC `validate_token`/`introspect_token` (CONTRACT §1.1.1, reading `cnf` per §10.3) — all over a shared lazily-connected `tonic::Channel`, with the shared single-flight refresh guard driven on `UNAUTHENTICATED` |
| `amqp` | on | `consume(amqp_url, queue, signing_key, target, skew, handler)` closure-handler AMQP consumer with mandatory pre-handler HMAC-SHA256 verification (CONTRACT.md §8), `AuthzRequester` — signed AMQP authorization requests with verified, bound answers (CONTRACT.md §8), and `reactor_serve(config, handler)` — the CONTRACT.md §22 reactor runtime (hook events, signed in **both** directions) |
| `observability` | off | Enables `tracing` instrumentation crate-wide beyond what is always emitted regardless of this flag: the AMQP security events, the error of a role rebind nobody waits for (§27.6.1) and the Actix guard's refusals |
| — | — | `webhook::verify_webhook` (CONTRACT.md §13) has no feature of its own: it is compiled whenever `rest` **or** `amqp` is on, since both already vendor its `hmac`/`sha2`/`hex`/`subtle` inputs. With the default feature set it is always available |
| `actix` | off | The `AxiamUser` Actix-Web `FromRequest` extractor (CONTRACT.md §10 route guard). Implies `rest` (shares the same `JwksVerifier`) |
| `macros` | off | The `#[require_access]` / `#[require_auth]` / `#[require_role]` declarative authorization attribute macros (CONTRACT.md §11), plus the programmatic `middleware::RequireAccess` guard. Implies `actix` |
| `opaque` | on | CONTRACT.md §23 OPAQUE (RFC 9807): `login_opaque`, `opaque_enrollment`, `opaque_available`. Its own feature because it is the only thing in this crate that pulls an elliptic-curve stack and an Argon2/scrypt implementation — a build that will never call `login_opaque` should not carry them. Implies `rest`: OPAQUE is a login path, not a transport |
| `reactor-macros` | off | The `#[reactor_handler("...")]` attribute macro (CONTRACT.md §22.14), which binds an `async fn` to one hook event and validates the name against the §22.5 registry **at compile time**. Implies `amqp`, and deliberately not `macros`: a reactor is an AMQP daemon with no HTTP surface, so it should not pull `actix-web` in to get an attribute macro |

To build a REST-only client (no gRPC, no AMQP), disable the default feature set and opt back
into just `rest`:

```toml
[dependencies]
axiam-sdk = { version = "1.1.2", default-features = false, features = ["rest"] }
```

## Usage

```toml
[dependencies]
axiam-sdk = "1.1.2"
```

Each capability below has a complete, runnable example under [`examples/`](examples/) — they
are illustrative/compilable (reading connection details from environment variables) and do not
require a live AXIAM server to `cargo build --examples --all-features`.

### Login + MFA (`rest`)

Construct a client with a non-optional tenant identifier (CONTRACT.md §5 — there is no default
tenant) plus the organization identifier login/refresh require (CONTRACT.md §5.1 — a tenant slug
is only unique within an organization), then complete the two-phase login/MFA flow:

```rust,no_run
use axiam_sdk::client::AxiamClient;

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme")
    .build()?;

let login_result = client.login("user@example.com", "password").await?;
if login_result.mfa_required {
    client.verify_mfa("123456").await?;
}
# Ok(())
# }
```

See [`examples/login_mfa.rs`](examples/login_mfa.rs).

### REST authorization checks (`rest`)

```rust,no_run
# use axiam_sdk::client::AxiamClient;
# async fn run(client: &AxiamClient, resource_id: uuid::Uuid) -> Result<(), Box<dyn std::error::Error>> {
let decision = client.check_access("resource:read", resource_id, None).await?;
let allowed = client.can("resource:write", resource_id, None).await?;
# Ok(())
# }
```

See [`examples/rest_check_access.rs`](examples/rest_check_access.rs).

### Acting on another tenant (`rest`, CONTRACT.md §5.2 rule 1)

An **organization-level** principal (one whose record lives in the organization's
reserved tenant) acts on another tenant of the organization by sending
`X-Axiam-Tenant`. Build a handle for that tenant; the original keeps acting on its own:

```rust,ignore
let client = AxiamClient::builder()
    .base_url("https://iam.example.com")?
    .tenant_slug("organization")
    .org_slug("acme")
    .build()?;
client.login("root@acme.example", password).await?;

let prod = client.acting_tenant(prod_tenant_id)?;   // refused client-side unless organization_level
prod.groups().list(PageRequest::first(50)).await?;  // sends X-Axiam-Tenant: <prod_tenant_id>
client.groups().list(PageRequest::first(50)).await?; // sends none
```

The header is sent only when set. It changes neither `X-Tenant-ID` nor a `{tenant_id}` path
segment, and it does not reach gRPC, whose calls act on the token's tenant.

### mTLS device login (`rest`, CONTRACT.md §6.1 rules 6–10)

A device holding a certificate that is bound to a service account logs in with the
certificate alone:

```rust,ignore
let device = AxiamClient::builder()
    .base_url("https://iam.example.com")?
    .tenant_id(tenant_id)
    .with_client_cert(&cert_pem, &key_pem)?
    .build()?;
let token = device.authenticate_device().await?;   // POST /api/v1/auth/device, no body
device.can("telemetry:publish", resource_id, None).await?;
```

The token is a service-account token bound to the certificate. It works only over
connections that present that certificate, which this client does on REST and gRPC alike.
It has no refresh: call `authenticate_device()` again before `expires_in` runs out. See
[`examples/device_mtls_login.rs`](examples/device_mtls_login.rs). Not to be confused with
the RFC 8628 device grant in [`examples/device_login.rs`](examples/device_login.rs).

### gRPC authorization checks (`grpc`)

```rust,no_run
use axiam_sdk::grpc::{build_channel, GrpcChannelConfig};

# fn run() -> Result<(), Box<dyn std::error::Error>> {
let channel = build_channel("https://axiam.example.com:9443", &GrpcChannelConfig::default())?;
# Ok(())
# }
```

With the `rest` feature, build the gRPC client from the `AxiamClient`, so that both
transports are one session:

```rust,ignore
client.login("user@example.com", password).await?;
let channel = build_channel(&grpc_url, &client.grpc_channel_config())?;
let authz = AuthzGrpcClient::from_client(channel, &client, tenant_id);
```

The client's token is sent, an `UNAUTHENTICATED` answer is refreshed by the client's one
refresh (§9), and its sign-in, `logout()` and `close()` apply to the gRPC calls too.
`TokenGrpcClient::from_client` and `UserInfoGrpcClient::from_client` do the same.

`new`, which takes a `TokenManager` and a refresh closure, is for an application that holds
the tokens itself (a `grpc`-only build). That token manager is **not** the one of any
`AxiamClient`: `AxiamClient::logout` does not clear it, so call `TokenManager::clear()`, and
never give both the same refresh token.

See [`examples/grpc_check_access.rs`](examples/grpc_check_access.rs).

### OIDC / SSO relying-party helpers (`rest`)

CONTRACT.md §12 adds thirteen operations for "Login with AXIAM" (authorization-code + PKCE
against AXIAM's own OIDC provider), service-account `client_credentials` login, token
introspection/revocation, the upstream-IdP federation pair, and — as of **contract 1.38** — the
four public "Sign in with X" entry points. All are methods directly on [`AxiamClient`]
(§12.2's host rule: this SDK has no packaging constraint that would justify a second host),
configured with an OIDC `client_id`/`client_secret` on the same builder used for everything
else:

```rust,no_run
use axiam_sdk::client::AxiamClient;
use axiam_sdk::oidc::OidcBeginParams;

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_id("11111111-2222-3333-4444-555555555555".parse().unwrap())
    .oidc_client_id("my-app")
    .oidc_client_secret("my-app-secret") // omit for a public client
    .build()?;

// 1. redirect the user agent
let configuration = client.oidc_discover().await?;
let request = client.oidc_begin(&configuration, OidcBeginParams::new("https://app.example.com/cb"))?;
// …persist request.state / request.nonce / request.code_verifier in YOUR OWN session…

// 2. on the callback, having checked the returned `state` matches
// let tokens = client.oidc_exchange(OidcExchangeParams { code, code_verifier: request.code_verifier, nonce: request.nonce, redirect_uri: "https://app.example.com/cb".into(), tenant_id: None, configuration: Some(configuration) }).await?;
# Ok(())
# }
```

**The thirteen operations** (CONTRACT.md §12.2 Rust naming):

| Operation | What it does |
|-----------|--------------|
| `oidc_discover` | `GET /.well-known/openid-configuration`, cached per origin (≥5 min TTL) with single-flight de-duplication |
| `oidc_begin` | Pure, local PKCE (S256-only) + `state`/`nonce` generation and authorization-URL construction — **no network I/O** |
| `oidc_exchange` | `grant_type=authorization_code` — exchanges a code for an [`oidc::OidcTokenSet`], validating the `id_token` against the full §12.4 checklist before returning it; an answer without one is refused (`id_token_missing`) |
| `oidc_refresh` | `grant_type=refresh_token`, under a §9-conformant single-flight guard dedicated to the OAuth2 token namespace (§9 rule 5): a burst of N concurrent callers makes **exactly one** wire call and every caller receives *that* call's outcome (§9 rule 2). Distinct from and never merged with the §1 `refresh()` cookie-session path |
| `login_client_credentials` | `grant_type=client_credentials` — service-account machine-to-machine login |
| `introspect` | `POST /oauth2/introspect` (RFC 7662) — requires a confidential client |
| `revoke` | `POST /oauth2/revoke` (RFC 7009) — idempotent; a public client sends its `client_id` alone |
| `sso_start` | `POST /api/v1/auth/federation/oidc/start` — step 1 of upstream-IdP SSO |
| `sso_complete` | `POST /api/v1/auth/federation/oidc/callback` — step 2; the session arrives via `Set-Cookie` through the same §4 cookie jar every other REST call uses, and the same post-login sync `login()` runs seeds the token manager and resolves `tenant_id`/`org_id`, so `refresh()`/`logout()` work straight afterwards |
| `sso_providers` | `GET /api/v1/auth/federation/providers` — which "Sign in with X" buttons to render. The identifiers travel as **query** parameters, not a body. An **empty list is a success**, for an unknown organization, a known one with nothing configured, and a request naming no workspace at all alike (§12.1 note 9): the endpoint is shaped so it cannot enumerate organization slugs, and an SDK that told the three apart would rebuild that oracle |
| `sso_start_oauth2` | `POST /api/v1/auth/federation/oauth2/start` — step 1 through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`). PKCE is mandatory here and is generated and held **server-side** (§12.1 note 11), so this SDK computes no verifier and sends no challenge |
| `sso_complete_oauth2` | `POST /api/v1/auth/federation/oauth2/callback` — step 2 of the OAuth2 variant; same `Set-Cookie` session and same post-login sync as `sso_complete` |
| `sso_complete_handoff` | `POST /api/v1/auth/federation/handoff` — redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver on the SPA's callback URL. Valid 60 s, redeemable **once**; a `401` is terminal and is **never retried** (§12.1 note 12) — unknown, expired and already-redeemed all answer the same `401`, deliberately |

**Which start operation to call is decided by `protocol`, not by `provider_kind`** (§12.1 note
10): `OidcConnect` → `sso_start`, `OAuth2` → `sso_start_oauth2`, `Saml` → the SAML login
endpoint, which is not a §12 vocabulary operation. The server refuses a mismatch with `400`.

[`oidc::FederationProvider`] is modelled faithfully, `button_icon` (a `data:` URL, `None` for
most providers), `has_bundled_mark` and `inherited` included. Inheritance from the organization
is resolved **server-side** (§12.1 note 13): pass back the workspace and the config `id`
`sso_providers` handed you and compute nothing locally.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On the SAML and Apple
flows the identity provider never validates the SPA `redirect_uri`, so the server confines it to
its own issuer origin plus `AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal surfaces as
`AxiamError::Network` — §2's `400` row, the taxonomy's configuration/programming-error member,
as distinct from the `AxiamError::Auth` a `401` gets — and is not retried. Never build a
`redirect_uri` out of anything the identity provider supplied.

**The caller owns the login state (§12.3 rule 1).** `oidc_begin` returns `state`, `nonce` and
`code_verifier`; this SDK stores none of them. Persist all three yourself (your own HTTP session,
a database row, …) between the login redirect and the callback, or use
[`axiam_sdk::oidc::MemoryOidcStateStore`] — a ready single-process, single-use, 10-minute-TTL
reference implementation of [`axiam_sdk::oidc::OidcStateStore`] — and pass `nonce` +
`code_verifier` back into `oidc_exchange` when the code arrives. See
[`examples/oidc_login.rs`](examples/oidc_login.rs) for the full two-step flow.

The five §12.5 secret fields — `access_token`, `refresh_token`, `id_token`, `client_secret`,
`code_verifier` — are all [`Sensitive<String>`](#security-notes); `state` and `nonce` are **not**
secrets and are plain `String`s. ID-token validation accepts `EdDSA` and `ES384`, as the key decides, (rejecting `alg: none` and
every other algorithm outright) and all-or-nothing: on any failure the whole token set —
including the access and refresh tokens from the same response — is discarded and an `AuthError`
carrying one of `invalid_alg`/`unknown_kid`/`invalid_signature`/`invalid_issuer`/
`invalid_audience`/`token_expired`/`nonce_mismatch` is raised.

### AMQP consumer (`amqp`)

```rust,no_run
use axiam_sdk::amqp::{consume, consume_with_tls, AmqpTlsConfig, ConsumerTarget, EventType};
use axiam_sdk::Sensitive;

# async fn run(signing_key: Sensitive<Vec<u8>>) -> Result<(), Box<dyn std::error::Error>> {
// §8b: amqps:// only, enforced before a socket opens.
consume("amqps://guest:guest@localhost:5671", "axiam.authz.request", signing_key, ConsumerTarget { tenant_id: "<tenant uuid>", event_type: EventType::AuthzRequest }, None, |event| async move {
    println!("verified event: {event}");
})
.await?;
# Ok(())
# }

# async fn run_private_ca(signing_key: Sensitive<Vec<u8>>) -> Result<(), Box<dyn std::error::Error>> {
// For a privately-issued broker certificate — the common in-cluster case:
let tls = AmqpTlsConfig {
    ca_cert_pem: Some(std::fs::read_to_string("/etc/axiam/broker-ca.pem")?),
    ..Default::default()
};
consume_with_tls("amqps://broker.internal:5671", "axiam.authz.request", signing_key, ConsumerTarget { tenant_id: "<tenant uuid>", event_type: EventType::AuthzRequest }, None, &tls, |event| async move {
    println!("verified event: {event}");
})
.await?;
# Ok(())
# }
```

See [`examples/amqp_consumer.rs`](examples/amqp_consumer.rs). Every delivery's HMAC-SHA256
signature (CONTRACT.md §8) is verified over the received bytes before the handler runs (nothing is
re-serialized): the body must end in `,"hmac_signature":"<64 hex>"}` and carry exactly the members
of the one type the consumer is configured with (`EventType::AuthzRequest` or
`EventType::AuditEvent`), in order; the other type's layout, signed under the same tenant subkey,
is refused as `malformed` before the HMAC. Run two consumers for two queues. A verified body whose
`tenant_id` is not the consumer's own (compared as UUIDs) is discarded as `malformed` before the
replay gates, so its nonce is not recorded; a `tenant_id` in `ConsumerTarget` that is not a UUID is
refused before the broker is dialled. There is no unsigned
or lenient mode; every failure is nacked without requeue and the handler never runs. Each discard
logs exactly one `warn` event on target `axiam_sdk::security` with `timestamp`, `exchange`,
`routing_key`, `tenant_id` (the consumer's own, never read from the body) and `reason`
(`malformed`, `unsigned`, `signature`, `key_version`, `stale`, `replay`); a body that begins with a
byte-order mark or any byte but `{` is `malformed`. No signature, nonce, key or body is logged.

#### Authorization requests over AMQP (`AuthzRequester`, CONTRACT.md §8)

```rust,no_run
use axiam_sdk::amqp::{AmqpTlsConfig, AuthzRequester, AuthzRequesterOptions};
use axiam_sdk::Sensitive;
use uuid::Uuid;

# async fn run(tenant: Uuid, subkey: Sensitive<Vec<u8>>, user: Uuid, doc: Uuid) -> Result<(), Box<dyn std::error::Error>> {
// `subkey` is the tenant's AMQP subkey for key version 2 (CONTRACT.md §8.1).
let requester = AuthzRequester::connect(
    "amqps://broker.internal:5671",
    &AmqpTlsConfig::default(),
    tenant,
    subkey,
    AuthzRequesterOptions::default(),
)
.await?;
let decision = requester.check(user, "documents:read", doc, None).await?;
if decision.allowed { /* ... */ }
# Ok(())
# }
```

Each request goes out with a fresh random `correlation_id` and `nonce` and a `reply_to` naming a
private, exclusive, auto-delete queue only this requester consumes. A response is accepted only
when it verifies under your tenant's subkey over the bytes received and binds to one outstanding
request; anything else is nacked, logged and ignored while `check` keeps waiting for the genuine
answer (it times out after 10 s by default; see `AuthzRequesterOptions::timeout`). A response is
never an allow because it failed to verify. Each discarded response is logged once, at warning
level on target `axiam_sdk::security`, with `timestamp`, `exchange`, `routing_key` (the reply
queue), `tenant_id` (your own) and a `reason` of `malformed`, `unsigned`, `signature`, `tenant` or
`unknown_request`; never a signature, a nonce or anything read from the body.

The AMQP authorization requester requires an AXIAM server of 1.68 or later (contract 1.68). Such a
server signs every authorization response with the tenant's AMQP subkey and answers on the
requester's private `reply_to` queue. A server older than 1.68 ignores `reply_to` and answers,
unsigned, only on the shared `axiam.authz.response` queue, which this requester never reads:
against it every check times out. There is no option to accept unsigned responses (CONTRACT 1.69
§8): no AXIAM server sends one to a reply queue, so an unsigned response can only have been
published by someone else, and it is discarded and logged. During a rolling upgrade from a
pre-1.68 server, use REST or gRPC authorization until every replica runs 1.68 or later.

The signature proves the answer came from a holder of the tenant subkey, not
that no other service of the same tenant forged it: where several services of one tenant publish
authorization requests, keep each on its own exclusive reply queue (as above) and deny SDK
principals read access to `axiam.authz.request` at the broker.

**A broker confirm is not evidence that AXIAM saw a message** (CONTRACT.md §8, minimal
profile). A publisher confirm — including the one `reactor_serve` waits for on a reply — means
only that the broker accepted the message; it never means AXIAM decided a request or recorded
an event. A server running in the minimal profile (`AXIAM__AMQP__ENABLED=false`) reads no AMQP
queue at all: it consumes neither `axiam.authz.request` nor `axiam.audit.events`, whatever a
broker holds. Against one, use REST or gRPC (`GET /health` reports `profile: minimal` and lists
`amqp_authz` and `amqp_audit_ingestion` under `unavailable`).

#### Transport security (§8b)

`consume`, `consume_with_tls` and `reactor_serve` all require `amqps://` and check it
before opening a socket. HMAC signing (§8) gives authenticity and replay protection
*across broker hops*; TLS gives confidentiality. Both are required and neither
substitutes for the other — a signed `AuthzRequest` still names its subject, resource
and action in cleartext on an unencrypted wire.

| `AmqpTlsConfig` field | Meaning |
|---|---|
| `ca_cert_pem` | PEM bundle for a privately issued broker certificate. Omit for a publicly issued one (platform roots verify it). |
| `client_cert_pem` + `client_key_pem` | Mutual TLS toward the broker. All-or-nothing: half an identity is refused before dialling. |

There is deliberately no verification-skip option, under any name (§8b rule 4).

**Note there is no loopback exception here.** The `http://localhost` carve-out that
§6 grants the REST and gRPC base URLs does *not* extend to the broker URL: §8b rules 1
and 5 are unconditional, and the AXIAM server itself is TLS-only with no plaintext
listener for such an exception to reach.

### Reactors — AMQP extension actors (`amqp`, CONTRACT.md §22)

A **reactor** is an external process that subscribes to named hook events on the AMQP bus
and answers back — allow, deny, or a field-allow-listed mutation — inside a timeout the
server declared. It is AXIAM's answer to Zitadel Actions and Keycloak SPIs, and the
difference is the whole design: those load third-party code *into* the authorization
server, and this keeps it outside, reachable only through a signed reply schema the server
validates before it believes a word of it.

```rust,no_run
use axiam_sdk::Sensitive;
use axiam_sdk::amqp::reactor::{ReactorConfig, ReactorDecision, events, reactor_serve};

# async fn run(subkey: Sensitive<Vec<u8>>) -> Result<(), axiam_sdk::AxiamError> {
let config = ReactorConfig::builder()
    .amqp_url("amqps://reactor:secret@broker.example.com:5671")
    .tenant_id("11111111-1111-1111-1111-111111111111".parse().unwrap())
    .reactor_id("99999999-9999-9999-9999-999999999999".parse().unwrap())
    .signing_key(subkey)   // the tenant's HKDF-derived AMQP subkey, never the master key
    .build()?;

reactor_serve(config, |event| async move {
    match event.event.as_str() {
        // token.pre_issue is mutable — the `ext.` namespace, and nothing else.
        events::TOKEN_PRE_ISSUE => ReactorDecision::mutate([("ext.cost_center", "42")]),
        // login.post_auth is veto-only, plus step-up.
        events::LOGIN_POST_AUTH => ReactorDecision::deny("embargoed region"),
        _ => ReactorDecision::allow(),
    }
})
.await
# }
```

#### Binding handlers per event (§22.14)

The `match` above is the shape every multi-event reactor grows, and its `_ =>` arm —
`ReactorDecision::allow()` — answers on behalf of code that never ran. That is the defect
§22.10 rule 2 forbids the *runtime* from committing, relocated into your file where the
rule does not reach it: an operator who set `fail_closed` on the registration has it
defeated there.

`ReactorRouter` is §22.14's declarative form, in the spirit of the §11 declarative
authorization helpers:

```rust,no_run
use axiam_sdk::amqp::reactor::{ReactorDecision, ReactorRouter, events, reactor_serve};
# use axiam_sdk::amqp::reactor::ReactorConfig;
# async fn run(config: ReactorConfig) -> Result<(), axiam_sdk::AxiamError> {
let handler = ReactorRouter::new()
    .bind(events::TOKEN_PRE_ISSUE, |event| async move {
        ReactorDecision::mutate([("ext.cost_center", "42")])
    })
    .bind(events::LOGIN_POST_AUTH, |event| async move {
        ReactorDecision::deny("embargoed region")
    })
    .build()?;   // every rejected binding at once, not one per run

reactor_serve(config, handler).await
# }
```

With the `reactor-macros` feature, `#[reactor_handler]` moves the event name next to the
function it belongs to — and checks it **at compile time**:

```rust,ignore
use axiam_sdk::reactor_handler;

#[reactor_handler("token.pre_issue")]
async fn enrich_token(event: ReactorEvent) -> ReactorDecision {
    ReactorDecision::mutate([("ext.cost_center", "42")])
}

let handler = ReactorRouter::new().on::<enrich_token>().build()?;
```

`#[reactor_handler("token.pre_isue")]` does not compile. The function itself is emitted
unchanged, so it stays directly callable and directly unit-testable; the macro adds only a
marker type in the *type* namespace carrying the validated event name.

- **A misspelled event is refused when you bind it** — the router accepts only §22.5
  registry names, which is also how it refuses the three hot-path operations §22.7
  excludes: they are in no registry row. The diagnostic names the registry, never the
  exclusions.
- **An unbound event abstains** — no reply, and the registration's `failure_policy` decides
  (§22.8), exactly as it decides a timeout. Never a synthesized `allow`.
- A duplicate binding is an error rather than a silent overwrite, and `router.events()`
  feeds `default_failure_policy_for` so you can see what an unreachable reactor costs
  before you go live.

It is pure sugar: `build()` produces exactly the handler `reactor_serve` already takes. It
opens nothing, verifies nothing, signs nothing, does not filter a patch, and a handler's
own panic reaches the runtime unchanged so nothing is published.

See [`examples/reactor/`](examples/reactor/) for a complete three-hook reactor with
graceful shutdown and a telemetry hook.

#### What a delivery goes through (contract 1.77)

A body of more than 1 MiB, or nested more than 128 levels deep, is refused before anything of it is
parsed. The MAC is then checked over **the received bytes** (the body with the signature's value
replaced by `null`), and the body is decoded once: one object, no top-level name twice, `payload` an
object. Then `key_version`, the tenant, freshness and the nonce. A refusal at any step publishes
nothing, calls no handler, settles the delivery without requeue and logs one warning. A handler that
panics or outlives `timeout_ms` publishes nothing either, and the runtime goes on. An application with
its own transport calls `amqp::reactor::verify_event_bytes`; `verify_event` (a decoded `Value`)
serializes the event again and is not for received messages.

On `grant.pre_assign` read `payload.grantee_kind` and **deny a value you do not know**, as the
example's handler does.

#### The five hookable events, and their allow-lists

| Event | Mutable | Complete allow-list | Default failure policy |
|---|---|---|---|
| `token.pre_issue` | yes | the **`ext.`** namespace only | `fail_open` |
| `login.post_auth` | no | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `user.pre_update` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `grant.pre_assign` | no | — (veto only) | `fail_closed` |

An entry ending in `.` is a **namespace prefix** and needs at least one character after the
dot: `ext.` admits `ext.department` and `ext.a.b.c`, and refuses `ext.` itself, `ext`,
`extra`, `external_id` and `evil.ext.department`. So a reactor can never reach `sub`,
`aud`, `exp`, `scope` or any other standard claim — a **correctly signed** reply setting
`sub` is refused exactly as a forged one is.

Registrations that name no `failure_policy` get **the strictest default among their
events**, in either array order — `default_failure_policy_for([...])` computes it, and
"take the first event's default" is specifically what §22.8 forbids, because it lets the
order of a JSON array decide whether an unreachable fraud check passes.

#### `authz.check` is not hookable, and this SDK does not pretend otherwise

`authz.check`, `authz.check_batch` and `token.introspect` are absent from `EVENT_REGISTRY`,
from the `events` constants and from every example here (§22.7, a normative MUST NOT). A
reactor round-trip is milliseconds; the check path's budget is microseconds. An application
that needs external input on an authorization decision writes a **deny grant**, which the
engine evaluates in the hot path at hot-path cost — and there is deliberately no
client-side interceptor in this SDK offering itself as the reactor equivalent.

#### What the runtime guarantees

- **Both directions are signed.** The server signs the event with the tenant's HKDF-derived
  AMQP subkey; the reactor signs its reply with the same key. An unsigned or stale reply is
  not a weak reply — the server discards it as though the reactor had never answered. Every
  event is verified (`key_version ≥ 2`, MAC, ±300 s freshness, nonce seen-set) *before* your
  handler is called.
- **One canonicalization quirk, and it is the whole difference.** A reactor body signs
  `hmac_signature` as **`null`**, where §8's own two message types omit it. Getting this
  wrong produces a MAC that never verifies and no other symptom. It is pinned by
  server-generated vectors rather than by memory — see
  [`testdata/reactor_v2_reference_vectors.json`](testdata/reactor_v2_reference_vectors.json)
  and [`tests/reactor_vectors_test.rs`](tests/reactor_vectors_test.rs).
- **It declares no topology.** No `queue_declare`, no `exchange_declare`, no `queue_bind` —
  the server owns all three, and the transport seam this runtime is written against does
  not even offer them. A reactor that can bind is a reactor that can bind itself to
  `*.token.pre_issue` and read another tenant's issuance events.
- **It fails closed on its own errors.** A handler that panics, a body that will not decode,
  a window that has already closed: each publishes **nothing**, so the registration's
  `failure_policy` decides. Synthesizing an `allow` would override the operator's
  `fail_closed` setting from inside the library. `ReactorDecision::abstain()` is the
  explicit form of the same thing.
- **It does not filter your patch.** One forbidden key rejects the whole patch server-side;
  pruning it here would leave you believing a field was set when it was dropped. Check
  yourself with `ReactorEventSpec::patch_field_allowed` if you want to know before you send.
- **It honours `timeout_ms`.** The handler runs inside the window the server declared, and a
  reply whose window has closed is abandoned rather than published late.
- **Shutdown drains (§18).** `ReactorShutdown::trigger()` stops the runtime taking *new*
  deliveries; the event in flight finishes — handler, signature, publish — first.

#### Registering a reactor (§22.9)

Registration is a REST admin call, not part of this runtime:

```bash
curl -X POST https://axiam.example.com/api/v1/reactors \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"fraud-check","events":["login.post_auth"],"mode":"intercept","timeout_ms":500}'
```

The response's `id` is what `reactor_id(..)` takes, and the server declares the queue.
`timeout_ms` defaults to **500** and is refused outside `1…5000`; the chain's wall-clock
ceiling is **5000 ms** and the per-tenant in-flight cap is **64**. This SDK exposes those as
constants (`DEFAULT_TIMEOUT_MS`, `MAX_TIMEOUT_MS`, `DEFAULT_MAX_IN_FLIGHT`) but ships **no
typed client for the CRUD endpoints** — call them through `AxiamClient`'s HTTP surface, and
let the server validate; §22.9 explicitly warns against re-deriving `PUT` merge semantics or
the `failure_policy` re-derivation client-side.

#### Logging

The `payload`, `patch`, `reason` and `decision` are tenant business data — readable by
design, since a handler that cannot inspect the event cannot decide anything, but this
runtime never logs them at info level and yours should not either (§22.12). The signing key
is `Sensitive<Vec<u8>>`, is never logged at any level, and never appears in a reconnect
diagnostic. `nonce`, `correlation_id` and `hmac_signature` are not secrets and may be logged
for correlation.

### Actix-Web route guard (`actix`)

```rust,no_run
use axiam_sdk::middleware::AxiamUser;

async fn protected(user: AxiamUser) -> String {
    format!("hello {}", user.user_id)
}
```

See [`examples/actix_route_guard.rs`](examples/actix_route_guard.rs).

A certificate-bound token (every §6.1 device token) is accepted only when the server has
recorded the connection's verified client certificate as `middleware::PeerCertificate` in
`HttpServer::on_connect` and the token names it. With no certificate it is refused
(CONTRACT.md §10.1 rule 9).

### Declarative authorization helpers (`macros`)

The `macros` feature adds the CONTRACT.md §11 *declarative authorization
helpers* — attribute macros that place a per-endpoint AXIAM permission check
directly on an Actix-Web handler, layered on top of the §10 `AxiamUser`
extractor. They run strictly **after** authentication and issue the check for
the **request's** authenticated user (`subject_id = user.user_id`), so the
app's own (usually service-account) `AxiamClient` session is never mistaken for
the end user.

Register a `web::Data<AxiamClient>` (used to issue the check) and a
`web::Data<GuardVerifier>` (used by the extractor, built with
`JwksVerifier::into_guard`) as app data, then annotate
handlers. The client must be signed in, as an account of the application's own that
holds `authz:check_as`:

```rust,ignore
use axiam_sdk::{require_access, require_auth, require_role, require_scope};
use axiam_sdk::middleware::AxiamUser;

// Require a `read` check on the `{id}` path resource. The handler may still
// take its own `AxiamUser` to use the identity in the body.
#[require_access(action = "read", resource_param = "id")]
async fn get_document(user: AxiamUser) -> String {
    format!("user {} may read this document", user.user_id)
}

// Require an authenticated identity (no resource check).
#[require_auth]
async fn whoami() -> &'static str {
    "authenticated"
}

// Local, no-round-trip role check (not a substitute for require_access).
// Reads ONLY the token's `roles` claim and fails closed when it is absent:
// the application must request the `roles` scope for this to ever pass.
#[require_role("admin")]
async fn admin_panel() -> &'static str {
    "welcome, admin"
}

// Local check against the token's OAuth2 `scope` claim (what the client was
// granted, not who the user is).
#[require_scope("reports:read")]
async fn reports() -> &'static str {
    "reports"
}
```

`#[require_access]` also accepts `resource_id = "<uuid>"` (a static singleton
resource), `resolver = path::to::fn` (a
`fn(&HttpRequest) -> Result<Uuid, AuthzGuardError>` for body/header/composite
lookups), and an optional `scope = "…"` passed through verbatim. Errors map to
the standardized `{ "error", "message" }` JSON body: 401 `authentication_failed`
(unauthenticated), 403 `authorization_denied` (denied), 400 `invalid_request`
(unresolvable resource id), and 503 `authz_unavailable` (transport failure —
**fail closed**, never allow on error). No decision is cached.
The `401` of a refused token says `authentication failed` and nothing about why; the application
reads the reason from `AxiamExtractorError::error`, or from the log: `tracing` target
`axiam_sdk::middleware`, at `debug` for a refused token and at `warn` when the keys cannot be
fetched. A misconfigured guard answers `500` with a fixed text and logs the detail at `error`.

The attributes apply to functions only. This SDK has **no type-level guards**, so nothing is
inherited from a type or a trait (§11.2 rule 14).

For handlers that don't fit the attribute shape, the same logic is available
programmatically via `middleware::RequireAccess`:

```rust,ignore
use axiam_sdk::middleware::RequireAccess;

RequireAccess::new("read")
    .scope("confidential")
    .check(&client, &user, resource_id)
    .await?;
```

See [`examples/actix_route_guard.rs`](examples/actix_route_guard.rs).

### Device authorization grant (`rest`)

CONTRACT.md §14 (RFC 8628) — signing in a device that cannot show a browser: a TV, a
CLI, a headless commissioning tool.

```rust,ignore
let tokens = client
    .device_login(DeviceLoginParams::default(), |auth| {
        // Called BEFORE the first poll. Display it however the device can —
        // screen, QR code, e-ink panel. The SDK never prints it for you.
        println!("visit {} and enter {}", auth.verification_uri, auth.user_code);
    })
    .await?;
```

`device_authorize` and `device_poll` are also public, for an application that wants to
drive its own loop (to render a countdown, say). The polling rules are where
implementations go wrong, so they are worth stating:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one round
  and returns to the original interval will be told to slow down again, forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus nobody
  answered — the only information the device can act on.
- **Polling stops at `expires_in`**, even if the server has not yet said `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant the user
  has already approved.

**The client authenticates** (§14.1 rule 2, contract 1.62). A client built with
`.oidc_client_secret(..)` sends it as `client_secret` in the **form body** at `device_authorize`
and at every poll — never as `Authorization: Basic`, whether the client is registered
`client_secret_post` or `client_secret_basic` — and a client built with `.with_client_cert(..)`
presents its certificate and uses the `mtls_endpoint_aliases` entries. A **public** client (the
usual device) sends `client_id` and nothing else, and is not refused. The poll names its client
on every request. A failed client authentication is `401 invalid_client`: an `OAuthProtocolError`,
terminal, never retried and never through the refresh guard. This SDK produces no DPoP proof and
no `private_key_jwt` assertion, so a client registered for either cannot be driven by it.

`device_code` is `Sensitive`; `user_code` deliberately is not — it exists to be read
aloud, and wrapping it would defeat the one thing it is for.

Per §14.3 rule 4, `device_login` **returns** the token set rather than adopting it, which
matches this SDK's `login_client_credentials` posture. See
[`examples/device_login.rs`](examples/device_login.rs).

### Token exchange (`rest`)

CONTRACT.md §15 (RFC 8693) — a service holding a user's token exchanging it for a
*narrower* one before calling the next service.

```rust,ignore
let exchanged = client
    .token_exchange(TokenExchangeParams {
        scopes: Some(vec!["orders:read".into()]),
        audience: Some("orders-service".into()),
        ..TokenExchangeParams::new(Sensitive::new(user_token))
    })
    .await?;
```

Most of what this method does is refuse to be helpful, and each refusal is deliberate:

- **No default `actor_token`.** Omitting it asks for *impersonation*; the SDK will not
  quietly substitute the client's own session token and turn that into a delegation.
- **The actor token is the exchanging client's own** (§15.2 rule 9). Pass an `actor_token` the
  same client was issued — usually its own `client_credentials` token, from
  `login_client_credentials` — and the issued token's `act.sub` is that client's `client_id`.
  An actor token issued to another client, a console sign-in or a service account is answered
  `400 invalid_request` (`actor_token was not issued to the exchanging client`), which the SDK
  surfaces unchanged and neither retries nor rewrites into an impersonation.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than silently
  narrowing precisely so the caller finds out here.
- **No refresh token, ever** — `ExchangedToken` has no such field, so there is nothing to
  synthesise. Re-run the exchange.
- **No adoption.** The issued token is handed onward in one call; adopting it would
  silently re-privilege every later call this client makes. A MUST NOT, where
  `login_client_credentials` adoption is a MAY.

See [`examples/token_exchange.rs`](examples/token_exchange.rs).

#### External-IdP subject tokens (CONTRACT.md §15.7)

The same method exchanges a token minted by a **trusted external IdP** — a
partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what the
resolved AXIAM user may actually do. There is no separate operation:

```rust,ignore
let exchanged = client
    .token_exchange(TokenExchangeParams {
        subject_token_type: JWT_TOKEN_TYPE.into(), // required; named, never guessed
        scopes: Some(vec!["read:orders".into()]),
        audience: Some("https://orders.internal".into()),
        ..TokenExchangeParams::new(Sensitive::new(partner_token))
    })
    .await?;
```

- **`subject_token_type` is yours to state, and is required** (§15.1). The SDK
  never decodes the subject token to pick it, and never overrides what you
  named. There is deliberately no `Option`: a field that can hold "no answer"
  forces the SDK to have one ready, and any answer it picks is the guess §15.7
  forbids. `TokenExchangeParams::new` takes it alongside the subject token.
- **`client_ip`** is the end user's address as your backend saw it, sent as `axiam_client_ip`
  (§15.2 rule 11). It is a statement, not evidence: the server records it and decides nothing
  from it.
- **No actor token.** Delegation across a trust boundary is unsupported in v1;
  sending one is `invalid_request`, which the SDK will not work around by
  dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose description is
  `the subject token's issuer is not configured for token exchange` means *fix
  the AXIAM trust configuration*. Every other `invalid_grant` means *fix your
  token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the
  partner issuer; never strip it, and never read it as an authorization input.
  It also cannot be exchanged again — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

### Logout — RP-initiated and back-channel (`rest`)

CONTRACT.md §12.7. `logout_url` builds the redirect (pure local computation);
`verify_logout_token` validates a token the OP **pushed** to your back-channel endpoint.

```rust,ignore
let url = client.logout_url(&configuration, LogoutUrlParams::new(id_token))?;

// …and at your registered backchannel_logout_uri:
let verified = client.verify_logout_token(&logout_token, &configuration).await?;
if let Some(sid) = verified.sid {
    end_session(&sid); // that session ONLY
}
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks
the person "Do you want to sign out?". They may stay signed in, so your
`post_logout_redirect_uri` is not certain to be called.

The verifier is where the security weight sits — the input arrives unsolicited and
instructs you to terminate a session. It checks the signature, `iss`, `aud`, that
`events` carries the back-channel-logout key (**the only thing separating a logout token
from an ID token**), that `nonce` is *absent* (its presence is how an ID token gets
replayed as one), that something is named, and freshness.

It returns `sid`/`sub`/`jti` rather than a bare boolean: you have to know *which* session
to end. **Dedup on `jti` yourself** — delivery is at-least-once, so a valid token
legitimately arrives twice; the SDK has no durable store and an in-memory guard would
silently drop a real second logout after a restart.

See [`examples/logout.rs`](examples/logout.rs).

### UMA 2.0 — Protection API and ticket grant (`rest`, `actix`)

The resource-server side of User-Managed Access: register what you guard, ask the
authorization server what a caller would need, and redeem the resulting ticket.

The two runnable halves are [`examples/uma_resource_server.rs`](examples/uma_resource_server.rs)
and [`examples/uma_client.rs`](examples/uma_client.rs) — run the first, then the second
against it.

**Guarding a route so a denial is actionable** (needs `actix`):

```rust,no_run
# use axiam_sdk::client::AxiamClient;
# use axiam_sdk::middleware::{AuthzGuardError, AxiamUser, RequireAccess, UmaChallenger};
# use uuid::Uuid;
# async fn handler(client: &AxiamClient, user: &AxiamUser, id: Uuid, challenger: UmaChallenger)
#     -> Result<(), AuthzGuardError> {
RequireAccess::new("invoices:read")
    .with_uma_challenge(challenger)
    .check(client, user, id)
    .await?;
# Ok(())
# }
```

Without `with_uma_challenge` this is an ordinary §11 check and a denial is a bare 403. With
it, the guard mints a permission ticket for the action it just refused and returns
`WWW-Authenticate: UMA realm=…, as_uri=…, ticket=…` alongside the 403 — so a UMA-aware
client knows where to obtain authority instead of only being told no. The body is unchanged,
so a client that does not speak UMA sees exactly the 403 it saw before.

**It is opt-in, and that is a design decision rather than an oversight.** Emitting a
challenge means minting a credential: a wire call to the Protection API and a live ticket,
produced on a path the caller did not explicitly request. A guard that did that on every
denial by default would turn each unauthorized request into a Protection API call — a
denial-of-service amplifier pointed at your own authorization server.

**Failure is not escalation.** If minting fails — expired PAT, Protection API down, a scope
the resource never declared — the denial still surfaces as a plain 403 with no challenge. A
caller who was going to be refused is refused either way; letting an outage turn a deny into
a 500 would give it a second consequence, and letting it turn into an allow would be a
security bug.

**Consuming the challenge**, client side:

```rust,no_run
# use axiam_sdk::Sensitive;
# use axiam_sdk::client::AxiamClient;
use axiam_sdk::uma::uma_parse_challenge;

# async fn demo(client: &AxiamClient, header: &str, user_token: String)
#     -> Result<(), Box<dyn std::error::Error>> {
let challenge = uma_parse_challenge(header).ok_or("not a UMA challenge")?;
let ticket = challenge.ticket.ok_or("no ticket")?;
// Deciding whether to trust challenge.as_uri is YOUR call — parsing performed no
// exchange, deliberately (§20.3).
let rpt = client
    .uma_exchange_ticket(&ticket, &Sensitive::new(user_token))
    .await?;
# let _ = rpt;
# Ok(())
# }
```

The rest of the surface — `uma_register_resource`, the other four `rreg` operations,
`uma_request_ticket`, `uma_exchange_ticket` — plus the rules they enforce (a ticket is never
retried, the RPT is never adopted, an update replaces the scope list rather than merging it)
is documented on the [`uma`](https://docs.rs/axiam-sdk/latest/axiam_sdk/uma/) module.

### MCP resource-server helpers (`actix`, CONTRACT.md §28)

The resource-server half of the Model Context Protocol authorization handshake: publish the
RFC 9728 document that tells an MCP client which authorization server guards this resource,
and put the RFC 6750 `WWW-Authenticate` challenge on the 401 that starts its discovery.

**AXIAM is the authorization server and implements none of this.** Your MCP server is the
resource server, and this is its side. Nothing here talks to AXIAM, performs any network I/O,
or touches the SDK client's own session — all three operations are pure local computation,
like `oidc_begin` and `uma_parse_challenge`. The *client* half — parsing a challenge, fetching
a document, deciding whether to trust the authorization server it names — is deliberately not
in the SDK: a helper that read a 401 and acted on it would send a credential to whatever host
the 401 asked it to.

**It is opt-in and off by default.** With `resource_metadata_url` unset, every guard behaves
byte-for-byte as it did before §28 existed: no header on any response, no status changed, no
body changed.

**The whole integration:**

```rust,no_run
use actix_web::{App, HttpServer, web};
use axiam_sdk::middleware::{ProtectedResourceMetadataOptions, protected_resource_metadata, serve_protected_resource_metadata};
use axiam_sdk::token::JwksVerifier;

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
// 1. Describe the resource server. Validated here, at construction — before any
//    route exists and before any request is served.
let metadata = protected_resource_metadata(
    ProtectedResourceMetadataOptions::new(
        "https://mcp.example.com/mcp",
        vec!["https://axiam.example.com".to_string()],
    )
    .scopes_supported(vec!["mcp:read".to_string(), "mcp:tools".to_string()]),
)?;

// 2. Configure the verifier FROM that value rather than by retyping the strings —
//    retyping is how the guard and the document come to disagree. `expect_audience`
//    MUST be called before `with_resource_metadata_url`; the latter refuses otherwise.
let http = reqwest::Client::new();
let base = url::Url::parse("https://axiam.example.com")?;
let verifier = web::Data::new(
    JwksVerifier::new(http, &base)?
        .expect_tenant_id(uuid::Uuid::nil()) // your tenant
        .expect_audience(metadata.document.resource.clone())
        .with_resource_metadata_url(metadata.metadata_url.clone())?
        .into_guard()?,
);

// 3. Publish the document. Passing `Some(&verifier)` is what lets the SDK check
//    that the three strings agree; it refuses here if they do not.
serve_protected_resource_metadata(&metadata, Some(&verifier))?;

// `metadata` and `verifier` (a `web::Data` handle — a cheap `Arc` clone) are
// captured once and re-registered fresh in each worker's own `App`.
HttpServer::new(move || {
    App::new()
        .app_data(verifier.clone())
        .service(
            serve_protected_resource_metadata(&metadata, Some(&verifier))
                .expect("already validated above"),
        )
})
.bind(("0.0.0.0", 8080))?
.run()
.await?;
# Ok(())
# }
```

A request with no credential now gets what it needs to go and get one:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
Content-Type: application/json

{"error":"authentication_failed","message":"..."}
```

and the document it points at answers without a credential:

```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://axiam.example.com"],
  "scopes_supported": ["mcp:read", "mcp:tools"],
  "bearer_methods_supported": ["header"]
}
```

**The path is derived from the resource, not chosen.** RFC 9728 §3.1 inserts
`/.well-known/oauth-protected-resource` between the authority and the path, so
`https://mcp.example.com/mcp` publishes at `/.well-known/oauth-protected-resource/mcp` and
`https://mcp.example.com` at the bare well-known path. A trailing slash is carried through
rather than trimmed — it is part of the identifier the client compares, and two resources
that differ only by it are two resources. Exactly one route is registered; a deployment
fronting several resources calls `serve_protected_resource_metadata` once per resource.

**Actix needs no exemption to implement, unlike Express or Fastify.** §28.3 rule 2 requires
an SDK to exempt the metadata document's path wherever the §10 guard is applied *globally* —
a requirement written for a middleware that wraps every route. [`AxiamUser`] is a `FromRequest`
**extractor** a handler opts into by declaring it as a parameter, never a blanket `App::wrap`,
so the route `serve_protected_resource_metadata` returns is unauthenticated by construction: it
composes no `AxiamUser` extractor, and there is no global guard for it to be exempted *from*.

### Announcing yourself obliges you to check

**`expect_audience` is mandatory before `with_resource_metadata_url`**, and the latter refuses
otherwise, naming both. A resource server that publishes *"tokens for me carry this `aud`"* and
then does not check `aud` has published a claim it does not honour — and a token minted for a
**different** MCP server opens it. That is the confusion RFC 8707 exists to prevent, so it is
impossible to configure rather than merely discouraged:

```rust,no_run
# use axiam_sdk::token::JwksVerifier;
# fn demo(http: reqwest::Client, base: url::Url) -> Result<(), axiam_sdk::AxiamError> {
JwksVerifier::new(http, &base)?.with_resource_metadata_url("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")?;
// ValidationError: resource_metadata_url: requires expect_audience(...) to be called
// first (CONTRACT.md §28.5 rule 2) — …
# Ok(())
# }
```

With both set, a token carrying `aud: "axiam:user"` — a perfectly valid AXIAM token that
simply was not minted for this resource — is a 401, exactly like a token minted for
`https://other.example.com/mcp`.

### The 403 that asks for a scope

One class of 403 carries a challenge, and only one: a [`RequireAccess`] check that **named a
scope** whose decision came back `allowed: false` with `reason_code: "no_grant"`.

```rust,no_run
# use axiam_sdk::client::AxiamClient;
# use axiam_sdk::middleware::{AuthzGuardError, AxiamUser, RequireAccess};
# use axiam_sdk::token::JwksVerifier;
# use uuid::Uuid;
# async fn handler(client: &AxiamClient, user: &AxiamUser, verifier: &JwksVerifier, id: Uuid)
#     -> Result<(), AuthzGuardError> {
RequireAccess::new("mcp:invoke")
    .scope("mcp:tools")
    .with_resource_metadata_url(verifier)
    .check(client, user, id)
    .await?;
# Ok(())
# }
```

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:tools", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
Content-Type: application/json

{"error":"authorization_denied","message":"..."}
```

`insufficient_scope` is in the header and `authorization_denied` is in the body, and they are
not two spellings of one thing: the body is the §11 error taxonomy, unchanged, and the header
is the RFC 6750 hint. The scope named is the one the route asked for, **verbatim** — never
synthesised, never derived from `action`/`resource`, never substituted from the document's
`scopes_supported`, because where a deployment's AXIAM resource-scope names and its OAuth
scope names differ, that mapping is the operator's decision and the SDK cannot see it.

Every other 403 carries no header at all: a `RequireAccess` check with no `scope`, a
`require_role_check` failure, a §3 CSRF refusal, and — the one that matters — a decision whose
`reason_code` is `denied_by_rule`. `no_grant` means *ask for more*, which is what a challenge
invites a client to do; `denied_by_rule` means *an administrator has already decided*, and
challenging on it would send an MCP client all the way around the authorization loop to arrive
at the identical 403. An absent or unrecognised `reason_code` is not eligible either.

Where a check also carries a [`UmaChallenger`] via `with_uma_challenge` (§20.3), a successful
UMA mint wins: it is per-check opt-in and carries a live ticket for the exact authority just
refused, where this one is the generic hint. Only when §20.3 was not configured, or its mint
failed, does this challenge take over — exactly one `WWW-Authenticate` value is ever emitted.

### The challenge says only what RFC 6750 can say

Expired, not yet valid, wrong tenant, wrong audience, bad signature, an unsatisfiable `cnf`, a
`sid` in the §10.4 revocation feed — all of them are `invalid_token`, indistinguishably. The
SDK's own guard never emits an `error_description`, and adds nothing to the response that tells
them apart. It is a 401 to an unauthenticated stranger: every distinction it draws is an oracle.

`bearer_challenge` exists for the challenge you build yourself, for your own 400, and it takes
`error_description` for that reason alone. It **refuses rather than escapes**: RFC 6750
restricts every parameter to a character set that cannot contain `"` or `\`, so a value needing
an escape is a value that does not belong in a challenge.

```rust
use axiam_sdk::middleware::{BearerChallengeError, BearerChallengeOptions, bearer_challenge};

let url = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
let challenge = bearer_challenge(
    BearerChallengeOptions::new(url)
        .error(BearerChallengeError::InvalidRequest)
        .error_description("The access token is malformed")
        .scope("mcp:read mcp:tools"),
)
.unwrap();
// Bearer error="invalid_request", error_description="The access token is malformed",
//   scope="mcp:read mcp:tools", resource_metadata="https://mcp.example.com/.well-known/…/mcp"

assert!(
    bearer_challenge(BearerChallengeOptions::new(url).error_description("he said \"no\""))
        .is_err() // never a challenge containing \"
);
```

### Validation refuses; it never repairs

Every §28.2 rule is checked by `protected_resource_metadata` itself, and a violation returns
`AxiamError::Network` carrying a `ValidationError` source (§2's taxonomy, unchanged — §28 adds
no new error type). Nothing is normalised, trimmed, lowercased or re-encoded to make it pass:
that would publish a document describing a resource server that does not exist. The rules, in
one list:

| Member | Rule |
|---|---|
| `resource` | absolute URI with a scheme and an authority, **no query and no fragment**; a trailing slash is significant |
| any URL | `https`, except on `127.0.0.1`, `[::1]` or `localhost` — there is no flag, env var or debug build that widens this |
| `authorization_servers` | at least one entry, each an issuer **verbatim** (no `?tenant_id=`), no query, no fragment, no duplicates |
| `scopes_supported` | RFC 6749 `NQCHAR` tokens, order preserved, no duplicates; an empty list **omits the member** |
| `bearer_methods_supported` | exactly `["header"]` — this SDK's guard reads a bearer credential from the `Authorization` header alone |
| `resource_documentation` | an absolute URL, query and fragment permitted; omitted when absent, never `null` |

**Nothing in the document may come from a request.** `resource` and `authorization_servers` are
configuration, and this SDK offers no option to build either from the `Host` header, the
`Forwarded`/`X-Forwarded-*` family or the request URL. A document assembled from the request is
a document an attacker can point at an authorization server of their choosing — the whole
handshake redirected with one header.

### No gRPC or AMQP guard to extend

§28.5 rule 8 lets an SDK "whose guard also covers gRPC" attach the same challenge as
`www-authenticate` metadata on an `UNAUTHENTICATED` status, and forbids inventing an AMQP
equivalent outright. This SDK's `grpc` module is an outbound **client** speaking to AXIAM's own
`check_access`/`user_info` RPCs, and its `amqp` module is a Reactor **consumer** subscribing to
AXIAM's hook events — neither is a resource-server guard protecting a service *this SDK's
consumer* builds, the way [`AxiamUser`] protects one on the REST/Actix surface. There is
therefore no transport-appropriate equivalent to extend on either transport in this SDK today;
see `CHANGELOG.md` for this recorded as a structural fact about the crate's surface rather than
an omission from this port.

[`AxiamUser`]: https://docs.rs/axiam-sdk/latest/axiam_sdk/middleware/struct.AxiamUser.html
[`RequireAccess`]: https://docs.rs/axiam-sdk/latest/axiam_sdk/middleware/struct.RequireAccess.html
[`UmaChallenger`]: https://docs.rs/axiam-sdk/latest/axiam_sdk/middleware/struct.UmaChallenger.html

### Webhook signature verification (`rest` or `amqp`)

AXIAM signs every webhook delivery:

```text
X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
```

`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server signs with
the new and the previous secret until the grace window ends, so a version may occur twice. `verify_webhook`
compares in constant time and applies a two-sided 300-second freshness window (CONTRACT.md §13).

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later, switch on
`require_v2`: without it, somebody who captured a delivery can strip the new signature and replay the body for up
to five minutes under another delivery id.

```rust,ignore
use actix_web::{HttpRequest, HttpResponse, web};
use axiam_sdk::Sensitive;
use axiam_sdk::webhook::{WebhookVerifyOptions, verify_webhook};

async fn receive(req: HttpRequest, body: web::Bytes) -> HttpResponse {
    let secret = Sensitive::new(std::env::var("AXIAM_WEBHOOK_SECRET").unwrap());
    let header = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("");

    let opts = WebhookVerifyOptions::new()
        .event_type(header("X-Axiam-Event"))
        .delivery_id(header("X-Axiam-Delivery"))
        .timestamp_header(header("X-Axiam-Timestamp"))
        .require_v2(true); // AXIAM 1.8.0 or later

    // `body` is the UNPARSED request body — see the warning below.
    match verify_webhook(&secret, header("X-Axiam-Signature"), &body, &opts) {
        Ok(event) => {
            // Set only when v2 was verified: deduplicate on (this webhook, delivery id).
            let key = event.delivery_id.map(|id| format!("orders-webhook:{id}"));
            if let Some(key) = &key {
                // Atomic set-if-absent with a short lease.
                if !try_claim(key, Duration::from_secs(30)).await {
                    // Done: 2xx, without doing the work again. In progress: 503.
                    return if is_done(key).await {
                        HttpResponse::Ok().finish()
                    } else {
                        HttpResponse::ServiceUnavailable().finish()
                    };
                }
            }
            let payload: serde_json::Value = serde_json::from_slice(event.body).unwrap();
            if handle(payload).await.is_err() {
                if let Some(key) = &key {
                    release(key).await; // the retry must be able to claim it
                }
                return HttpResponse::InternalServerError().finish(); // let it retry
            }
            if let Some(key) = &key {
                mark_done(key, Duration::from_secs(24 * 3600)).await; // only after the work succeeded
            }
            HttpResponse::Ok().finish()
        }
        // Never echo the error back to the sender.
        Err(_) => HttpResponse::Unauthorized().finish(),
    }
}
```

> **⚠ Pass the raw body bytes.** `verify_webhook` takes `&[u8]` deliberately.
> Parsing the body into JSON and re-serializing it changes key order and
> whitespace, so the recomputed MAC covers different bytes than the server
> signed and **every genuine delivery is rejected**. Capture the untouched body
> (`web::Bytes`, `axum::body::Bytes`, `hyper::body::to_bytes`, …), verify, then
> parse.

> **Deduplication.** The SDK ships no store. The key is the webhook plus `delivery_id`, only from a result
> verified with `v2`. A key that is **done** is answered `2xx` without doing the work again. One that is
> **in progress** is answered `503`, so that the sender tries again. A **new** one is claimed atomically with a
> short lease (set-if-absent, for example Redis `SET NX PX`), then the work is done, then the key is marked done
> and kept at least as long as the webhook retries and never under 24 hours; release it on failure. The server
> retries at most `retry_policy.max_retries` times (5 by default, possibly 0), so the lease must be shorter than
> the retry time that remains. Never key on the signature, `t` or the body. With a `v1` result there is no safe
> key. Give each webhook its own secret.
>
> **Event type after `v1`.** `event_type` is then the string member `event` of the signed body, and AXIAM's user
> events have no such member, so expect none. Do not read the `X-Axiam-Event` header in its place: `v1` does not
> sign it, and somebody who captured a delivery could change it (for example `user.created` to `user.deleted`).
> Upgrade the server to AXIAM 1.8.0 first; then `v2` signs the type.

The `tolerance` (default 300 s) and a `now` injection seam for tests are both on
`WebhookVerifyOptions`.

## WebAuthn and passkeys (§24)

A passkey ceremony is **two exchanges stacked**: one with an *authenticator*,
which needs a platform API, and one with *AXIAM*, which is four ordinary JSON
round trips. The native build has no authenticator, so it ships the second half.

That is not a consolation prize. A Rust service completing a ceremony that ran on
an Android or iOS handset is the relying party exactly as a browser is — and
§24.6b rule 2 forbids the alternative outright: an SDK must not emulate an
authenticator in software, because a "credential" held in process memory is not a
second factor. `axiam-sdk-wasm` is the one build that *does* reach an
authenticator, through `web-sys`.

### The three-step shape

```rust
let challenge = client.webauthn_discoverable_start(None).await?;

// The JSON form every platform authenticator API takes (§24.6a) — the exact
// string Android's CreatePublicKeyCredentialRequest and a browser's
// parseCreationOptionsFromJSON() both want.
let response_json = your_device_channel(&challenge.request_json())?;

let session = client
    .webauthn_discoverable_finish(
        &challenge.state_token,
        webauthn_response_from_json(&response_json)?,
    )
    .await?;
```

The client is authenticated when that returns — §24.3 rule 1 is not a "MAY
adopt". `webauthn_register_start`/`_finish` and
`webauthn_authenticate_start`/`_finish` follow the same shape, for enrolling a
credential and for a passkey used as a second factor after `login()` set
`mfa_required`.

The challenge is a `serde_json::Value`, not a modelled struct — precisely so
there is nothing to normalize through. `webauthn_response_from_json` takes the
platform's own string; making a caller model one as a Rust struct this SDK
immediately re-serializes is three chances to corrupt a signed buffer in service
of nothing.

### What the SDK will not do

**It never adjusts an option.** The server generates the challenge and chooses
`residentKey`, `userVerification`, the attestation conveyance, the exclusion list
and the timeout; this SDK carries all of it through unchanged and posts the
answer back unchanged. Not because those fields are hard — because they are not,
and relaxing `userVerification` to `"preferred"` because a test authenticator
kept prompting weakens a ceremony the server believes it configured. The server
cannot catch it: an assertion produced under weaker options is a valid assertion.

**It never parses `state_token`.** It is opaque, it is `Sensitive`, and it goes
straight back to the matching `*_finish`.

### Classifying a device's failure

Every platform reports a ceremony failure as one opaque type whose only
machine-readable part is a name — so a handset can relay just that name, and a
Rust service can turn it into the same five outcomes a browser would see:

```rust
let failure = WebauthnFailure::classify(name_relayed_by_the_device);
if failure == WebauthnFailure::AlreadyRegistered {
    // the only outcome whose remedy is "use a different device"
}
show(failure.message());
```

`Cancelled` covers **both** an explicit refusal and a silent timeout. The
WebAuthn spec deliberately refuses to distinguish them, because telling a website
which one happened leaks whether an authenticator was present — so the copy does
not accuse anyone of cancelling, and the distinction must not be recovered by
timing the call.

### Two error rows that are not the generic mapping

- A **`403` on `webauthn_register_finish`** is the tenant's attestation policy
  refusing *this authenticator* — an AAGUID that is not allow-listed, a missing
  FIDO certification, a revoked status — not a permission problem with the user.
  The policy message survives into `AxiamError::Authz`, because it is the only
  way the person holding the key learns a different one would work.
- A **`503` on `webauthn_register_start`** means attestation is required and the
  FIDO metadata service has no usable snapshot. A server configuration state, not
  a transient failure, and deliberately **not** retried.

Worked example: [`examples/webauthn_relying_party.rs`](examples/webauthn_relying_party.rs).

## Account lifecycle and MFA enrolment (§25)

§1 locks the *middle* of an account's life — `login`, `verify_mfa`, `refresh`,
`logout` all assume an account that already exists, is verified, and already has
its second factor. These nine operations are how it gets there.

```rust
let enrolment = client.mfa_enroll().await?;
render_qr(enrolment.totp_uri.expose());
let enabled = client.mfa_confirm(code_typed_by_user, None).await?;
```

`secret_base32` and `totp_uri` are both `Sensitive`, and the URI is the one that
matters: it *is* `otpauth://…?secret=…`, so it contains the secret it sits beside.
Wrapping only the secret would have wrapped nothing — the URI is the field that
actually reaches a log, because it is the field you hand to a QR renderer.

### A second factor on the account (contract 1.77)

An account that has an authenticator app, a passkey or a security key proves it for every change of
its sign-in factors and provider links. Without the proof the error is `AxiamError::Authz` with
`kind: AuthzKind::SecondFactorRequired`; the client stays signed in and nothing was spent. Ask the
person, then repeat the call with the first proof **and** the factor:

```rust
let first = LinkProof::password(password); // or LinkProof::step_up_token(token)
let factor = SecondFactorProof::totp(code);
// or a passkey: sign `webauthn_step_up_start()` (§24.6), then
// SecondFactorProof::webauthn(challenge.state_token, response)
client.mfa_confirm_with_proof(new_app_code, Some(&first), Some(&factor)).await?;
```

The same pair goes to `webauthn_register_finish_with_proof` and to
`users().delete_mfa_method_with_proof` / `reset_mfa_with_proof` on the own account; provider links
have `*_with_factor`. Every proof works once, and no request that carries one is sent again. An
account whose password a directory holds sends that password for every factor, the first included.

## Linking a sign-in provider (§38, contract 1.74)

Four operations on `AxiamClient` link a provider to the account of the person who is **signed in**
(console sign-in only: a token minted for an OAuth2 client is refused `403`, and the SDK does not
try another credential). The SDK does not run the browser leg: it returns `authorize_url` and
`state`, and the application sends the browser there.

```rust
let start = client
    .start_provider_link(provider_id, "https://app.example/cb", &password, None)
    .await?;
// send the browser to start.authorize_url; at the callback:
let result = client.complete_provider_link(&start.state, &code).await?;
println!("linked {}", result.link.external_account); // also when already_linked
```

Start and complete must use **the same client**: the start response sets the
`__Host-axiam_fed_bind` cookie in its jar. Nothing here is retried. `list_my_provider_links` and
`unlink_provider(link_id, &password)` complete the set; `users().invite_provider_link` is the
administrator's invitation. The native ID-token link (§38 row 3) is not implemented (MAY).

§38.6 posture: Rust | MUST — implemented | MAY — not implemented | MUST — implemented.

### Step-up, the choice of proof and link offers (contract 1.75)

The operations above are unchanged; these are added.

- **Your own callback page (contract 1.77).** Serve it at the address the configuration names for the
  provider, and pass the last path segment and the returned `iss` as a `CallbackReturn` to
  `sso_complete_with_return`, `sso_complete_oauth2_with_return`,
  `complete_provider_link_with_return` or `complete_provider_link_step_up_with_return`.

- **One proof, chosen by you.** `start_provider_link_with_proof` and `unlink_provider_with_proof` take a
  `LinkProof`: `LinkProof::password(...)` or `LinkProof::step_up_token(...)`. The SDK never picks one, keeps one
  or starts a step-up after a `403`.
- **Step-up.** `list_my_provider_links` says how the account confirms a change (`step_up`, per link
  `can_step_up`, and `first_password` when it cannot). An account without a password calls
  `start_provider_link_step_up`, sends the browser to `authorize_url`, and passes `state` and `code` from the
  return to `complete_provider_link_step_up` on the same client.
- **Errors.** A `403` is an `AxiamError::Authz` with `error_code()` `step_up_required` or
  `step_up_unavailable`, `reason_code()` and `server_message()`. Whether an account without a password can set
  one by 'forgot password' depends on its providers. Show the server's message, or use `first_password`; do not
  add advice of your own.
  What a person can do next depends on the reason code: `sign_in_too_old`, sign out at the provider and try
  again; `sign_in_time_missing` or `provider_cannot_prove_sign_in`, another linked provider or a password (set
  with an administrator's help); `managed_by_provider`, only an administrator. A step-up return may carry
  `error` instead of `code` (`another_identity`, `sign_in_time_missing`, `sign_in_too_old`, `provider_error` or
  the provider's own): an open set. A refused completion uses up its `state`, and a step-up start for an account
  that has a password is answered `400`.
- **Managed accounts.** `MyProviderLinks::managed` is `true` when a provider manages the account: it changes
  none of its links itself, and the server says so with `403` `managed_by_provider`. Show the server's message
  and offer no other way. The SDK refuses nothing locally: an administrator's invitation still works.
- **Link offers.** A federation sign-in (`sso_complete`, `sso_complete_oauth2`, `sso_complete_handoff`) whose
  address already has an account is still refused with `409`; `AxiamError::link_offer()` may now carry an offer.
  `get_provider_link_offer` describes it, `decline_provider_link_offer` deletes it and
  `accept_provider_link_offer` links it after an ordinary sign-in on the same client, second factor included. An
  offer does not mean that the account has a password. The SDK never signs in, accepts or declines on its own.
  If your application has its own callback page instead (the SAML and Apple returns), read `axiam_link_offer`
  beside `error=account_exists`, comparing `state` first.

```rust
let Err(refused) = client.sso_complete(params).await else { return Ok(()) };
let Some(offer) = refused.link_offer().cloned() else { return Err(refused) }; // an ordinary refusal
let who = client.get_provider_link_offer(&offer).await?;
// Show who.provider_name and BOTH who.external_name and who.external_account
// before asking for a password.
client.login(&who.email, &password).await?; // and verify_mfa if asked
let linked = client.accept_provider_link_offer(&offer, None).await?;
```

A `409` with `reason_code()` `signed_in_to_another_account` leaves the offer valid: sign in with the other
account on the same client. Do not call `logout` first; it clears every cookie, the offer's browser binding
included. `link_offer_invalid` means the offer is gone: start the provider sign-in again.

`mfa_confirm` and `webauthn_register_finish` take a trailing optional `current_password`
(§5.2 rule 4): required by the server once the account already has a confirmed factor.

### `login()` has a third outcome

`LoginResult` gains `mfa_setup_required` and `setup_token`. The server has always
been able to answer `403 mfa_setup_required` for an account in a tenant that
requires MFA; it used to reach you as `AxiamError::Authz`, saying you lacked
permission to log in when what the server said was recoverable.

```rust
let result = client.login(email, password).await?;
if result.mfa_setup_required {
    let setup_token = result.setup_token.as_ref().expect("populated by §25.2 rule 1");
    let enrolment = client.mfa_setup_enroll(setup_token).await?;
    render_qr(enrolment.totp_uri.expose());
    client.mfa_setup_confirm(setup_token, code).await?;   // completes the login
}
```

Additive here rather than a new type, because `LoginResult` has always been one
struct with flags rather than a discriminated enum — so nothing that reads
`mfa_required` today has to change. A genuine authorization refusal is still
`AxiamError::Authz`: the branch is matched on the body's discriminant, not the
`403` alone.

#### A passkey or security key instead of TOTP (contract 1.45)

`webauthn_setup_register_start` / `webauthn_setup_register_finish` are the
WebAuthn twin of `mfa_setup_enroll` / `mfa_setup_confirm` — a tenant that
requires MFA no longer limits a new user's first factor to TOTP:

```rust
let result = client.login(email, password).await?;
if result.mfa_setup_required {
    let setup_token = result.setup_token.as_ref().expect("populated by §25.2 rule 1");
    let challenge = client.webauthn_setup_register_start(setup_token).await?;
    let response_json = your_device_channel(&challenge.request_json())?;
    client
        .webauthn_setup_register_finish(
            setup_token,
            &challenge.state_token,
            "My laptop",
            webauthn_response_from_json(&response_json)?,
        )
        .await?; // completes the login
}
```

Both take **no session at all** — the setup token is the only credential,
exactly as it is for the TOTP pair, and neither call attaches this client's own
session credential even when one happens to be configured (CONTRACT.md §24.1).
`webauthn_setup_register_finish` adopts credentials exactly as
`mfa_setup_confirm` does (§25.2 rule 2): the client is authenticated
afterwards, the same way, whichever factor the user chose.

### Organization-level principals (§5.2)

A completed login also reports whether the account is an **organization-level** principal
— one whose record lives in its organization's reserved tenant, so its global grants apply
in every tenant of that organization:

```rust
if result.organization_level {
    // Acts on any tenant of its organization by sending a different
    // `X-Tenant-ID` on the next request. No re-login: it already is a
    // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a principal of
exactly one tenant, and changing the header for one of those produces a `403` — so a UI
that offers the switch to everyone has turned a distinction the server made into a failure
the user discovers. `false` on a server older than contract 1.31, which is the safe
reading of absent: no cross-tenant action offered.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every deployment — so
signing in as an organization-level principal needs no new surface, only the ordinary
builder:

```rust
let client = AxiamClient::builder()
    .base_url("https://iam.example.com")?
    .tenant_slug("organization")
    .org_slug("globex")
    .build()?;
client.login("root@example.com", &password).await?;
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the `X-Tenant-ID`
header of every request after the login, so the client needs one either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can carry one,
so `tenant_slug: ""` resolves nothing — and on `/auth/opaque/login/start` it fails on the
workspace *before* the tenant's OPAQUE mode is read, so the `404` that means "OPAQUE is
not offered here" never arrives and this crate has no fallback to take. Sign-in then fails
even against a tenant with OPAQUE disabled, reported as `invalid credentials`, which sends
a user off to reset a password that works.

`build()` refuses a blank `tenant_slug` or `org_slug` so that never reaches the wire —
`""` is exactly as much of a tenant as none at all. It is checked at `build()` rather than
in `tenant_slug()`, which returns `Self` and has nowhere to put an error.

### Email verification and password reset

```rust
client.verify_email(&token, tenant_id).await?;
client.resend_verification(email, tenant_id).await?;          // anonymous caller
client.resend_own_verification().await?;                      // signed-in caller
client.request_password_reset(&PasswordResetRequest { email, ..Default::default() }).await?;
```

**There are two resends, and picking the wrong one is silent.** Use the second one
whenever you have a session.

`resend_verification` takes an address from an *unauthenticated* caller, so it answers
identically whatever happens — unknown address, already verified, over the daily limit —
and returns `Ok(())` in all of them. That constancy is the point: anything else is an
oracle for which addresses have accounts.

`resend_own_verification` is for a caller signed in to the account it is asking about. It
takes **no address at all** (the server reads it off your own record, and a parameter here
would let a session mail an arbitrary one) and it says what happened:

```rust
match client.resend_own_verification().await {
    Ok(())                                => /* minted and enqueued */,
    Err(e) if e.is_conflict()             => /* already verified, or not eligible */,
    Err(AxiamError::Network { .. })       => /* 429 — daily limit */,
    Err(e)                                => return Err(e),
}
```

A profile page that called the *first* one reports success while doing nothing, which is
the bug this pair exists to separate. This SDK does not fall back from the second to the
first on either failure — that would turn both back into a green `Ok(())` with an extra
round-trip. And `Ok(())` means *enqueued*: delivery is asynchronous and can still fail at
the provider.

`request_password_reset` returns `Ok(())` **whether or not the address exists**,
and this SDK exposes no way to tell them apart. Any signal distinguishing them —
including one inferred from timing — turns the endpoint into the account
enumeration oracle its uniform response exists to prevent.

Setting the new password takes one extra call on any tenant that might have
OPAQUE enabled, because the client has to build a registration record and cannot
know the parameters before it has a token to ask with:

```rust
let context = client.password_reset_context(&token).await?;
client.confirm_password_reset(&PasswordResetConfirmation {
    token, new_password, tenant_id,
    opaque: /* build a §23 record when context.opaque is Some */ None,
}).await?;
```

The mailed link carries the token in its fragment (see [Contract conformance](#contract-conformance)).
The context discloses no identity, and a `404` covers unknown, expired and
already-consumed without distinguishing them.

Worked example: [`examples/account_lifecycle.rs`](examples/account_lifecycle.rs).

## Pushed authorization requests (§26)

PAR (RFC 9126) moves the authorization request off the browser: the client POSTs
`scope`, `redirect_uri`, `state` and the PKCE challenge straight to AXIAM over an
authenticated back channel and puts an opaque `request_uri` in the redirect, so
what travels through the user agent is a random string that cannot be edited into
meaning something else.

Required for a FAPI 2.0 client — `profile: "fapi2"` refuses a registration that
does not set `require_par`.

```rust
let configuration = client.oidc_discover().await?;
let request = client.oidc_begin(&configuration, OidcBeginParams {
    redirect_uri: redirect_uri.clone(), scope: Some("openid profile".into()), ..Default::default()
})?;

let pushed = client.oidc_par(OidcParParams {
    request, redirect_uri: redirect_uri.clone(), scope: Some("openid profile".into()),
    tenant_id: None, configuration: Some(configuration),
}).await?;
redirect(&pushed.url);
```

`oidc_begin` still does the computing — there is no second generator for `state`,
`nonce` and PKCE — and `pushed.code_verifier` is the one it produced, so there is
exactly one value to keep.

Three things that are easy to get wrong:

1. **The endpoint answers `201`, not `200`.** RFC 9126 §2.2 specifies Created, and
   a success predicate written `== 200` treats every successful push as a failure.
2. **The authorization URL carries exactly `client_id` and `request_uri`.** The
   server *refuses* a request mixing a `request_uri` with inline authorization
   parameters rather than merging them, and re-adding them "for compatibility"
   restores the parameter-confusion attack the refusal prevents.
3. **`request_uri` is single-use and short-lived.** There is nothing to retry with
   it; the safe recovery is a fresh push. `oidc_par` is correspondingly never
   retried on a `5xx` or a transport failure — it is a POST that creates state.

Worked example: [`examples/par_login.rs`](examples/par_login.rs).

### Choosing the provider: `idp_hint` (contract 1.65)

`OidcBeginParams::with_idp_hint("google")` adds the single query parameter `axiam_idp_hint`
(a provider UUID, slug or branded kind name) so the browser goes straight to that provider.
It is checked for emptiness and 256 bytes only (a local `ValidationError`, no URL built),
never trimmed, case-folded or looked up. Under `oidc_par` the hint travels in the pushed body
and never in the redirect, which stays `client_id` and `request_uri`.

## Native sign-in with a provider ID token (§37)

A mobile or desktop app that used Google, Apple or Facebook's native SDK presents the provider's ID
token to AXIAM and gets the client's ordinary token set back. This is not token exchange.

```rust
use axiam_sdk::oidc::{ProviderIdTokenOptions, native_nonce};

// 1. A fresh pair per attempt. Give the provider's SDK `pair.hashed` as ITS nonce.
let pair = native_nonce()?;
let provider_id_token: String = /* the provider SDK's result */ todo!();

// 2. Present the token with the RAW nonce. `provider` is a UUID or the operator's slug,
//    not a kind name. Pass "openid" yourself if you want an ID token back.
let tokens = client
    .login_with_provider_id_token(
        "corp-google",
        Sensitive::new(provider_id_token),
        pair.raw,
        ProviderIdTokenOptions { scopes: Some(vec!["openid".into()]), ..Default::default() },
    )
    .await?;
```

It is **never retried** (the provider token is single-use deployment-wide, and `invalid_grant` is
one generic answer to every refusal): after any failure obtain a fresh provider token and a fresh
nonce. Neither the provider token nor the raw nonce is logged or kept, so hold the raw nonce only
for the attempt. A public client (`client_id` only) is the normal caller. The returned tokens are
returned, not adopted as the client's credential. Local refusals (empty `provider`, `id_token` or
`nonce`) are `ValidationError`s with no request sent.

## OPAQUE (§23)

`login_opaque` proves the password without sending it. What crosses the wire is
a blinded group element and a MAC, neither of which is useful to anyone who
does not already hold the account's record *and* the tenant's OPRF seed.

```rust
use axiam_sdk::AxiamClient;

let client = AxiamClient::builder()
    .base_url("https://axiam.example")?
    .org_slug("acme")
    .tenant_slug("default")
    .build()?;

// Same LoginResult as login(), including the MFA-challenge case.
let result = client.login_opaque("alice", "correct horse battery staple").await?;
if result.mfa_required {
    client.verify_mfa("123456").await?;
}
```

Fall back to `login()` when the tenant does not offer OPAQUE — that case is a
`NetworkError` naming OPAQUE, deliberately **not** an `AuthError`, so it cannot
be mistaken for a bad password:

```rust
let result = match client.login_opaque(user, password).await {
    Ok(result) => result,
    Err(e) if e.to_string().contains("does not offer OPAQUE") => {
        client.login(user, password).await?
    }
    Err(e) => return Err(e),
};
```

Do **not** fall back on any other error — and you no longer need to for the
one case where a fallback is correct. `login/start` reports the tenant's
`opaque_mode`, and CONTRACT.md §23.4 rule 7 makes `login_opaque` act on it when
the exchange fails:

- `optional` — the mid-migration state. Every account has no OPAQUE record
  until its password is next set, so a failed exchange is the ordinary case
  rather than a wrong password. `login_opaque` retries over `login()` itself
  with the same credentials and returns that call's outcome, so most of a
  tenant can still sign in.
- `required`, an unrecognised mode, or a server too old to report one — the
  failure is final and comes back as an `AuthError`. No plaintext password goes
  on the wire; `required` answers `403 opaque_required` for every principal
  anyway.

In both cases no `KE3` is ever sent once the envelope fails. `mode` is **not**
downgrade protection — a hostile server that wanted the plaintext could just
answer `404` and take the fallback above. What closes that is `required`,
server-side.

### Enrolment

The server cannot build a record — it never sees the plaintext — so one has to
be sent with any request that sets a password:

```rust
let enrollment = client.opaque_enrollment("new password").await?;
// send `enrollment` as the request's `opaque` field
```

The typed management API takes its own type for the same two values, so convert it:

```rust,ignore
request.opaque = Some(enrollment.into()); // CreateUserRequest
```

One argument, where the SRP verifier this replaces took four. There is no
`identity`, no group and no KDF: the server names the ciphersuite and the costs
in its `register/start` response, and the record binds to a credential
identifier the server chooses. It is `async` because that response has to be
fetched — OPAQUE's envelope is sealed under the server's oblivious PRF, so
there is no offline computation that produces a valid record.

### Three things worth knowing

**Nothing about the account's name matters.** The SRP version of this section
opened with a warning that the identity is always the username, because `x` was
derived over `username ":" password` and enrolling against an email produced a
verifier no login could satisfy. That whole class of mistake is gone, and so is
its consequence: a later rename no longer invalidates a credential.

**`login_opaque` blocks.** It runs the tenant's key-stretching function:
Argon2id at 19 MiB by default, tens to hundreds of milliseconds. That cost is
the point — it is what makes a stolen record expensive to attack even by
someone holding the OPRF seed — but on an async runtime, treat the call as
blocking work.

**What it does and does not protect.** A TLS-terminating proxy, an accidentally
verbose request log, or a heap dump on the server can no longer capture a
plaintext password, because the server never has one. A stolen record database
is additionally not offline-crackable without the tenant's OPRF seed, which is
the property SRP could not offer. It does **not** protect against a compromised
AXIAM server.

**This SDK does not implement OPAQUE.** CONTRACT.md §23.1 forbids it, and this
crate obeys: the protocol comes from `axiam-opaque`, the same implementation
the AXIAM server links and the other ten SDKs bind through a C ABI or
WebAssembly. That is why the `opaque` feature no longer pulls `num-bigint`, and
why the ~870 lines of group arithmetic the SRP implementation needed are gone.

## Management API (§27)

Everything above assumes a populated tenant. `login` signs a user in, `check_access` asks
about a resource, `verify_webhook` checks a delivery signature — and none of them can
create the user, declare the resource or register the webhook. `client.management` is the
part that can: **216 operations across 30 namespaces**, generated from
`management-registry.json`, which is the whole server API minus what other contract
sections own and minus organization creation and deletion (§27.0 keeps those out of reach
of a client library on purpose).

```rust
use axiam_sdk::management::PageRequest;

let page  = client.users().list(PageRequest::first(50)).await?;
let every = client.users().list_all(PageRequest::first(200)).await?;
let found = client.users().list(PageRequest::first(50).search("ada")).await?;
let role  = client.roles().get(role_id).await?;
client.roles().assign_to_user(role_id, &AssignRoleToUserRequest { user_id, resource_id: None }).await?;
```

Operations hang off **namespace handles** rather than the client. Nineteen namespaces have a
`list` and nineteen a `get`, so flattening them would need a disambiguating prefix invented
once per operation — and would bury the eight §1 methods most callers want under five times
as many they do not. Acquiring a handle performs no I/O.

Every management call goes through the same request path as §1's, so it inherits CSRF
forwarding (§3), the cookie jar (§4), the `X-Tenant-ID` header (§5), the TLS policy (§6),
single-flight refresh (§9), the retry policy (§16) and telemetry (§19). None of it is
reimplemented, and none of it can be forgotten per-operation.

Every operation needs a session except three, which also work on a client that never signed in or
has signed out: `platform().health()`, `platform().ready()` and `privacy().cancel_delete(token)`.
**`cancel_delete` needs no session**: whoever cancels a deletion may be unable to sign in. Without a
session nothing of one is sent, and a `401` starts no refresh.

### New in AXIAM 1.9.0 (contract 1.76)

```rust,ignore
use axiam_sdk::management::models::SetEmailTemplateRequest;

// The transactional mail templates, per organization and per tenant. `kind` is an
// open set; `template.kind.as_str()` gives the text of a listed one ("activation", "password_reset", ...); `set_*` replaces all three texts.
let templates = client.email_templates().list_tenant(tenant_id).await?;
client.email_templates().set_tenant(tenant_id, "password_reset", &SetEmailTemplateRequest {
    subject, html_body, text_body,
}).await?;
client.email_templates().delete_tenant(tenant_id, "password_reset").await?; // back to inherited

// What a consent screen may show about a client, for the signed-in person.
let info = client.privacy().get_oidc_consent_client(client_id, None).await?;
```

An older server answers these `404`. Text passed into a path (`kind`, a token, a `client_id`) is
percent-encoded, and `""`, `"."` and `".."` are refused before a request is sent.

The new model members are optional and absent from an older server. `algorithm` is an open set of
strings. `AccountLockReport::address_history` is personal data: it is empty when absent and left out
of `Debug`. `DirectoryConfig::link_deletion_grace_days` is carried by the read-modify-write
conversion, so a replace does not reset it to the default.

`service_accounts().rotate_secret()` on the account this client itself is signed in as (the §6.1
device token) drops that token: it ended with the old secret. Sign in again.

### Five things that bite

**Reads retry; writes never do.** Not even the idempotent-looking ones.
`certificates().generate()` twice mints two certificates; `service_accounts()
.rotate_secret()` twice invalidates the secret the first call returned and you already
stored.

**Seventeen `PUT`s patch, thirteen replace.** A sparse update sends only the fields you set —
an unset field is *absent* from the wire body, not `null`, so it is left unchanged.
But `settings().set_org()`, `email_config().set_org()`, `webauthn_policy().set()`,
`ca_certificates().set_mtls_trust_anchor()`, `email_templates().set_org()` / `set_tenant()`,
`directory().set()`, `saml().update_service_provider()`, `ssf().update_stream()`,
`scim_targets().update()` and `network().replace_segment()` / `replace_profile()` /
`replace_policy()` **replace**: what you omit is not preserved. Read, convert, change, write.
Sending a subset of `SetOrgSettings` resets the other eighteen.

**Seven calls return a secret exactly once.** Creating a service account or an OAuth2
client, minting a SCIM token, generating a certificate, a CA, a signing CA or a PGP key.
The field is `Sensitive<String>` — redacted in every debug rendering, readable with
`.expose()`. No later `get` returns it again, and the `get` projection has no field where
it was, so nothing tells you it is missing.

**404 means "absent, or not yours."** The server answers 404 for a resource in another
tenant deliberately: a distinguishable "exists but not yours" lets a caller enumerate
another tenant's ids. Both arrive as `AxiamError::Authz { kind: AuthzKind::NotFound, .. }`.

```rust
match client.users().get(id).await {
    Err(e) if e.is_not_found() => /* absent, or another tenant's */,
    Err(e) if e.is_conflict()  => /* 409 — the name is taken */,
    Err(e) => if let Some(v) = e.validation() { for f in &v.fields { /* 400, per field */ } },
    Ok(user) => { /* … */ }
}
```

`NotFoundError`, `ConflictError` and `ValidationError` are §2 sub-types. Rust has no
subtyping, so they are a discriminant on the variant (404/409) and a typed error source
(400/422) — `matches!(e, AxiamError::Authz { .. })` keeps compiling and keeps being true.

**`{org_id}` and `{tenant_id}` default from the client**, and are overridable per handle
with `.in_org(id)` / `.for_tenant(id)`. A client built with a *slug* fails locally, with no
request, on any route that needs the UUID — the SDK will not resolve a slug behind your
back.

**`search` is on the page request, and the server does the filtering.** All twenty
paginated operations take it:

```rust
let page = client.users().list(PageRequest::first(50).search("ada")).await?;
let all  = client.users().list_all(PageRequest::first(200).search("ada")).await?;
```

It is matched case-insensitively against the identifying fields of whatever is being
listed — a name or username, plus the record id, so a UUID out of a log line pastes in
as-is. Three consequences worth knowing:

- **`total` counts matches, not rows**, because the filter is applied before
  `offset`/`limit`. That is what makes a pager built on it show a page count belonging to
  the result set it is paging. Filtering a page client-side instead gives you neither.
- **`list_all` carries the term across the whole walk**, so it returns the matches and not
  the matches followed by the unfiltered tail.
- **A blank term is no term.** `.search("")` and `.search("   ")` send no `search`
  parameter at all, so a box that fires on every keystroke does not ask a different
  question once it has been cleared. The server also caps the term's length; this SDK does
  not copy that cap, because a client-side truncation the server would not have made is a
  silently different query.

`PageRequest` is `Clone` and no longer `Copy` — an owned term cannot be copied
bit-for-bit — so a value reused across several calls needs an explicit `.clone()`.

**Three model fields arrived with contract 1.31 (§27.11).** `Tenant::kind` says whether a
tenant is ordinary or its organization's own scope, and is `None` on a row written before
that scope existed. `MtlsTrustAnchorResponse::trusted_anchors` is `None` when nothing was
reloaded — which is *not* zero: "the listener trusts no CAs" and "there was no listener to
ask" are different states, and only one is a problem. `restart_required` can be `true` beside
a number (another listener could not be reloaded), so do not derive one from the other;
`message` explains. `Certificate::bound_service_account_id`
is resolved by `certificates().list()` and is `None` on `get`; the SDK does not issue a
second request to fill it in.

**Generated enums are open.** A value this SDK's copy of the spec does not list decodes to
`Unknown(String)` carrying it verbatim, rather than failing the response it arrived in. A
closed enum would turn the next `kind` or `status` the server adds into a parse error on
the whole `list` — taking down every record on the page over one field of one of them.

### Declarative manifests (§27.6, §27.7)

Calling 216 operations one at a time is rarely what an application wants. What it does at
start-up, in a migration, or in a test fixture is assert a shape:

```rust
use axiam_sdk::{manifest, Sensitive};

let desired = manifest! {
    resource workspace = "workspace", "collection";
    resource documents = "documents", "collection", under workspace;
    scope    drafts    = "draft", "Unpublished documents", in documents;

    permission read  = "document:read",  "Read a document";
    permission write = "document:write", "Write a document";

    role editor = "Editor", "Edits drafts";
    grant editor, allow read;
    grant editor, allow write, in [drafts];

    group staff = "Staff", "Everyone on the team";
    assign role editor, to group staff;

    user alice = "alice", "alice@example.com", password Sensitive::new(pw);
    member alice, in staff;
};

let plan = client.manifest().plan(&desired).await?;   // reads only — no writes
for action in plan.changes() {
    println!("{:?} {}", action.change, action.summary);
}
let report = client.manifest().apply(&desired).await?;
```

`plan()` issues `GET`s and nothing else, so it is safe to point at production. It matches
each spec by its natural key — a user's `username`, a role's `name`, a scope's `name`
within its resource — and returns the ordered actions that would reconcile the tenant.

- **Nothing is ever deleted.** A manifest is usually a *subset* of a tenant's truth, and a
  prune would turn "make sure these three roles exist" into "delete the other forty". There is
  no prune option, deliberately.
- **But `apply` removes role assignments.** For a subject and a role the manifest names
  together, the scopes it lists are the complete list: an assignment of that role to that
  subject on any other scope, one made by hand included, is a `Change::Remove` in the plan, and
  `apply` unassigns it. **Run `plan` first and read it.** See
  "One role on several scopes" below.
- **A field the manifest does not state is never a difference**, so `apply` is safe against
  a tenant that also holds hand-made state.
- **Applying twice converges**: the second plan is all `NoChange`. That is what makes
  re-running after a failure safe.
- **There is no transaction** across 158 independent HTTP endpoints, and `ApplyReport` does
  not pretend there is. If step 12 of 30 fails, steps 1–11 have happened and the report says
  which, execution stops rather than continuing blindly. The one exception is a binding
  `Update`'s own assign half: if it fails, `apply` re-assigns the previous binding and reports
  both outcomes (`Outcome::BindingUpdateFailed { restore }`) — restoring one binding is not a
  transaction over the other endpoints, which still have no rollback.

Broken manifests are refused before the first request: dangling keys, duplicate keys, a
cycle in the resource parent graph, a user that would have to be created with no
`initial_password`, one role bound twice to one subject on the same resource (or twice
tenant-wide), two specs of one kind with one natural name (username, group, role or
service-account name), and a global role bound with
`inherit: false` (the server answers `400`; §27.6.1 lets an SDK say so first) all fail while
nothing has been changed. One check cannot run this early: a service account's name is not
unique on the server, so an ambiguous one — more than one existing account sharing a
manifest entry's name — is caught only once `plan()`'s own `GET`s have run, and fails there.

#### One role on several scopes (contract 1.75)

```rust,ignore
assign role editor, to user alice;                  // tenant-wide
assign role editor, to user alice, at documents;    // and on one resource
assign role editor, to user alice, at archive, here only;
```

An assignment is keyed on subject, role and resource. `plan` compares the scopes you list with
all of the subject's direct assignments of that role:

| Scope | Plan entry | What `apply` does |
|---|---|---|
| listed and held, same `inherit` | `NoChange` | nothing |
| listed and held, other `inherit` | `Update` | unassign, then assign, restored on failure |
| listed, not held | `Create` | assign |
| held, not listed | `Remove` | unassign that scope |

#### A role's grants have drift (contract 1.77)

A grant the manifest states is compared with the held one: its `effect` by value and its scopes as
a set. A difference is one `Update`, which `apply` performs as **revoke, then grant**, because the
server has no replace call. An omitted effect states nothing, and so does an empty scope list
(`GrantSpec::scopes` is a `Vec`, which cannot tell the two apart), so the new grant carries the held
value over: an `Update` of the scopes never turns a deny into an allow, and a manifest cannot widen a
narrowed grant back to the whole resource (revoke it with `roles().revoke_permission` for that).

**Between the two calls the role holds neither grant.** If the new grant fails, the outcome is
`Outcome::GrantUpdateFailed`, the role holds **neither** the old nor the new grant, and `apply` stops;
the next run plans a `Create`. Where the old grant was a `deny`, losing it **widens access** for that
time. A dropped `apply` still sends the grant once the revoke has gone out.

A role the subject's `roles` do not name is left alone, and a subject with no roles loses
nothing. **Moving** a role is a `Create` and a `Remove`, in that order: a refused assignment
leaves the subject as it was, and a refused removal leaves both, which the outcome says and the
next `apply` removes. A binding on a resource the same manifest is about to create matches no
existing assignment. AXIAM's own `404` on an unassign (`error` is `not_found`) means the assignment
is already gone: `apply` counts it as removed and goes on. Any other `404`, a gateway's for example,
fails the step. A direct `roles().unassign_from_*` call still fails.

A new assignment carries the `tenant_scope` of the ones the subject already holds; where those
differ, `plan` fails and you make that assignment with `client.roles().assign_to_*`. A subject
that does not hold the role yet gets no `tenant_scope`, which in an organization's scope reaches
**every tenant of the organization**.

**This needs AXIAM 1.8.0 or later.** An older server answers `409` to
a second scope; `apply` stops there with nothing changed, and every further `apply` does the
same.

#### The `network` namespace (§27.6.2, contract 1.62)

Segments, their reply profiles and the tenant's `Session-Timeout` cap are a manifest
namespace, planned last — policy, then segments, then profiles:

```rust,ignore
use axiam_sdk::management::manifest::{
    ManagementManifest, NetworkPolicySpec, NetworkProfileSpec, NetworkSegmentSpec,
};

let desired = ManagementManifest::new()
    .with_network_policy(NetworkPolicySpec::new(7200))
    .with_network_segment(
        NetworkSegmentSpec::access("lab", "default", "lab", 20, 1).with_filter_ids(["lab-in"]),
    )
    .with_network_segment(NetworkSegmentSpec::quarantine("jail", "default", "jail", 999))
    .with_network_profile(NetworkProfileSpec::new("lab", 1800).with_filter_id("lab-in"));
let report = client.manifest().apply(&desired).await?;
```

- **Natural keys.** A segment is keyed by site + kind + name, where the kind is the **wire**
  spelling `access` or `quarantine`; a profile by its segment; the policy is a singleton. One key
  named twice, a profile for a segment the manifest does not declare, and a segment that lists
  one Filter-Id twice are refused before any request.
- **Judged on the read.** Every stated member is compared with the value the server returns —
  for a profile, the *effective* one. `filter_ids` compare as a set (a reorder alone is
  `NoChange`; a write sends them in the order you state). A stated `session_timeout_secs` above the
  tenant's cap differs from the read, so `plan` shows an `Update` and `apply` sends it; the server
  refuses it with `403`, `apply` reports that as given and stops, and nothing is lowered or
  retried for you. State a higher `NetworkPolicySpec` in the same manifest to raise the cap first.
  A read-modify-write of a clamped profile cannot restore the stored value (§36.3 rule 6): raise
  the cap, leave the profile alone.
- **Writes are version-conditional and never retried.** The replace bodies are built from the
  read with its `version`; a profile's `segment_version` is the response of the segment write the
  same `apply` just made. A `409` is that action's failure — `Outcome::Conflict { message,
  reason_code }`, or `report.reason_code()` — and you run `apply` again, which re-reads.
- **No pruning.** As for every namespace, this SDK offers none: `plan` never emits a `Delete`.
  Use `client.network().delete_segment(id, version)` and `delete_profile` for that.
- The `manifest!` macro and `ManifestBuilder` do not declare `network` statements; use the
  constructors above.

#### Resource-scoped bindings, service accounts, and metadata

The example above only assigns a role tenant-wide. The full grammar of the `manifest!`
macro's `assign` statement, contract 1.51's `RoleBinding` type:

```rust,ignore
assign role editor, to group staff;                       // RoleBinding::Role — tenant-wide
assign role editor, to group staff, at documents;          // RoleBinding::at — reaches descendants
assign role editor, to group staff, at documents, here only; // RoleBinding::at_only — inherit: false
```

The same three forms work for `to user` and `to service_account`. A plain (non-`assign`)
statement — `group_role(g, "key")`, `user_role(u, "key")` — still compiles and produces
`RoleBinding::Role`; a manifest built by hand does the same by pushing `RoleBinding`s onto a
spec's `roles: Vec<RoleBinding>` (`RoleBinding::at`/`at_only` take a role key and a resource
key). `inherit: false` on a role the manifest declares `global` is refused client-side
(§27.6.1) — a global role reaches everywhere and ignores the resource.

Service accounts are a manifest entity too, with their own bindings:

```rust,ignore
service_account device_writer = "device-writer", "Writes telemetry for this fleet";
assign role editor, to service_account device_writer, at documents;
```

`ServiceAccountSpec` mirrors `UserSpec`: `key`, `name` (the natural key — see the ambiguity
refusal above), an optional `description` (the only field an `Update` reconciles), and
`roles: Vec<RoleBinding>`. A `Create` step's `Outcome` is `Outcome::CreatedServiceAccount`,
carrying the server's one-time `client_secret` (never returned by a later read, §27.5 rules 3
and 5); `ApplyReport::created_service_accounts()` iterates every one an apply created,
including ones created before a later step failed.

`ResourceSpec` takes arbitrary metadata:

```rust,ignore
resource documents = "documents", "collection", under workspace, metadata json!({"team": "docs"});
```

or, built by hand, `ResourceSpec::new(key, name, kind).with_metadata(json!({...}))`. Drift on
it compares by JSON value equality, independent of key order — a stated `{}` is a value like
any other, distinct from an unstated field.

A binding `Update`'s own re-assignment can itself fail (its unassign already succeeded).
`apply` re-assigns the previous binding and reports **both** outcomes as data, not only a
message: `Outcome::BindingUpdateFailed { error, restore: Result<(), String> }` — `restore: Ok`
means the subject holds the role exactly as before, `restore: Err(reason)` means it holds
none and says why. After an `Update` whose assign and restore both failed, run `plan` and look
before you run `apply` again: the missing binding is then planned as a new one, without the
`tenant_scope` the old one had, and that widens the role. `plan()` reports the binding change itself as `Change::Update`, not only
`apply()`.

Only a change of `inherit` alone, on the same scope, unassigns before it assigns. **If the
process ends between the two calls, the subject holds neither binding until the next `apply`.**
If the role has a `deny` grant, losing it for that time widens the subject's access.

Dropping the `apply` future (a timeout, a `select!`) once the unassign has been sent does not stop
the pair: it runs on in a task of its own, within the client's request timeouts, and restores the
previous binding if the unassign had not been answered when the future was dropped. It cannot
outlive the process or the async runtime.

`plan` and `apply` of the same client, its clones and handles included, run one at a time, in the
browser build as well. A dropped `apply` whose pair is still under way keeps the next one waiting
until the pair has ended, so applying again right away keeps the binding's `tenant_scope`. The wait
is bounded by the request timeouts of the run waited for, and you can cancel it by dropping the
waiting future. Cancel an `apply` rather than leave it: a future that is kept but no longer polled
(a `select!` on `&mut` it whose other branch calls `plan`) holds the others off until it is dropped.
Another `AxiamClient` or process is not waited for.

**`close()`, `logout()` and a new sign-in end the pair too**: what is left of it is refused locally,
and the subject can be left without the role. An application that wants to close or sign out waits
for `apply` first: after a timeout or a Ctrl-C, keep awaiting the task that runs it instead of
dropping its future. Where nobody receives the result and the binding is not known to be in place,
one `error` is logged (`tracing` target `axiam_sdk::manifest`) with the role, the subject and the
resource; run `plan` and look before the next `apply`.

### The two exports

`privacy().download_export` and `tenants().export_audit` return the body as received, as bytes.
Both hold personal data.

```rust,ignore
// The link works once: store the bytes, and request a new export if the answer was lost.
let export: Vec<u8> = client.privacy().download_export(&token).await?;
std::fs::write("export.json", &export)?;

// Held in memory as a whole. Store it before deleting the tenant, which this export allows.
let trail: Vec<u8> = client.tenants().export_audit(tenant_id).await?;
std::fs::write("audit.ndjson", &trail)?;
```

`download_export` is never retried. The request timeout (30 seconds by default) covers the whole
transfer, so a large export can need a longer one: `request_timeout` on the builder (the browser
build has a fixed 30 seconds). For a trail too large for memory, send the request yourself and
stream the answer.

### Examples

- [`examples/management_basics.rs`](examples/management_basics.rs) — the imperative surface
  and the rules above, one at a time.
- [`examples/management_manifest.rs`](examples/management_manifest.rs) — the declarative
  form end to end.
- [`examples/device_mtls_provisioning.rs`](examples/device_mtls_provisioning.rs) —
  provisioning an IoT device and its mTLS identity: anchor the CA, create the service
  account, generate the certificate, bind it, then authenticate with it. This is the flow
  §27 exists for; before it, every step but the last had to happen out of band.

### Regenerating

`src/management/models.rs` and `src/management/ops/` are generated and committed. After
re-vendoring `management-registry.json` or `openapi.json`:

```bash
tools/gen_management.py            # regenerate
tools/gen_management.py --check    # what CI runs
```

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` received a
`registration_client_uri` and a `registration_access_token`, once. With them it manages its
own registration — and only at this client's configured AXIAM: a URI at any other origin is
refused before a request is sent.

```rust
use axiam_sdk::Sensitive;

let token = Sensitive::new(stored_registration_access_token);
let mut registration = client.read_client_registration(&registration_client_uri, &token).await?;
registration.client_name = Some("Agent v2".into());
// A full replacement: start from the read. The token ROTATES — persist the new one first.
let updated = client
    .update_client_registration(&registration_client_uri, &token, &registration)
    .await?;
let rotated = updated.registration_access_token.expect("an update returns the rotated token");
store(rotated);
```

Neither write is retried: an update whose answer was lost has already rotated the token.
The token never travels anywhere but `Authorization: Bearer`, these requests carry no SDK
session, and a `401` from them never triggers the §9 refresh.

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four management namespaces, generated like the rest of §27, with the contract's call-site
rules in each method's documentation.

```rust
use axiam_sdk::Sensitive;
use axiam_sdk::management::models;

// §30 — the attribute mapped to `user_attribute_map.external_id` binds an account to its
// directory entry, so it must be one users cannot write on their own entry (keep the
// defaults, `entryUUID` / `objectGUID`).
//
// Moving the connection (url, start_tls, bind_dn, trust_anchors_pem) needs the
// secret again; the SDK keeps no copy.
client.directory().update(&models::UpdateDirectoryConfig {
    url: Some("ldaps://dc2.corp.example".into()),
    bind_secret: Some(Sensitive::new(secret_from_vault)),
    group_filter: Some(None), // explicit null: clears it
    ..Default::default()
}).await?;

// §29 — a metadata import is a draft; nothing is stored until you create it.
let draft = client.saml()
    .parse_sp_metadata(&models::ParseSamlSpMetadata::from_url("https://sp.example/metadata"))
    .await?;
let sp = client.saml().create_service_provider(&draft.service_provider).await?;

// §31 / §32 — replace updates: read, convert, change, write. The write-only secret is
// left absent, which keeps the stored one. The SCIM conversion also carries the
// `updated_at` it read as `expected_updated_at`, so the write is refused `409` if another
// administrator changed the target in between (§31.3 rule 4): reload and retry.
let target = client.scim_targets().get(target_id).await?;
let mut body = models::ScimTargetInput::from(&target);
body.enabled = Some(false);
client.scim_targets().update(target_id, &body).await?;

// §27.15 note 8 — federation.update_config is sparse: `None` leaves a member as stored,
// and on its ten nullable members `Some(None)` sends `null`, which clears it.
client.federation().update_config(config_id, &models::UpdateFederationConfigRequest {
    idp_metadata_signing_cert_pem: Some(None), // stop checking the metadata signature
    ..Default::default()
}).await?;
```

A stream is edited with the **change-taking form**, which does what the plain converter leaves
to you (§32.2, contract 1.62): it sends `events_requested` and `expected_updated_at` as read
and cuts `events_requested` to a lowered `events_allowed`.

```rust,ignore
use axiam_sdk::management::SsfStreamChanges;

let stream = client.ssf().get_stream(stream_id).await?;
let body = models::SsfStreamInput::from_stream_with(
    &stream,
    SsfStreamChanges {
        events_allowed: Some(vec![models::SsfEventType::SessionRevoked]),
        ..Default::default()
    },
);
client.ssf().update_stream(stream_id, &body).await?; // 409 if the stream was written since
```

`events_requested` has three meanings on an update: left `None` it *resets* the stream to every
event of `events_allowed`; an empty list is the receiver's "none"; a list is stored as given and
refused `400` outside `events_allowed`. The plain `SsfStreamInput::from(&stream)` also sends it
as read, but cannot know you will lower the ceiling, so the cut is yours there.

`SamlIdpCredential` has no key member and never will; `delete` on a SCIM target deprovisions
nothing downstream; retiring the active SAML credential with no successor stops SAML sign-on
for the whole tenant. Every write in these namespaces is issued exactly once.

## SSF receiver (§32.7)

For the relying party that *receives* AXIAM's CAEP and RISC events:

```rust
use std::sync::Arc;
use axiam_sdk::SetFailureReason;
use axiam_sdk::ssf::{SsfKeySource, SsfPollOptions, SsfReceiver, SsfReceiverConfig, SetErr};

let mut config = SsfReceiverConfig::new(
    "https://iam.example.com/t/<tenant>",          // the transmitter's issuer
    "https://rp.example.com",                       // your stream's audience
    SsfKeySource::JwksUri("https://iam.example.com/t/<tenant>/oauth2/jwks".into()),
);
config.access_token_provider = Some(Arc::new(move || Box::pin(fetch_ssf_manage_token())));
let receiver = SsfReceiver::new(&client, config)?;

// Push: FIRST compare the request's `Authorization` header with the one you configured on the
// stream, and answer 401 otherwise — an anonymous body is not worth a verification.
// Then verify, and answer 202 — or 400 {"err": reason.push_error_code()} for a
// refusal. An error with no `set_failure_reason` (the JWKS fetch failed) is no
// verdict on the SET: answer 5xx, so the transmitter retries.
let event = receiver.verify_set(&body).await?;

// Poll: acknowledge what you processed on the next call; refuse the rest by setErrs —
// except a `replayed` one, which you accepted on an earlier poll: acknowledge it.
let result = receiver.poll(stream_id, SsfPollOptions { return_immediately: Some(true), ..Default::default() }).await?;
let set_errs = result.refused.iter()
    .filter(|r| r.reason != SetFailureReason::Replayed)
    .map(|r| (r.jti.clone(), SetErr::from_reason(r.reason)))
    .collect();
```

The verification order, the reason codes (`AxiamError::set_failure_reason`) and the
seven-day replay window are the contract's. A replay window below seven days is refused
at configuration.

`poll` is all or nothing (contract 1.59, §34.2 P1): it checks every SET of a batch before
it records any `jti`, so a key fetch that fails part-way returns that error with nothing
recorded, and the transmitter offers the whole batch again. It never keeps a `jti` it does
not return.

The replay store is pluggable (`SsfReceiverConfig::replay_store`). The default
`MemoryReplayStore` is one process's memory, bounded in time — each `jti` is kept for the
replay window plus ten minutes — and **unbounded in count**: nothing caps how many it holds
meanwhile. It forgets everything when the process restarts and is not shared between
instances, so a SET captured inside the window can be accepted once more after a restart, or
by another instance. A receiver that acts on `session-revoked` or `credential-change` should
use a store that persists and is shared.

A SET's `iat` is bounded on both sides: no older than the replay window (seven days by
default) and at most 300 seconds ahead. The receiver therefore **needs a synchronized
clock**; with one more than 300 s slow it refuses every new event, and the transmitter drops
what is refused. `SsfReceiver::with_clock` and `MemoryReplayStore::with_clock` inject a clock
in tests.

A store has three answers — seen, not seen, **cannot answer** — and
`ReplayStore::check_and_record` returns `Result<bool, ReplayStoreError>` to give all three
(contract 1.60, §34.2 P4). A store that cannot answer (backend unreachable, a timeout) returns
`Err`, which is **no verdict**: the SET is neither refused nor accepted and stays *unjudged*.
`verify_set` raises an `AxiamError::Network` chaining your error, with no reason code; `poll`
records nothing for the SET, returns it in neither `events` nor `refused`, lists its `jti` in
`SsfPollResult::unjudged` (with the rest of the batch, which the failed store is not asked
about) and expects you not to acknowledge it, so the transmitter offers it again. Never answer
`Ok(false)` for a `jti` you could not check: that reads as `replayed`, which you acknowledge,
and an event nobody processed is lost. (Before 1.0.0 the method answered a bare `bool` and
documented "return `false` when you cannot answer"; that route is withdrawn.) An `AxiamError`
your store returns passes through unchanged; any other error is wrapped. A `poll` that returns
with SETs unjudged emits the §19 `TelemetryEvent::SsfUnjudged` event (their count, and
`replay_store`), so an outage is visible to a telemetry hook even though no error was raised.

The signing keys are cached for five minutes (the contract's ceiling is ten). An unknown
`kid` costs one refetch, at most once a minute; a key fetch that **fails** — the first fill,
the refresh of an expired cache, or that refetch — counts toward the same minute, so a JWKS
outage is not one fetch per SET: a SET inside that minute makes no fetch and gets an
`AxiamError::Network` with no reason code (no verdict; answer it `5xx`), and `poll` raises it
having recorded nothing (§34.2 P6).

## CIBA (§33)

Ask AXIAM to authenticate a user on another device, then collect the tokens.

```rust
use axiam_sdk::oidc::{CibaAwaitParams, CibaInitiateParams, CibaUserHint};

let mut request = CibaInitiateParams::new("openid", CibaUserHint::LoginHint("ada".into()));
request.binding_message = Some("W4SCT".into());
let initiated = client.ciba_initiate(request).await?;   // never retried
match client.ciba_await(&initiated, CibaAwaitParams::default()).await {
    Ok(tokens) => use_tokens(tokens),
    Err(e) if e.is_access_denied() => { /* the user refused */ }
    Err(e) if e.is_expired_token() => { /* nobody answered in time */ }
    Err(e) => return Err(e),
}
```

Ping mode: initiate with `CibaDelivery::Ping { client_notification_token }`, and in the
handler of your notification endpoint call `client.ciba_handle_ping(headers, body,
&token)?` — no I/O — answer `204`, then `client.ciba_poll(...)` once. A successful
`ciba_initiate` proves nothing about the user: AXIAM answers an unknown or locked user
exactly like a real one, and only `expired_token` says nobody answered. A client
registered with a request-signing algorithm sends `request.signer =
Some(CibaRequestSigner::from_pem(alg, &key, kid)?)`.

## Browser builds (`axiam-sdk-wasm`)

This crate compiles to `wasm32-unknown-unknown` and is published to npm as
[`axiam-sdk-wasm`](axiam-sdk-wasm/README.md) — the same implementation, in a
browser, rather than a second one written in JavaScript.

The browser build is REST + OPAQUE only: gRPC and AMQP need sockets, and mTLS and
custom CA roots belong to the browser rather than to page script (both return a
typed error rather than being silently ignored). See that package's README for
the full list and for the CORS requirement that comes with `HttpOnly` cookies.

It never sees a token: the browser keeps the cookies, and who signed in is what
the server answers. `AxiamClient::restore_session` (this build only) takes up the
session the browser holds after a page reload.

It is also the one build of this SDK that can run a **WebAuthn ceremony**
(§24.6b): `navigator.credentials` is reachable there through `web-sys`, where the
native build has no authenticator at all and ships the relying-party layer plus
the §24.6a JSON bridge instead.

## Security notes

- **`Sensitive<T>`** (§7): all token-carrying values redact their raw contents from `Debug`
  and `Display`. The raw value is reachable only via the documented `expose()` accessor, which
  exists because CONTRACT.md §12's `OidcTokenSet` (unlike the §1 cookie-only session) hands
  tokens directly to the caller in the OAuth2 response body — a relying party must be able to
  read them back out to use them (e.g. as a downstream `Authorization` header). Never pass its
  return value to a log/`Debug`/serialization sink.
- **TLS** (§6): strict TLS verification against the system trust store is always on. The only
  escape hatch is `with_custom_ca(pem)` for development environments with self-signed
  certificates — there is no API surface that disables or skips certificate verification. It
  **adds** its certificates to the system roots, on every transport.
- **`https` only** (§6, contract 1.77, no opt-out): every HTTP and gRPC address — the base URL, the
  gRPC target, JWKS, revocation feed and SSF addresses, and every endpoint a discovery document
  names — must be `https`. `http` is accepted for `localhost`, `127.0.0.0/8` and `[::1]` alone.
  A configured address is refused when the object is built, a discovered one before the first
  request to it. A `reqwest::Client`, tonic `Channel` or lapin `Channel` that you supply keeps your
  own settings: you then answer for host name verification, redirects and the TLS 1.3 floor.

### TLS 1.3 minimum (contract 1.73, CONTRACT.md §6.3)

Every TLS connection this SDK dials itself offers **TLS 1.3 only**: the REST client (and with it
every JWKS, discovery and §12 OIDC fetch, which share its `reqwest::Client`), the gRPC channel and
the AMQP broker connection, with or without a §6.1 client certificate. Each transport's own rustls
`ClientConfig` is built with `with_protocol_versions(&[&TLS13])` — per client, never through a
process-default provider or any other global — and there is no API that lowers the floor. A peer
that speaks only TLS 1.2 (an old load balancer, ingress or AMQP broker in front of AXIAM) fails the
handshake, surfaced as `AxiamError::Network` carrying rustls's protocol-version error.

**Floor enforced by the platform/caller** (rule 4): the browser build (`axiam-sdk-wasm`) leaves
TLS to the browser's `fetch`, which exposes no protocol-version setting; and a `reqwest::Client`
you pass to `JwksVerifier::new`, a tonic `Channel` you pass to `AuthzGrpcClient::new`, or a lapin
`Channel` you pass to `AuthzRequester::new` is yours, with whatever floor you gave it.

`tests/tls13_minimum_test.rs` points each transport at an in-process rustls server through
`with_custom_ca` / `custom_ca_pem` / `ca_cert_pem`: a server capped at TLS 1.2 is refused, a TLS 1.3
server completes the handshake.

### Post-quantum key exchange (contract 1.70, CONTRACT.md §6.2)

Every TLS connection this SDK dials itself, with or without a §6.1 client certificate, offers
these TLS 1.3 key-exchange groups in this order (§6.2 rules 1 and 7):
**`X25519MLKEM768`**, `SecP256r1MLKEM768`, X25519, `SecP384r1MLKEM1024`, P-256, P-384. A key share
is sent for the first and for X25519 (so a classical X25519 server answers without a
`HelloRetryRequest`); the two further hybrids are for a peer limited to the NIST curves, which asks
for them with a `HelloRetryRequest`. The pure ML-KEM groups are not offered. No group is
*required*: a server that selects no hybrid gets a classical handshake and nothing fails. AXIAM's
own listeners (1.5.0) support `X25519MLKEM768`, and rustls picks the first group *in the client's
order*, so these connections are post-quantum end to end; a broker or proxy in front of AXIAM
negotiates whatever it supports.

**`prefer_strongest_kex`** (§6.2 rule 8, off by default) orders `SecP384r1MLKEM1024` first:
`AxiamClient::builder().prefer_strongest_kex()` for REST and the gRPC channels built from that
client, `GrpcChannelConfig::prefer_strongest_kex` and `AmqpTlsConfig::prefer_strongest_kex` for
ones you configure yourself. It is per client, fails no handshake that would otherwise succeed,
and costs a larger first flight (about 1.7 KB), or one more round trip against a server that does
not select the group. Neither order is FIPS mode, FIPS compliance or a certification.

| Transport | TLS stack | Offers `X25519MLKEM768` from | Below that floor |
|---|---|---|---|
| REST (`rest`) | reqwest 0.13 on rustls 0.23 | this release (1.5.x + §6.2), any supported Rust (≥ 1.89): aws-lc-rs is linked and supplies the group | not reachable in a native build; the browser build (`axiam-sdk-wasm`) leaves TLS to the browser and reports `false` |
| gRPC (`grpc`) | tonic 0.14, dialled through this crate's rustls 0.23 connector | same | same; tonic's own TLS would have dialled classically on *ring* |
| AMQP (`amqp`) | lapin 4, dialled through this crate's rustls 0.23 connector | same | same |

**How, without global state.** Each transport builds its own rustls `ClientConfig` with
`builder_with_provider`, from a *copy* of the provider it would otherwise have used — the
process-default `CryptoProvider` if the application installed one, else aws-lc-rs (REST, AMQP) or
*ring* (gRPC, which therefore still signs as before; see §34.15 below) — with the groups put in
the order above, any hybrid the provider lacks taken from aws-lc-rs (ring has none). **This
overrides a deliberate restriction:** an application that installed a process-default provider with a
shorter group list (P-384 only, say) still gets X25519, P-256 and the hybrid groups added to this
SDK's connections. Only a FIPS-mode provider without `X25519MLKEM768` is left as it is, and none is
added to one that has it. The SDK never
calls `CryptoProvider::install_default` (lapin's own rustls backend would have, on first connect;
the SDK no longer uses that path) and never modifies a client, channel or connection you built.
One provider is left as it is: a FIPS-mode provider that does not list the group, since adding
one would change what it was chosen to guarantee. That transport is then classical and the query
says so.

**The capability query** — `axiam_sdk::post_quantum_kex_available()` returns a
`PostQuantumKexAvailability { rest, grpc, amqp }`, derived from the provider each transport would
build now (a transport not compiled in reads `false`); no network I/O.
`AxiamClient::post_quantum_kex_available()` is the same with `rest` describing that client's
REST transport, whose provider was fixed when it was built. **A caller-supplied object is not
reported**: a tonic `Channel` you built yourself and passed to `AuthzGrpcClient::new`, or a lapin
`Channel` passed to `AuthzRequester::new`, is yours — the SDK cannot see into it, makes no claim
about it, and treat its answer as `false` unless you configured it yourself.

**The negotiated group** (rule 5) — `AxiamClient::negotiated_key_exchange_group()`, and the
`KexDiagnostics` returned by `grpc::build_channel_with_diagnostics` and
`amqp::connect_amqps_with_diagnostics`, read the IANA name (`"X25519MLKEM768"`, `"x25519"`, …) of
the most recent completed TLS 1.3 handshake on that transport; `None` before the first, over a
plaintext loopback URL.

```rust,no_run
# fn run() -> Result<(), Box<dyn std::error::Error>> {
# async fn f() -> Result<(), Box<dyn std::error::Error>> {
use axiam_sdk::client::AxiamClient;

let client = AxiamClient::builder()
    .base_url("https://iam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme")
    .build()?;
assert!(client.post_quantum_kex_available().rest);
client.login("user@example.com", "password").await?;
println!("{:?}", client.negotiated_key_exchange_group()); // Some("X25519MLKEM768")
# Ok(()) }
# Ok(()) }
```

`tests/pq_kex_test.rs` runs the §6.2 tests on all three transports against in-process
rustls/aws-lc-rs TLS 1.3 servers — hybrid-only (asserted according to the query: success and
`X25519MLKEM768` where it says `true`, a refused handshake where it says `false`), X25519-only,
and no process-default provider before or after — so CI needs no OpenSSL 3.5 or Go.

### mTLS / client certificates (§6.1)

AXIAM can authenticate IoT devices and service accounts by **mutual TLS**: the client presents
an X.509 identity certificate (signed by the tenant's organization CA) that the server binds to
a service account. Configure it with `with_client_cert(cert_pem, key_pem)` — a PEM certificate
**chain** plus a PEM private key (PKCS#8 or PKCS#1). The identity is applied to **both** the REST
transport and any gRPC channel built from the same client. Presenting a client certificate never
relaxes server verification — strict TLS stays on. The private key is retained behind
`Sensitive<T>` and is never exposed via any getter, `Debug`, or log output.

```rust,no_run
use axiam_sdk::client::AxiamClient;
use axiam_sdk::grpc::build_channel;

# fn run() -> Result<(), Box<dyn std::error::Error>> {
let cert_pem = std::fs::read("device-cert.pem")?;
let key_pem = std::fs::read("device-key.pem")?;

let client = AxiamClient::builder()
    .base_url("https://axiam.example.com")?
    .tenant_slug("acme")
    .org_slug("acme") // §5.1: org context for any login/refresh this client drives
    .with_client_cert(&cert_pem, &key_pem)? // §6.1: applies to REST + gRPC
    .build()?;

// The same identity flows to the gRPC transport of the same client:
let channel = build_channel("https://axiam.example.com:9443", &client.grpc_channel_config())?;
# let _ = channel;
# Ok(())
# }
```

#### ECDSA P-384 and P-521 identities and servers (contract 1.71, CONTRACT.md §34.15 (d), (e))

| | REST (reqwest, rustls on aws-lc-rs) | gRPC (tonic, rustls on ring) |
|---|---|---|
| P-384 PKCS#8 client identity | loads and is presented | loads and is presented |
| P-521 PKCS#8 client identity | loads and is presented | **refused when the channel is built** |
| P-384 server chain via `with_custom_ca` | verified | verified |
| P-521 server chain via `with_custom_ca` | verified | **not verified** |

The REST rows are tested against an in-process TLS server that requires a client certificate
(`tests/contract_171_test.rs`), on a P-384 and on a P-521 chain; of the gRPC rows, the P-384
identity and the P-521 refusal are tested, and the server-chain rows follow from ring's
algorithm set. tonic uses rustls's **ring**
provider unless the application installed a process-default one, and ring has neither a P-521
signer nor a P-521 verifier. So `build_channel` with a P-521 client key fails at construction
with an error naming the curve, never at the handshake, and a gRPC listener presenting a P-521
certificate, or one under a P-521 CA, fails the handshake as untrusted. The SDK never installs a
process-default rustls `CryptoProvider` to work around this; an application that installs
aws-lc-rs as the process default itself, before building any client or channel, gets both
transports signing and verifying through it. Otherwise give gRPC a P-384 identity and a P-384
(or RSA) server chain. The REST transport also follows an installed process default: with ring
installed, a P-521 identity is refused by `build()` with the same curve-naming error.

#### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the handshake, before it
has seen a byte of HTTP, so "request one on `/oauth2/token` but not on `/oauth2/authorize`" is
not something a single listener can do. A deployment that wants both runs two — and
`mtls_endpoint_aliases` in the discovery document is how the second one is named.

Once the client above is built with `with_client_cert`, every request it makes presents that
certificate, so the §12 helpers **prefer the alias** over the top-level entry of the same name
wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidc_exchange`, `oidc_refresh`, `login_client_credentials`, `device_poll`, `token_exchange`, `uma_exchange_ticket` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `device_authorize` | `device_authorization_endpoint` |
| `oidc_par` | `pushed_authorization_request_endpoint` |

Three things this deliberately does **not** do:

- **An absent `mtls_endpoint_aliases` is not an error.** It means "this deployment terminates
  mutual TLS on the issuer's own host", so the conventional endpoints keep being used. A
  deployment running `client_auth = optional` on one listener serves both populations there and
  correctly publishes nothing. The same holds one level in: every field of
  `MtlsEndpointAliases` is `Option`, and an endpoint the object does not name falls back rather
  than failing the document.
- **No alias is ever synthesised.** Only the six endpoints RFC 8705 §5 lists can be aliased —
  never `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`. The first two are
  front-channel and the third is public key material; sending a browser to an mTLS host raises a
  native certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4 rule 3 still requires a
  token's `iss` to equal the document's `issuer` by exact string comparison, including for a
  token minted at an alias endpoint — the expected issuer is never derived from the host that was
  called.

A client built without `with_client_cert` keeps using the top-level endpoints even when the
document publishes aliases: the alias exists for the handshake, and there is no handshake to
make.

#### A malformed alias is refused, never fallen back from (contract 1.43)

`mtls_endpoint_aliases` is read only by a client that actually presents a
certificate, and an alias that cannot carry one fails the call rather than
quietly reverting to the top-level endpoint. Falling back looks like the safe
answer and is the dangerous one: the caller asked to authenticate with a
certificate, the operator published something unusable, and sending the
certificate to the front-channel host authenticates nothing while appearing to
work.

Two defects, each a refusal on its own:

- **Not an absolute URL.** A relative alias resolves against nothing the client
  holds, and the base that might seem obvious — the issuer's host — is
  precisely the host the alias exists to name a different one from.
- **A scheme weaker than the endpoint it replaces.** An alias substitutes for
  exactly one top-level endpoint, so that is what it is compared against. An
  `http` alias for an `https` `token_endpoint` is a downgrade; an `http` alias
  for an `http` endpoint is a development deployment, not a misconfiguration.

A client built **without** `with_client_cert` never reads the member at all —
not even to validate it — so a deployment whose aliases are malformed cannot
break the clients that never use them.

An alias's query component is preserved rather than appended to: the
`tenant_id` the caller authenticated against displaces the published one, and
every other parameter survives exactly as the server wrote it.

#### The discovery document now carries the tenant (contract 1.42)

Since AXIAM's first OpenID Foundation conformance run, a discovery document that describes one
tenant publishes `?tenant_id=<uuid>` **inside the endpoint URLs it advertises** — every endpoint
that authenticates a client, plus `authorization_endpoint` and `end_session_endpoint`. A document
that names no tenant (and a deployment with no default tenant configured) still advertises them
bare, exactly as before.

Nothing in this SDK's API changes. The `/oauth2/*` helpers now *replace* rather than append the
`tenant_id` they resolve, so a scoped document produces one parameter instead of two, and any
other query parameter the endpoint carries is preserved — RFC 6749 §3.1/§3.2 require a client
adding parameters of its own to retain the endpoint's existing query component. `oidc_par`'s
redirect target now always carries the tenant the push was made under, which it previously
discarded entirely: the authorization endpoint reads `tenant_id` for a request with no
authenticated principal — every browser on a PAR redirect, since logging in is what the
redirect is for — and answers `401` without it. It is sent unconditionally rather than copied
from the advertised endpoint, because `oidc_discover` names no tenant, so a multi-tenant
deployment with no default tenant serves a document carrying none.

`userinfo_endpoint` and `jwks_uri` are never scoped — one resolves the tenant from its bearer
token, the other is deployment-wide.

#### The ID token no longer carries `tenant_id`, `org_id` or `email` (contract 1.42)

OIDC Core §5.4: the ID token carries standard OIDC claims only, and the `email` scope is answered
at UserInfo rather than in the token. This SDK never typed those three — `IdTokenClaims` models
the claims §12.4 validates and keeps everything else in `extra` — so no type changed and no code
here needed fixing. But if your application read them out of `extra`, they will now be absent.

Resolve them from the **access-token claims** returned by login, which still carry `tenant_id`
and `org_id`, or from **UserInfo**, which carries both as always-present members. An OP other
than AXIAM that still sends them is unaffected: they keep arriving in `extra`, as any
unrecognised claim does.

#### RFC 9449 §10 `dpop_jkt` at PAR (contract 1.42)

`OidcParParams::dpop_jkt` pins the pushed request to a DPoP key, so the authorization code it
yields cannot be redeemed by anyone else. It is caller-supplied: this SDK verifies proofs but
does not generate them (§21.9), so compute the thumbprint from your public JWK with
`axiam_sdk::token::jwk_thumbprint_s256` — the same function the resource-server half uses for
§21.7.2 check 10, so the two cannot disagree about what a thumbprint is.

## Release-profile tuning (for consumers)

Cargo applies **only the top-level workspace's** `[profile.*]` tables. The
`[profile.release]` block in this repository's `Cargo.toml` therefore governs
this repository's own `cargo build --release` / `cargo bench` — it is *not*
inherited by anything that depends on `axiam-sdk`, and a `[profile.*]` table in
any dependency is silently ignored.

If you want whole-program optimization across the SDK, put it in **your own**
top-level manifest:

```toml
# your-app/Cargo.toml
[profile.release]
opt-level = 3
lto = "fat"          # cross-crate inlining into axiam-sdk and its deps
codegen-units = 1    # slower to build, best generated code
panic = "abort"      # optional; only if your app has no unwinding requirement
```

Two caveats worth knowing before reaching for these:

- `lto = "fat"` + `codegen-units = 1` mainly buy **link-time** optimization.
  The SDK's own per-call cost is dominated by network round-trips and by
  Ed25519/HMAC primitives inside `jsonwebtoken`/`ring` that are already
  compiled with full optimization, so the runtime gain on SDK code paths is
  small while the build gets substantially slower.
- Measure before adopting. `cargo bench --bench jwks_verify --features rest` in
  this repository measures the SDK's hottest CPU path (per-request access-token
  verification behind the §10/§11 route guard) against a local mock JWKS
  endpoint, alongside a "floor" row (`jsonwebtoken::decode` with a pre-built
  key) that shows how much of the cost the SDK can influence at all.

## Build-time notes

A cold `cargo build --all-features` compiles ~276 crates. The great majority of
that time is **not** SDK code:

- `aws-lc-sys` — a C build pulled in by `rustls`'s default `aws-lc-rs` crypto
  provider, via both `reqwest` (`rustls` feature) and `lapin` (default
  features). On a cold build its build script alone was measured between 65 s
  and 119 s depending on machine load — comfortably the single largest item.
  Note that `tonic` is configured for the `ring` provider, so a full-feature
  build currently compiles **two** rustls crypto backends.
- The SDK depends on `actix-web` with `default-features = false` precisely to
  keep the next tier off the graph (brotli/zstd/flate2 compression, `h2` 0.3,
  the `regex`-based router). Your application's own `actix-web` dependency
  decides which of those it wants; Cargo unifies features across the graph.

Enabling only the transports you use (`default-features = false, features =
["rest"]`) is the most effective single lever a consumer has.

## Development

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo bench --bench jwks_verify --features rest   # hot-path micro-benchmark
```

Building with the `grpc` feature requires **protoc** on `PATH` (`apt install protobuf-compiler`,
`brew install protobuf`): `build.rs` compiles [`proto/`](proto/) into the gitignored `src/gen/`
via `tonic-prost-build`. [`buf.gen.yaml`](buf.gen.yaml) drives the equivalent `buf generate`
pipeline into the same output directory; either path yields the same `axiam.v1` module, so buf
is optional for local work. Consumers installing from crates.io need neither — the stubs are
pre-generated into the published tarball.

`testdata/v2_reference_vectors.json` is generated by the AXIAM server's AMQP sign path and
vendored here verbatim. It pins this SDK's HMAC implementation byte-for-byte to the server's
(CONTRACT.md §8); re-vendor it from the server repository whenever §8 changes.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **Strict revocation over gRPC** refuses what REST refuses, with `UNAUTHENTICATED`: a user's token
  whose session is over or cannot be read (it fails closed), and a user's token that names no
  session, such as one of the device grant.
- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
