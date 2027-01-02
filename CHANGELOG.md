# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Contract 1.77** (AXIAM 1.10.0): re-vendored `CONTRACT.md`, `openapi.json`,
  `management-registry.json`, `proto/` and the test vectors (now with
  `testdata/conformance-vectors.json`), and regenerated the management surface (218 operations,
  with `audit.verify` and `audit.verify_system`). Response members that a server older than 1.10.0
  omits decode as absent (`Option`).
- **Breaking.** Because the server now has defaults for them, `CreateCertificateRequest::key_algorithm`
  and `validity_days`, `SignCertificateCsrRequest::validity_days` and `CreatePgpKeyRequest::algorithm`
  are `Option`. Leaving one out works only against a server that implements contract 1.77. A struct
  literal of a generated model can also need a new member (`factor_proof`, `callback_config_id`, `iss`,
  `idp_entity_id`, `extra_acs_urls`).

### Security

- **Ids of the session (§27.4 rule 3, TA-49, R-29).** `opaque_enrollment_for_self` sends the tenant id
  of a session only under the credentials of that session: when another task signs in or out in
  between, it fails with `AxiamError::Auth` and sends nothing. The refresh made for a `logout` names the
  ids of the session it ends. Management calls take their ids from the handle or the configuration.
- **Manifest grant drift (§27.6.1 item 5).** `plan` compared a role's grants by permission id only,
  so a manifest stating a `deny` or narrower scopes for a held grant was reported as converged and
  nothing was sent. Effect and scopes are now compared; a difference is an `Update`, applied as
  revoke then grant, and `Outcome::GrantUpdateFailed` says when the role holds neither. A tenant
  with existing drift sees writes on its next `apply`.
- **Reactor (§22.2, §22.3, §22.10).** The MAC was checked over the event serialized again, so a
  genuine event with a number or an escape that `serde_json` writes differently was refused; it is now
  checked over the received bytes. Events above 1 MiB or 128 levels are refused before parsing, a
  top-level name twice is refused, and a handler that panics before it returns its future no longer
  ends the consumer. New: `amqp::reactor::verify_event_bytes`. The sample `grant.pre_assign` handler
  denies a `grantee_kind` it does not know.
- **Revocation feed (§10.4 rule 2).** Guards that found the set stale together fetched one after
  the other and each waited. There is now one background fetch with a 5 s timeout, guards answer
  from the held set, a cancelled caller does not stop it, and the set ages out after the document's
  `ttl`. A document without `revoked` is unusable, no longer an empty list. `ETag`, `Retry-After`
  and `Cache-Control` are honoured, and three failures in a row are logged. New:
  `RevocationFeed::for_client`.
- **SSF receiver (§32.7).** The discovery fetch is one flight that a cancelled `verify_set` or
  `poll` no longer stops or repeats.
- **ES384 (§12.4 rule 1).** Access, ID and logout tokens and SETs signed with a P-384 key now
  verify; the key's type fixes the one algorithm and the header must name it. DPoP proofs may use
  `ES384`, a proof `jti` is at most 256 bytes, and its replay record now outlives the proof by 5 s.
- **Breaking. `https` only (§6).** A plaintext address other than `http` on `localhost`,
  `127.0.0.0/8` or `[::1]` is refused: `JwksVerifier::new`, `RevocationFeed::new`,
  `SsfReceiver::new`, the gRPC target and every discovered endpoint included. A gRPC target that
  is no URL is an error and is no longer handed to the transport.
- **Introspection (§12.1).** `IntrospectionResult` now has `cnf`, `aud` and `permissions`. A
  resource server that introspects must apply the binding rule to `cnf` (`CnfClaim::verify`) and
  compare `aud` with its own. Code that builds the struct itself needs the three fields.
- **Server numbers and answers.** A huge `interval` or `expires_in` no longer panics the device or
  CIBA loop, the body of a 5xx from `ciba_poll` is no longer quoted in the error, and a
  `batch_check` answer with another count than the request is an error (REST and gRPC).
- **Second factor (§2, §5.2, §24.1, §38.1).** A `403` `step_up_required` with `reason_code`
  `second_factor` is `AuthzKind::SecondFactorRequired`, no longer `Denied`. New:
  `SecondFactorProof`, `webauthn_step_up_start`, `mfa_confirm_with_proof`,
  `webauthn_register_finish_with_proof`, `users().delete_mfa_method_with_proof` and
  `reset_mfa_with_proof`, and `*_with_factor` for the provider links. A request that carries a
  `step_up_token` or `factor_proof` is never re-sent after a `401`. A directory account sends its
  directory password for every factor.
- **The PAT is the only credential** of a Protection API call (§20.2 rule 1): a signed-in client
  sent its session cookies and CSRF token with it.
- **Batch limits (§11.2 rule 15).** `batch_check` splits a list of more than 100 checks (REST and
  gRPC) and fails as a whole. An AMQP `AuthzRequest` or `AuditEventMessage` over 65536 bytes is
  refused before it is signed.
- **Guards** take a resource id only as 8-4-4-4-12: braces, `urn:uuid:` and the form without
  hyphens are refused. `AuthzGuardError::misconfigured` logs its message and no longer sends it in
  the `500` body.
- **Overlapping sign-in and logout (§9 rule 9).** `login_opaque` took its place in the order of
  sign-ins only after `login/start`: a `logout` in between did not stop it, and it replaced a newer
  sign-in. It now takes it first, sends neither `login/finish` nor the password of the `optional`
  fallback once overtaken, and sends nothing on a closed client. An overtaken sign-in of any kind
  no longer fetches the JWKS.
- New optional inputs and members: `CallbackReturn` for the `*_with_return` completions (§12.1 rule
  12e), and `UserInfo::email_verified` on the gRPC `get_user_info` (§1.1 rule 5; code that builds
  `UserInfo` itself needs the field). Do not recognise a person by an `email` that is not verified.
- `FactorProof::totp_code` and `state_token` are `Sensitive`, so that no `Debug` output holds them.
- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the SonarQube job, which holds an OIDC token, no longer lets the Rust analyzer run
  `cargo clippy` (build scripts of a pull request).

## [1.9.0] - 2026-12-31

### Changed

- **Contract 1.76** (AXIAM 1.9.0): re-vendored `CONTRACT.md`, `openapi.json`,
  `management-registry.json` and `proto/`, and regenerated the management surface (216 operations in
  30 namespaces). The spec also gains the browser-only `POST /oauth2/authorize/logout`, AXIAM's own
  sign-out confirmation, which no SDK operation calls.
- New optional model members: `ServiceAccountResponse::tokens_valid_after`,
  `AccountLockReport::address_history` (empty when absent, and left out of `Debug`),
  `DirectoryConfig::link_deletion_grace_days` (also on the two request types, and carried by
  `SetDirectoryConfig::from(&config)` so that a replace keeps it), and `algorithm` on the three
  passkey models, `WebauthnCredential` included.
  **Upgrade note:** code that builds one of these types with a struct literal and no
  `..Default::default()` needs the new field.
- A `service_accounts().rotate_secret()` of the account this client is signed in as drops the kept
  service-account token, which ended with the old secret; the next call needs a new sign-in.

- Draw the new consumer test keys at run time

- Keep the browser test servers to their own targets and routes

- Do not print the logout URL, it holds the ID token

- Say that AXIAM asks before it signs a person out

- Correct the rebind, replace and namespace statements

- re-vendor CONTRACT.md (cancelled rebind, close and sign-out)

- Describe contract 1.76 in the README, CHANGELOG and examples

- Cover the rest of the browser tests contract 1.76 requires

- re-vendor contract 1.76 and regenerate the management surface

- Put the doc of assign back on assign

- Say that an apparent sign-out leaves the session alive

- re-vendor openapi.json and management-registry.json

- Bump taiki-e/install-action from 2.91.4 to 2.91.9

### Fixed

- No error quotes the value a JSON decoder stopped at: in a management answer, a token's header or
  claims, a logout token or a DPoP proof. It can be a secret, or whatever the sender wrote. The error
  says what failed, with line and column where there are any.

- `platform().health`, `platform().ready` and `privacy().cancel_delete` need no session (CONTRACT
  §27.4 rule 1). They were refused with `AxiamError::Auth` before any request, so the owner of an
  account marked for deletion, who cannot sign in, could not cancel it.

- `privacy().cancel_delete` is never retried: it is a `GET` that spends its token, so a repeat
  reported a used token although the first request had worked.

- A `GET` redirected to another port of the server's host was followed, with `X-Tenant-ID`,
  `X-CSRF-Token` and, as the `Referer`, the URL (which for `download_export` holds the token). A
  redirect is now followed only within the origin of the base URL, or from `http` to `https` on the
  default ports of the same host. Any other `3xx` is an `AxiamError::Network` that shows neither the
  `Location` nor the body.
  **Upgrade note:** a deployment that answers a read, discovery included, with a redirect to another
  host or port must be configured with that address as its base URL.
- A broker URL without a host (`amqps:///vhost`) is refused. It was read as `localhost`, with the
  `guest` user.
- A discarded AMQP message's exchange and routing key, which its publisher chose, are escaped in the
  log.
- An answer that cannot be read no longer leaves the decoder's error as the source of the
  `AxiamError`: it quotes the value it stopped at, which can be a secret.
- No error of a request holds the request URL: it carried the reset token of
  `password_reset_context` in its query, and the export token of `download_export` in its path.
- An AMQP URL that cannot be parsed is refused with a fixed text. The parser's message was repeated,
  and it quotes parts of the URL.

- `privacy().download_export` and `tenants().export_audit` return the export (`Vec<u8>`), exactly as
  received (CONTRACT §27.8, "Raw bodies"). They returned `()` and threw it away, which lost a
  personal export for good (the link works once) and allowed a tenant to be deleted without its
  audit trail having been kept. `download_export` is never retried, and its `401` now starts the
  one refresh and replay of any other call.
  **Upgrade note:** code that binds the result to `()`, for example by returning it from a
  `Result<(), _>` function, no longer compiles.

- Text put into a management path (an email template `kind`, a data-export token, a consent
  `client_id`, an MFA `method_id`) is percent-encoded. It was inserted as it
  was, so a value holding `/`, `?` or `#` could reach another route. `""`, `"."` and `".."` are
  refused before any request.
- **AMQP consumer**: a signed body that names another tenant than the consumer's own is discarded
  (CONTRACT §8 rule 4, contract 1.76). Every holder of a subkey can sign, so the signature alone did
  not show that a body was meant for this tenant, and the handler ran.
  **Upgrade note:** `ConsumerTarget::tenant_id` must be the consumer's tenant UUID. `consume` and
  `consume_with_tls` now refuse any other text (a slug, a label) before dialling, and a UUID that is
  not the tenant the queue's messages name discards every one of them as `malformed`. The reactor
  (§22) is not affected.
- **Actix guard**: the body of a `401` no longer says why a token was refused (an expired token, a
  wrong audience, a missing claim, a JWKS that could not be fetched, with the transport's error
  text). Every refused token now answers `{"error":"authentication_failed","message":"authentication
  failed"}`; a request with no credential or a non-Bearer scheme keeps its message, and the status,
  the `error` code and the `WWW-Authenticate` challenge are unchanged. **Upgrade note:** an
  application that read the reason from the body reads it from `AxiamExtractorError::error` instead.
  The reason is also logged (`tracing` target `axiam_sdk::middleware`: `debug` for a refused token,
  `warn` when the keys cannot be fetched).
- **Actix guard**: the `500` of a misconfigured guard no longer puts the detail in the body; it is
  logged at `error`.
- `AccountLockReport`'s `Debug` leaves out `old_email`, `new_email` and `current_email` too.
- **Browser build**: after a CSRF refusal, an answer of `GET /api/v1/auth/me` without
  `X-CSRF-Token` is no token; the refused one is not sent again.
- A manifest rebind (CONTRACT §27.6.1) whose `apply` future is dropped between the unassign and the
  assign (a `select!` or a timeout) no longer leaves the subject without the role. The rebind, its
  restore included, now runs to its end in a task of its own, within the client's request timeouts.
  When the future is dropped and the outcome of the unassign stays unknown (no answer, a `5xx`), the
  previous binding is assigned again; after a refusal nothing is assigned. `close()`, `logout()` and
  a new sign-in still end the pair: wait for `apply` before them. Where nobody receives the result and
  the binding is not known to be in place, one `error` is logged (`tracing` target
  `axiam_sdk::manifest`). `tracing` is therefore a dependency of the `rest` feature now. `plan` and
  `apply` of the same client (its clones included) now run one at a time, a rebind under way from a
  dropped run included, so applying again right away does not plan the missing binding as a new one
  without its `tenant_scope`, which widened the role. Another client or process is not waited for. After a rebind
  whose assign and restore both failed, look at `plan` before applying again.
- **Browser build (`axiam-sdk-wasm`)**: sign-in, renewal and logout work (#180). They looked for the
  session cookies, which are `HttpOnly`, so `login`, `loginOpaque` and `verifyMfa` rejected although
  the server had signed the person in, and `refresh` and `logout` sent nothing. The client now takes
  who signed in from the server's answer, sends `X-CSRF-Token` on every request that changes
  something, the authorization checks included, and makes its requests with credentials. A logout is
  always sent. A `403` for an outdated or missing CSRF token is no permission denial: the client asks
  who is signed in, repeats the request once with the current token, or reports `AxiamError::Auth`
  when the session is over. The page may be on another origin of the same site that is on the server's CORS list.
  Native builds are unchanged.
- **Browser build**: a request that changes something does not follow a redirect, a request of a
  session is given up after 30 seconds, and a retry after a `503` or `429` no longer panics.
- The browser example fell back to a password login only for an error text that no longer exists.

- Do not quote the value a JSON decoder stopped at

- Send the three public operations without a session

- No URL in request errors, cancel_delete sent once

- Contract rules for redirects, broker hosts and decode errors

- Follow a redirect only within the origin

- Keep the export token and the broker password out of errors

- Return the bodies of the two exports

- Run one plan or apply of a client at a time

- A 409 to a blind restore does not show the binding stays

- Hide the lock report's addresses in Debug and add TemplateKind::as_str

- Read an absent X-CSRF-Token as no token

- Log why a token was refused and keep the 500 body terse

- Log a rebind nobody receives, restore only an unknown removal

- Keep the wasm crate compiling natively

- Do not tell an unauthenticated caller why a token was refused

- Discard a body that names another tenant (contract 1.76)

- Finish a role rebind when apply is dropped

- Tell an ended session and a stale CSRF token from a denial

- Make browser sessions work without a readable token

### Added

- `TemplateKind::as_str()`, for the `kind` the template operations take.
- The `email_templates` management namespace (eight operations) and
  `privacy().get_oidc_consent_client()`. They need AXIAM 1.9.0 or later.
- **Browser build**: `restoreSession()` takes up the session after a page reload, and
  `AxiamWasmClient.withIds(baseUrl, orgId, tenantId)` builds a client that can renew an expired one
  then (`AxiamClient::restore_session` and `SessionUser` in the crate, `wasm32` only). The result of
  a sign-in has `mfaSetupRequired` when the tenant demands a second factor the account does not have.

- Apply the client-side clauses of contract 1.76

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

## [1.8.0] - 2026-12-28

### Added

- `From<OpaqueEnrollment>` for `management::models::OpaqueEnrollment`, the type
  `CreateUserRequest::opaque` takes: `request.opaque = Some(enrollment.into())`.

- `AuthzGrpcClient::from_client`, `TokenGrpcClient::from_client` and
  `UserInfoGrpcClient::from_client` (features `rest` and `grpc`): a gRPC client on the session of an
  `AxiamClient`, with one token and one refresh for both transports, ended by the client's
  `logout`. The documentation of `new` asked for the client's own `TokenManager`, which an
  application cannot reach: a manager given to `new` is separate, `AxiamClient::logout` does not
  clear it, and it must not be given the client's refresh token.

- `GuardVerifier`, `JwksVerifier::into_guard`, `expect_audiences`, `accept_any_tenant_audience`,
  `accept_permission_tokens`, `expected_audiences`; `Claims::permissions` and
  `AxiamUser::permissions`.
- `SsfReceiver::with_clock`, `MemoryReplayStore::with_clock`.
- TLS offers `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` as well as `X25519MLKEM768`;
  `AxiamClientBuilder::prefer_strongest_kex` orders `SecP384r1MLKEM1024` first.
- A manifest binds one role on several scopes of one subject; `Change::Remove`,
  `Outcome::Removed`. Two entries with one natural name are refused before any request.

- Convert an OPAQUE enrolment for user requests

- Vendor the final contract 1.75; client_ip and registration-token revocation

- MyProviderLinks::managed; document what a person can do next (contract 1.75)

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- Build a gRPC client on the session of an AxiamClient

- Bind one role on several scopes in the manifest (RS-1)

- Offer the NIST-curve hybrids and prefer_strongest_kex (PQ-1)

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- A role manifest no longer carries an empty `tenant_scope` the server holds as an absent one, which
  would reach every tenant: the plan fails before any write.
- A sign-in or a request without session cookies no longer sends an empty `Cookie` header.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access cookie, CSRF cookie or header, or bearer. The federation binding cookie is still sent.

### Fixed: a late pending-MFA-setup answer is refused

- The `403 mfa_setup_required` answer of a sign-in that `logout`, `close` or a newer sign-in overtook
  is now an `AxiamError::Auth`, as a late MFA challenge already was.

### Fixed: `login_opaque` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same `LoginResult`
  with `mfa_setup_required` that `login` returns, not an authorization error. Check it before
  treating a result as signed in, as for `login`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `roles().assign_to_user`, `assign_to_group` and `assign_to_service_account` with
  `tenant_scope: Some(vec![])` now return a local validation error and send nothing. Before, the
  member was left out, which assigns the role for every tenant it reaches. Use `None` for that.

### Added: the rest of contract 1.75

- `TokenExchangeParams::client_ip`: the end user's address as your backend saw it, sent as
  `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence.
- `client.oauth2_clients().revoke_registration_token` ends an initial access token that was not
  used (a used one is a conflict), and `RegistrationTokenResponse::revoked_at`.
- `AccountLockReport::previous_status`. After an unlock, do not assume the account is `Active`.
- `manages_accounts` on federation configurations and `allowed_client_ids` and `single_use` in the
  token exchange block; a server up to 1.7.1 does not send them and they read as `false`, `[]`,
  `false`.
- **Upgrade note:** code that builds `TokenExchangeParams` or one of the changed models with a
  struct literal must set the new fields, or end it with `..TokenExchangeParams::new(..)` /
  `..Default::default()` where the type has it.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Fixed: X25519 gets the second key share again (CONTRACT §6.2 rule 7)

- The default order is now `X25519MLKEM768`, `SecP256r1MLKEM768`, X25519, `SecP384r1MLKEM1024`,
  P-256, P-384. With `SecP384r1MLKEM1024` before X25519, rustls sent the second key share to it, so
  a server without a hybrid group needed a `HelloRetryRequest`.

### Added: `MyProviderLinks::managed` (CONTRACT §38 rule 19, contract 1.75)

- `true` when a provider manages the account's links; `false` when the server does not send it.
- **Upgrade note:** code that builds a `MyProviderLinks` with a struct literal must set the field.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value and no longer refuses the header; only spaces
  and tabs are removed around keys and values. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `logout()` now returns an error when the refresh it needs is refused with `401`
  (before: success), and for any answer of the logout other than `204`. The client is cleared either
  way. After an error, do not tell the person that they are signed out.
- A refresh already on the wire that is answered `401` no longer ends the call: the logout is sent
  once with the access token held.
- A logout and `close()` no longer keep the federation browser-binding cookie; a new sign-in still
  does.

### Added: provider linking, step-up and link offers (CONTRACT §38, contract 1.75)

- `start_provider_link_step_up`, `complete_provider_link_step_up` (`rest::ProviderLinkStepUp`),
  `start_provider_link_with_proof`, `unlink_provider_with_proof`, `rest::LinkProof` with
  `LinkProof::password` and `LinkProof::step_up_token`.
- `get_provider_link_offer` (`rest::ProviderLinkOffer`), `decline_provider_link_offer`,
  `accept_provider_link_offer`.
- `AxiamError::error_code`, `server_message`, `link_offer`. `AxiamError::reason_code` now also answers for a
  `401` that carries one and for a `403` `step_up_required` or `step_up_unavailable`; before, for a `409` only.
- **Source:** `MyProviderLinks` has `step_up` and `first_password`, `LinkedProvider` has `can_step_up`. A full
  struct literal or a pattern without `..` must name them.
- Each new operation is sent once; a `401` starts no refresh.

### Webhook signature v2 (CONTRACT §13, contract 1.75)

- `verify_webhook` checks the `v2` signature, which covers the delivery id and the event type. With a `v2` present
  and both `WebhookVerifyOptions::delivery_id` and `event_type` given, a wrong `v2` is refused whatever `v1` says.
  A header with only `v2` is accepted.
- New: `WebhookVerifyOptions::require_v2` (off by default) refuses a delivery that cannot be checked with `v2`;
  `WebhookSignatureVersion`; `WebhookEvent::signature_version`.
- **Behaviour changes:** `WebhookEvent::delivery_id` is `None` unless the result was verified with `v2`, so it is
  `None` for every delivery of a server older than AXIAM 1.8.0; do not deduplicate on a `v1` result. After `v1`,
  `event_type` is the body's `event` member, not the header. `t` must be digits only, and a stale delivery is now
  reported as `Stale` before its signature is checked.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `require_v2` on.
- Deduplicate by claiming the key atomically with a short lease, extending it to at least 24 hours after the work
  succeeded and releasing it on failure.
- After `v1` the event type is the body's `event` member, which AXIAM's user events do not have. Do not read
  `X-Axiam-Event` in its place: `v1` does not sign it.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on. `manifest().apply`
  counts that as removed (for a `Remove` and for the first half of an `Update`, which then restores nothing) and goes
  on; other errors are reported as before. A direct `roles().unassign_from_*` call still fails with a not-found error.
- Only AXIAM's own `404` counts: the body must be a JSON object whose `error` is `not_found`. A proxy's or ingress's
  `404` (HTML or empty) fails the step, as before the change. `AxiamError::error_code()` gives the body's `error`.
- When an `Update` finds the old assignment already gone and the new assignment then fails, the failure says that the
  subject holds no such binding.

### Upgrading

Read these before upgrading; several calls that used to succeed now fail.

- **Route guards need an audience.** Build the guard's verifier with
  `.expect_audience("axiam:user").into_guard()?` (or `"axiam:m2m"`, or your resource identifier;
  `expect_audiences` for several, `accept_any_tenant_audience()` to opt out) and register the
  resulting `GuardVerifier` as `app_data`. A plain `JwksVerifier` registered there answers every
  guarded request with `500 internal_error`. `JwksVerifier::verify` itself fails with a
  configuration error without an audience or the opt-out. An access token whose `aud` is an array
  is still refused.
- **UMA permission tokens (RPT) are refused** unless the verifier opts in with
  `accept_permission_tokens()`. `require_role` and `require_scope` always refuse one, and
  `require_access` denies a pair it does not list without asking the server.
- **`amqp::hmac::sign_payload`, `verify_payload`, `ReactorReply::sign` and `signature_valid` return
  a `Result`**, and they, `consume`, `consume_with_tls`, `AuthzRequester` and the reactor refuse an
  empty signing key.
- **`GrpcChannelConfig` and `AmqpTlsConfig` have a new field, `prefer_strongest_kex`.** A full
  struct literal needs it, or `..Default::default()`.
- **Management manifests.** `apply` now removes an assignment the manifest does not list, for a
  subject and a role it names together. Run `plan` first and read it (`Change::Remove`). Moving an
  assignment needs AXIAM 1.8.0 or later; an older server refuses the move
  and the old assignment stays.
- **SSF receivers need a synchronised clock.** A SET older than the replay window, or more than
  300 seconds ahead, is refused, and a custom `ReplayStore` is asked to remember a `jti` for the
  window plus 600 seconds.
- **Very large tolerances are refused.** An AMQP or reactor `freshness_skew`, webhook `tolerance`,
  DPoP `leeway_secs` or SSF `replay_window` above 365 days (`MAX_TOLERANCE`) is an error. Before,
  some were replaced by the default without a word and others switched the freshness check off.
  `WebhookVerifyError` has a new variant, `ToleranceTooLarge`.
- **No redirect is followed for a write, a sign-in or a refresh**, whatever the host; the `3xx` is
  returned as the error. A `GET` still follows one within the origin of the base URL.
- **A request that carries `current_password` or a single-use proof is no longer refreshed and sent
  again after a `401`**: the `401` is returned, and the wrong password is counted once.
- **`logout` with the `authenticate_device` credential sends nothing and succeeds**; before, the
  server answered `401` and `logout` returned it.
- **A sign-in, `logout` or `close` ends what the earlier session had under way.** Callers waiting on
  its refresh get `AxiamError::Auth` and their requests are not replayed; a request's late `401` or
  retry, an auto-paged listing, a manifest `plan` or `apply` and a `device_login` or `ciba_await`
  poll stop with the same error. A sign-in that fails changes nothing. A login that `logout` or
  `close` overtook returns an error and signs nobody in. A login that completes after a later-started
  one has signed the client in returns an `AxiamError::Auth` too (before, the last to finish won). `TokenManager::set_tokens` and `clear`
  end a session in the same way, and `set_tokens` replaces the whole session: a refresh token not
  passed to it is gone.
- **`TokenManager::clear` waits for a refresh on the wire**, at most 30 seconds, so that the
  application's sign-out presents what that refresh rotated. A refresh supplied to
  `refresh_if_needed` or to a gRPC client (`RefreshFn`) is no longer dropped when the session
  changes: it runs to its end, nothing from it is stored, and it now fails after 30 seconds. A
  `refresh_if_needed` caller of an ended session gets its `AxiamError::Auth` when that call ends;
  a gRPC call gets it at once. A `refresh_if_needed` future you drop yourself still abandons the
  request.
- **`logout` ends the local session whatever the server answers**, also on a refusal or a timeout,
  which it still returns as the error. Before, the client stayed signed in. Authenticated calls then
  fail with `AxiamError::Auth` without a request until the next sign-in.
- **`logout` may wait and may send a refresh.** It waits for a REST refresh on the wire, and with an
  expired access token or a `401` it refreshes once before logging out. If a refresh already on the wire fails otherwise, the sign-out is still tried
  once with the access token held. A refresh answer that cannot be used is no longer taken for a
  refusal: `logout` reports it.
- **`check_access`, `can` and `batch_check` now refresh on a `401`** and are sent once more
  (contract section 9 rule 1).
- **`oidc_exchange` refuses a token response without an `id_token`** with `AxiamError::Auth`
  (reason `id_token_missing`), and returns none of its other tokens. `IdTokenFailureReason` has the
  new variant `IdTokenMissing`: an exhaustive `match` on it needs that arm.
- **Management manifests refuse two resources of one name under one parent**, on the server (where
  `plan` took the first) and in the manifest.

### Changed

- Say that clear() only waits for the lock

- Cookies keeps one doc comment, so its link resolves on Rust 1.89

- Generated keys, nonces and passwords, no sign-in result in output (CodeQL)

- Timeouts a loaded machine does not reach

- Vendor contract 1.75 with the passed empty tenant scope rule

- Put each summary on its own function; the message redacts a link offer

- Name the server version as AXIAM 1.8.0 or later

- Describe what is sent once and what is redirected

- Cover TokenGrpcClient::from_client

- Say what an interrupted change of inherit leaves behind

- Say that sign-in and session renewal do not work in a browser

- Drop a redundant intra-doc link target

- State what abandons a refresh, what pq overrides and what wasm ignores

- Bring examples, benchmark, README and changelog up to the 1.75 changes

### Fixed

- Clippy and rustdoc of Rust 1.101

- Never carry an empty tenant scope as absent, nor send an empty Cookie header

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- X25519 before SecP384r1MLKEM1024, so it gets the second key share (contract 1.75)

- An element without '=' is a key with no value; 40 vectors (contract 1.75)

- Only a 204 is success; a logout drops the binding cookie (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke a token

- Log out a device credential without a request

- Do not keep the challenge of an older sign-in

- Refresh the account operations once on a 401

- Send a password or a single-use proof once

- Follow no redirect except for a GET

- Drop the tokens of a poll answered after a session change

- Refuse a code exchange answered without an id_token

- Order sign-ins by when they were started

- Do not take an unsent or failed refresh for an ended session

- Let an application's refresh finish when the session changes

- Refuse two manifest resources of one name under one parent

- Give each session its own state, and end it on any change

- Keep a request in its own session, and end it on any logout

- Keep a jti and a nonce through the last accepted instant

- Show prefer_strongest_kex in AmqpTlsConfig's Debug; test a cancelled waiter

- One audience with a metadata URL, one UUID form in an RPT

- Refuse a tolerance or replay window above 365 days

- Check sid, sub and nbf on logout tokens, and nbf on SETs

- Never let a late refresh bring a session back

- Run the gRPC token client's refresh detached too

- Keep the amqp-only build free of dead code (H-059)

- Rewrite the cancelled-leader test for the detached refresh

- Bound a SET's age on both sides (H-116)

- Let a shared refresh outlive a cancelled caller

- Accept fractional time claims, rounded inwards

- Refuse an empty AMQP key, a token without sub, bad times

- Use a JWK only when its alg is EdDSA (CA-07)

- Make a guard state its audience and refuse RPTs (H-059)

- Refuse an empty webhook secret (H-046)

- Keep broker credentials out of errors and Debug output (H-075)

### Security

- A wrong current password is presented once, not twice (CONTRACT.md §5.2 rule 4).
- A `307`/`308` no longer sends a sign-in, a refresh or a write again, with its body.
- An MFA challenge of an older sign-in is not stored after a newer sign-in was adopted.
- A session change no longer drops an application-supplied refresh after the server rotated the
  single-use refresh token, which left the application unable to end the session the server held.
- One cookie store per session: a late answer of an earlier session can no longer set cookies or a
  CSRF token in the current one, and its decisions are never memoised. A late `logout` answer leaves
  a newer sign-in alone. The federation browser-binding cookie is carried across; any other cookie
  the server or a proxy set (a load balancer's affinity cookie, say) now starts empty with each
  sign-in and `logout`.
- `logout` no longer returns `Ok` without a request when a concurrent refresh stopped before it was
  sent, and no longer gives up on the sign-out when a running refresh fails with a server or network
  error.
- A device or CIBA poll answered after a sign-in, `logout` or `close` no longer returns its tokens.
- A code exchange answered without an `id_token` is refused. It used to succeed with no nonce,
  signature or audience checked.
- A route guard must state its audience, and refuses a UMA permission token unless opted in (H-059).
- A JWK is used only if it is an Ed25519 key whose `alg` is absent or `EdDSA` (CA-07).
- An empty AMQP signing key is refused. A token without a non-empty string `sub` is refused (access,
  ID and logout tokens). `exp`, `nbf` and `iat` must be a finite number from 0 to 253402300799;
  fractions are accepted and rounded so that a token never lives longer. A huge `iat` in a logout
  token no longer panics.
- Cancelling the caller that started a session refresh no longer cancels it for the others. This now also
  covers the gRPC `validate_token` and `introspect_token` calls.
- A refresh still in flight can no longer restore an earlier session's tokens or cookies after a
  sign-in, device login, `logout` or `close` (§9 rule 8). `logout` and `close` empty the cookie jar,
  and so does a device login.
- A request answered `401` after the client signed in as someone else is no longer refreshed and
  repeated under that account, and a §16 retry no longer carries it there.
- A DPoP proof's `jti`, and an AMQP or reactor nonce, are remembered through the last instant at
  which the message is still accepted.
- A back-channel logout token whose `sid` or `sub` is present but not a non-empty string is refused,
  also when the other one is good.
- A logout token with a `nbf` more than the clock allowance (at most 60 s) in the future is refused,
  and a SET with a `nbf` more than 300 s ahead or unreadable is `invalid_request`.
- A verifier with `resource_metadata_url` and more than one distinct audience no longer becomes a
  guard (`into_guard` fails).
- A permission entry's `resource_id` is read only in the 8-4-4-4-12 form.
- An SSF SET's age is bounded on both sides (H-116).
- A refused AMQP broker URL is no longer echoed in the `ensure_amqps` error, and the `Debug` output of
  `ReactorConfig`, `ReactorConfigBuilder` and `AmqpTlsConfig` no longer renders the broker password or
  the client private key (H-075).
- `verify_webhook` refuses an empty secret with `WebhookVerifyError::SignatureMismatch` (H-046).

## [1.7.1] - 2026-12-22

### Changed

- Bump github/codeql-action/upload-sarif

- Bump taiki-e/install-action from 2.91.0 to 2.91.4

## [1.7.0] - 2026-12-21

### Added

- **Contract 1.74 (CONTRACT.md §38, §27.16, §34.18, §5.2 rule 4).** Browser provider linking on
  `AxiamClient`: `list_my_provider_links`, `start_provider_link`, `complete_provider_link`,
  `unlink_provider` (no native link; it is a MAY). Management surface grows to 206 operations:
  `users.list_lock_reports`, `get_lock_report`, `resolve_lock_report`, `invite_provider_link`.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

- TLS 1.3 minimum on every transport (contract 1.73, §6.3); pin npm in wasm release

### Changed

- **Source-breaking (contract 1.74).** `users().list_roles` returns `Vec<UserRoleAssignment>`
  (was `RoleAssignment`; adds `source`, `group_id`, `group_name`). `users().delete_mfa_method` and
  `users().reset_mfa` take a trailing `Option<&Sensitive<String>>` `current_password` (sent as the
  step-up body only when given). `mfa_confirm` and `webauthn_register_finish` take a trailing
  `Option<&Sensitive<String>>` `current_password`. `UpdateUserRequest` and `OidcAuthorizeRequest`
  gain `current_password: Option<Sensitive<String>>` and so no longer derive `Serialize`/`Deserialize`;
  `OidcAuthorizeRequest.state` is `Option<String>` (the server ignores it) and
  `OidcAuthorizeResponse` gains `state`, `OidcCallbackResponse` gains `external_account`.
  Re-vendored `CONTRACT.md`, `openapi.json`, `management-registry.json`.
- **Contract 1.73 (CONTRACT.md §6.3, §34.17): TLS 1.3 minimum.** The REST client (including JWKS,
  discovery and §6.1 mTLS calls), the gRPC channel and the AMQP connection now build their rustls
  `ClientConfig` with TLS 1.3 as the only protocol version, per client and with no opt-out; a
  TLS 1.2-only peer fails the handshake as `AxiamError::Network`. The browser build leaves the
  floor to the browser. Re-vendored `CONTRACT.md`. Breaking only for a deployment with a
  TLS 1.2-only hop between the SDK and AXIAM.
- Release workflow: the npm self-upgrade before Trusted Publishing is pinned (`npm@12.2.3`) and
  runs with `--ignore-scripts`.
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.

- Hold tokio below 1.55 on the MSRV leg

- Route the session federation POST through post_federation_json_url

- Share introspect/revoke, federation POST, login and gRPC refresh helpers

- Leave generated code out of duplication detection

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

### Fixed

- `mfa_enroll`, `resend_own_verification`, `webauthn_register_start` and
  `list_my_provider_links` refresh once on a `401` and are sent again; `webauthn_register_start` no
  longer refuses a session whose access cookie has run out.
- `revoke` works for a public client: with no secret configured it sends `client_id` alone.
- Pin attestation verification to the release workflow and tag (SB-26 review, N11)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- Bump github/codeql-action/upload-sarif

- Bump dtolnay/rust-toolchain

- Bump taiki-e/install-action from 2.90.13 to 2.91.0

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Bump actions/setup-node from 7.1.0 to 7.2.0

- Bump taiki-e/install-action from 2.90.11 to 2.90.13

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 (CONTRACT §6.2): post-quantum key exchange.** REST, gRPC and
  AMQP connections offer `X25519MLKEM768` as their first TLS 1.3 key-exchange
  group, with X25519 and P-256 as fallbacks and never required. Each transport
  builds its own rustls `ClientConfig` from a copy of the provider it would
  have used (the process default, else aws-lc-rs for REST/AMQP and ring for
  gRPC), with the hybrid group taken from aws-lc-rs where needed; no
  process-default provider is installed.
- `axiam_sdk::post_quantum_kex_available()` and
  `AxiamClient::post_quantum_kex_available()` (capability query, per
  transport); `AxiamClient::negotiated_key_exchange_group()`,
  `grpc::build_channel_with_diagnostics` and
  `amqp::connect_amqps_with_diagnostics` (negotiated group, rule 5).

- Contract 1.70 post-quantum key exchange (§6.2)

### Changed

- The gRPC channel dials through the SDK's own rustls connector instead of
  tonic's TLS, and the AMQP connection through lapin's custom-connector entry
  point instead of its rustls backend, which installed a process-default
  rustls provider on first use. Trust stores, custom CAs and client identities
  are unchanged.

- re-sync CONTRACT.md at contract version 1.71

- Mint the login password instead of a literal

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 (CONTRACT §34.15): ECDSA P-384 and P-521 keys.** Re-vendored
  `CONTRACT.md`, `openapi.json` and `management-registry.json`;
  `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521` and stays an open enum (an
  unknown value decodes to `KeyAlgorithm::Unknown` with its text, so a
  `certificates.list` page with one does not fail). `EcdsaP384` is the value
  for a `Server` certificate a browser will validate.
- `ca_certificates.generate`, `ca_certificates.generate_signing_ca` and
  `certificates.generate` refuse a `KeyAlgorithm::Unknown` locally with a
  `ValidationError`, before any request (§34.4 R-22).
- §6.1 client identities on P-384 and P-521 (PKCS#8) load and are presented by
  the REST transport, which also verifies P-384 and P-521 server chains trusted
  through `with_custom_ca`. The gRPC transport (tonic on rustls's ring
  provider) cannot sign with or verify P-521: `build_channel` with a P-521
  client key now fails naming the curve, and so does `build()` when an
  application installed ring as the process-default rustls provider.

- P-384 and P-521 client identities and server chains (§34.15 d-f)

- Contract 1.71 KeyAlgorithm EcdsaP384 and EcdsaP521 (§34.15 a-c)

### Changed

- Accept RUSTSEC-2026-0620 (curve25519-dalek AVX-512, nightly-only on 4.1.3)

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Bump taiki-e/install-action from 2.90.6 to 2.90.11

- Bump github/codeql-action/upload-sarif

## [1.4.0] - 2026-11-28

### Security

- **N14 (CONTRACT §10.1 rules 10-12).** `JwksVerifier::verify` and
  `verify_with_proofs` (and so the Actix `AxiamUser` extractor and the
  `#[require_*]` macros) now refuse a token whose JOSE `typ` is present and not
  `at+jwt` (`application/` prefix and case ignored), a token whose claim set
  has a `purpose` member (whatever its value), and a token with no `kid`. The
  single-key JWKS fallback is gone on this path. Before, a `kid`-less MFA
  challenge or WebAuthn state token verified as an access token with only
  `expect_tenant_id` configured.
- **N15 (CONTRACT §11.2 rule 11).** `AxiamUser::roles` is read only from a
  `roles` claim and is `None` when the claim is absent, so `require_role` fails
  closed; it is no longer derived from `scope`. A `roles` claim that is not an
  array of strings no longer fails token verification with 401 (RUS-R1-2): the
  token stays valid and `require_role` answers 403.
- DPoP freshness arithmetic is checked: an extreme `iat` is refused instead of
  overflowing.

### Added

- `#[require_scope(...)]`, `middleware::require_scope_check` and
  `AxiamUser::scopes` (the token's `scope` claim, split on single spaces,
  CONTRACT §11.2 rule 11d). `#[require_scope]` stacks: every stacked attribute
  must pass.
- `Claims::roles` (the `roles` claim; `None` when absent or malformed).
- **AMQP authorization requester (N2, CONTRACT §8 "Signed authorization
  responses").** `amqp::AuthzRequester` (`new` over a channel, or `connect` over
  `amqps://`), `AuthzRequesterOptions` and `AuthzDecision`. It publishes a
  signed `AuthzRequest` to `axiam.authz.request` with a fresh random
  `correlation_id` and `nonce` and a `reply_to` naming a private, exclusive,
  auto-delete, broker-named queue (a name that is empty or starts with `axiam.`
  is refused). An answer is accepted only if it parses strictly (boolean
  `allowed`; `tenant_id`, `nonce`, trailing `hmac_signature` present; no
  duplicate or case-variant keys), verifies under the requester's own tenant
  subkey over the received bytes with the signature member cut out (never
  re-serialized; the decision is decoded from those same bytes), and binds to
  the requester's tenant and to one outstanding `correlation_id` plus `nonce`,
  which is then retired. Anything else is nacked without requeue, never an
  allow, and `check` keeps waiting for the genuine answer. Each discard logs
  one warning on `axiam_sdk::security` with `timestamp`, `exchange`,
  `routing_key` (the reply queue), `tenant_id` (the requester's own) and a
  `reason` (`malformed`, `unsigned`, `signature`, `tenant`, `unknown_request`),
  and never a signature, a nonce or a member of the body (CONTRACT 1.69 §8,
  server #883). A broker `Nack` of the request fails `check` at once (`connect`
  enables publisher confirms; `new` needs a confirm-enabled channel for it).
  The publish is not mandatory, so a request nothing can route to (no
  `axiam.authz.request` queue) is acked and still times out.
  RUS-R1-8 error kinds: kept as `Network`; CONTRACT §2 allows exactly three
  error types and this SDK has no configuration variant. The requester
  requires an AXIAM server of 1.68 or later.

### Changed

- **JWKS fetch concurrency and windows (contract 1.69; axiam#883).** The JWKS
  fetch now runs as a detached single-flight task owned by the verifier, bounded
  by the SDK's own 10 s timeout (request and body) even when the supplied
  `reqwest::Client` has none, and records its real outcome itself: a caller
  whose future is dropped (client disconnect) abandons only its wait, never
  records a failed refresh and never opens a cooldown window. The unknown-`kid`
  window opens when the forced fetch starts, so a burst of cancelled callers
  costs one fetch per window. A verification whose held key set is usable
  (within TTL + 300 s) returns it at once and never waits for a fetch; the
  refresh runs in the background. Every failed fetch, on a cold cache as on a
  held set, now counts for 60 s (previously 10 s for the guard and ID-token
  paths), and every TTL-driven refresh, successful or not, respects the same
  60 s window, so an advertised `max-age=0` never means one fetch per
  verification. A smaller advertised `max-age` is still honoured as the TTL.
- **Typed event consumer (contract 1.69, D-9; axiam#883).** `amqp::consume` and
  `consume_with_tls` now take a `ConsumerTarget` (the consumer's own `tenant_id` and the one
  `EventType`, `AuthzRequest` or `AuditEvent`, it consumes) beside the signing
  key. A body with the other signed type's layout is refused at step 2c as
  `malformed`, before the HMAC and before decoding, and never reaches the
  handler; there is no "match either layout". Consume both queues with two
  consumers. (This is an API change within the unreleased changes.)
- **Discard event (contract 1.69, D-8; axiam#883).** Every discard of the event
  consumer logs exactly one `warn` event on target `axiam_sdk::security` with
  `timestamp`, `exchange`, `routing_key`, `tenant_id` (the consumer's own,
  never read from the body) and `reason` (`malformed`, `unsigned`, `signature`,
  `key_version`, `stale`, `replay`), in the normative reason order; the verified
  bytes are decoded into the configured type (a non-UUID `nonce` or ill-typed
  member is `malformed`) before the `key_version`, freshness and replay gates,
  and the nonce is recorded only after all of them pass. No signature, nonce,
  key or body is logged.
- **Byte-order mark (contract 1.69, D-10).** Both AMQP consumers (the event
  consumer and the `AuthzRequester`) refuse a body whose first byte is not `{`
  (a byte-order mark, whitespace, any prefix) as `malformed`; it is never
  stripped and the loop goes on to the next delivery.
- **Bounded JWKS stale-if-error (contract 1.69, D-10).** The JWKS cache TTL is
  the response's `Cache-Control: max-age` (default 300 s, clamped to at most
  300 s). A failed refresh (transport error, other status, a non-JWKS body, or
  an empty key set) keeps the held keys and never moves the anchor, which is the
  last successful fetch (a `200` with at least one key, or a `304` to the
  conditional `If-None-Match` request); held keys verify until exactly TTL +
  300 s after the anchor and every token is refused after that until a fetch
  succeeds. An unknown-`kid` refresh that fails refuses that token and never
  opens or extends the stale window. Before, an expired cache whose refresh
  failed refused every token at once, and an empty key set replaced the held one.
- Vendored `CONTRACT.md` re-synced to 1.69 (typed event consumer, byte-order-mark refusal, bounded JWKS
  stale-if-error and the wire-form clarification; axiam#883).
- Dependency: `jsonwebtoken` requirement raised from 11 to 12 (adapted to its fallible
  `EncodingKey::from_secret`).

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Tighten the refresh-key tests and fix the changelog placement (#161)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- Name a leaked secret in the failure message instead of printing it

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

- Accept RUSTSEC-2026-0594 (cookie 0.16.2), unreachable

- Read the HKDF salt and domain tag from the contract fixture

- Bump taiki-e/install-action from 2.90.3 to 2.90.6

- Bump github/codeql-action/upload-sarif

- Update jsonwebtoken requirement from 11 to 12

- Bump taiki-e/install-action from 2.90.2 to 2.90.3

### Changed (behaviour change; migration)

- `AxiamUser` gained a public field `scopes`, and its `roles` is now
  `Option<Vec<String>>` (`None` for no `roles` claim, kept distinct from
  `Some(vec![])`); `Claims::scope` likewise reads as `None` when the claim is
  not a string, which makes `require_scope` answer 403 instead of failing the
  token; code that builds an `AxiamUser` with a struct literal must
  add the one and wrap the other. `token::Claims` gained a public field
  `roles: Option<Vec<String>>`, which breaks a `Claims` struct literal
  likewise.
- Access tokens must carry `typ: at+jwt` (or no `typ`), a `kid`, and no
  `purpose`. An access token a pre-1.67 server minted (`typ: JWT`) is refused
  by guards; its holder refreshes (at most one access-token lifetime).
- `require_role` now needs the server's `roles` claim: the application must
  request the `roles` scope (server 1.68, SA-18). Code that relied on a scope
  named like a role must switch to `require_scope`.
- Vendored `CONTRACT.md` (1.68), `openapi.json` and `management-registry.json`
  re-synced; the generated management models regenerated.

### Removed

- The AMQP authz requester no longer offers an opt-out for unsigned responses
  (`AuthzRequesterOptions::allow_unsigned_responses`, with
  `AuthzDecision::unsigned`; added earlier in this unreleased cycle and never released): no
  AXIAM server sends one to a reply queue, so the option could admit only a
  forged response (CONTRACT 1.69 §8, server #881). The requester requires a
  1.68 server; during a rolling upgrade from an older one, use REST or gRPC
  authorization.

### Fixed

- A cold or expired JWKS cache with a failing endpoint is fetched at most once
  per 10 s window instead of once per verification; the lookup fails with a
  network error meanwhile (no stale-if-error).
- The JWKS fetch is bounded by the SDK's 10 s timeout on wasm32 too (#159).
  There the request carries the timeout itself (reqwest aborts a browser
  `fetch` through an `AbortController`); before, only native targets were
  bounded, so a stalled endpoint held the single-flight slot until the browser
  gave up. Native is unchanged: the outer tokio bound applies and a shorter
  timeout set on the client still wins.
- `--no-default-features --features rest` (and `grpc`, `observability`, or no
  feature at all) builds clean under `-D warnings` again: the OPAQUE-only
  `resolved_principal_tenant_id` getter is gated on `opaque`, and the internal
  `Telemetry` dispatcher on `rest`/`amqp`, instead of being dead code. The
  rest-only clippy leg is now part of CI (#160).
- `oidc_refresh` single-flight is keyed per refresh token and resolved tenant
  (a SHA-256 digest; the raw token is never stored). A call with a different
  token used to join another token's in-flight refresh and receive that
  grant's token set without its own token ever being sent; it now makes its
  own wire call, concurrently. The tenant is resolved once before the guard and
  used for both the key and the request; `scope` is not part of the key (#161).
- A failed forced JWKS re-fetch for an unknown `kid` now opens the cooldown
  window too, so a failing JWKS endpoint is fetched at most once per window
  instead of once per unknown-`kid` token (CONTRACT §12.4 rule 2).
- The AMQP event consumer (`amqp::consume`) verifies the bytes that arrived
  (CONTRACT 1.69 §8 step 2, server #882): it parses the delivery strictly (a
  duplicate key at any depth, or keys that differ only by case, is refused),
  cuts the trailing `,"hmac_signature":"<64 hex>"}` from the received bytes
  (a missing, `null`, non-string, non-last or trailing-whitespace signature is
  refused, never repaired), checks that the remaining members are those of an
  `AuthzRequest` or `AuditEventMessage` in declaration order (a signed
  `AuthzResponse` or any other message is refused), verifies the HMAC over
  those bytes and hands the handler the value decoded from them. Nothing is
  re-serialized. Genuine messages containing `<`, `>`, `&`, non-ASCII or
  control characters verify; a test pins it, and the vendored reference
  vectors' `wire_json` is fed through the consumer.
- `AuditEventMessage` writes `metadata` object keys sorted at every depth, as
  the server's wire form does (CONTRACT 1.69 §8 rule 3); before, they came out
  in the order the caller built the `Value`.
- `AuthzRequester` discards a response whose `allowed`, `tenant_id`, `nonce` or
  `correlation_id` is missing or ill-typed as `malformed` before the HMAC is
  tried, so a body with both faults is reported as `malformed`, not
  `signature` (the normative reason order of §8 consumer obligation 4).
- `verify_logout_token` already selected the key by `kid` and refused a
  kid-less token; tests now pin it with a server-shaped token against a
  two-key JWKS, and pin that §10.1 rules 10 and 11 stay off the logout and
  ID-token paths (CONTRACT 1.69 §12.7.6, server #880).

- Key the oidc_refresh single-flight per refresh token (#161)

- Gate OPAQUE-only and transport-only code so rest-only builds are clippy-clean (#160)

- Keep a shorter configured client timeout on native (#159)

- Bound the JWKS fetch by the SDK timeout on wasm32 (#159)

- OI-39 review round 2 (axiam#883)

- OI-39 review round 1 (axiam#883)

- OI-39 addendum points 8 and 10 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-39, axiam#883)

- Pin escaped and non-ASCII text through the consumer; correct step references (OI-17 alignment, round 1)

- Align with contract 1.69 §8 (OI-17 alignment, axiam#882, axiam#883)

- Bound JWKS fetches while the endpoint fails; document the non-mandatory publish (OI wave B, round 2)

- Lenient scope claim, JWKS re-fetch cooldown on failure, requester close and confirms, logout guard test (OI wave B, round 1)

- RUS-R1-1..9, no unsigned-authz opt-out, discard event, strict consumer parse (OI-17, #152, axiam#880, axiam#881, axiam#882, axiam#883)

- access-token rules 10-12, roles claim, authz requester (SA-27, N14/N15/N2)

- Adapt to jsonwebtoken 12's fallible EncodingKey::from_secret

## [1.3.1] - 2026-11-11

### Changed

- Bump github/codeql-action/upload-sarif

- Bump taiki-e/install-action from 2.88.1 to 2.90.2

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

`CONTRACT.md` 1.66 (axiam `5f9d079`, §34.10), `openapi.json` 1.2.0 (spec digest
`sha256:09419a6e…`) and `management-registry.json` are vendored byte for byte; `proto/` is
unchanged. The surface stays 202 operations in 29 namespaces. (Previously in this cycle: contract
1.65, axiam `76d35d9`, the platform's 1.2.0.)

### Added

- **Contract 1.66 re-sync (§34.10).** **No API change**: the §27 layer regenerates identically, and
  the optional `reauthenticate` start input (§12.1 rule 12c) is not ported.
- Test: §12.1 rule 12b (#837) — the `axiam_fed_bind` cookie an `sso_start` response sets is
  presented on the following `sso_complete` of the same client and absent from a second client's
  (`tests/oidc_sso_test.rs`). No §4 change was needed.
- **Native sign-in with a provider ID token (contract 1.65, §37).**
  `AxiamClient::login_with_provider_id_token(provider, id_token, nonce, ProviderIdTokenOptions)`
  (one `POST /oauth2/token`, never retried, no `openid` added, nothing logged or kept) and
  `native_nonce()` / `ProviderNonce { raw: Sensitive<String>, hashed: String }`, with
  `PROVIDER_ID_TOKEN_GRANT_TYPE`. The returned tokens are not adopted, as for
  `login_client_credentials` and `device_login`.
- **`idp_hint` (contract 1.65, §12.1, §26.2 rule 8).** `OidcBeginParams::idp_hint` /
  `with_idp_hint`, emitted once as `axiam_idp_hint`; `oidc_par` carries it in the pushed body only.
  An empty or over-256-byte hint is a local `ValidationError`.
- `AxiamError::retry_after()` and the `retry_after` field of `AxiamError::Auth`: the server's
  `Retry-After` on a rate-limited (`429`) `/oauth2/*` response. Additive: `Auth` is
  `#[non_exhaustive]`, so match it with `..`.
- Regenerated §27 members: `default_idp` on the OAuth2 client types, `refresh_reuse_response`
  (`OAuth2Policy`, `SetOrgSettings`, `TenantSettingsOverride`), `native_login` on the federation
  config types (`NativeLoginTrustRequest`, `NativeLoginTrustResponse`).
- Tests: contract 1.65 §37.9 (1-13), the five `idp_hint` tests and the §9 `invalid_grant` burst
  confirmation (`tests/contract_165_test.rs`).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`,
  `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
  `FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older
  server fails to decode (a `NetworkError`).
- `CONTRACT.md` re-vendored with the 1.65 amendments (sha256 `95ee87ba…`): `idp_hint` carried
  from the begin URL into PAR (§26.2 rule 8), no redirect followed on an `/oauth2/*` POST
  (§12.1 rule 3, §37.2 rule 12).
- `login_with_provider_id_token` with `scopes: Some(vec![])` now sends no `scope` (an empty list
  is none, §37.2 rule 7); it used to send an empty `scope=`.
- `oidc_begin` refuses an empty `axiam_idp_hint` passed as an `extra_params` entry (a local
  `ValidationError`), as it already did for the `idp_hint` option, so begin and `oidc_par` agree.
  An `extra_params` entry is dropped, unvalidated, when the option is set.
- The `/oauth2/*` form POSTs already ran on the redirect-free transport; a `3xx` is a
  `NetworkError` and the form reaches no redirect target. Now covered by a test.

- **A replayed refresh token now ends the session on the server by default**
  (`oauth2.refresh_reuse_response = revoke_session`, §9). No code change: `oidc_refresh`'s
  single-flight guard already makes one wire call per burst and never retries `invalid_grant`.
  Never refresh one token from two places.
- The handoff redirect carries the spent start `state` (§12.1 note 12); documented on
  `HANDOFF_QUERY_PARAM`. This SDK parses no callback URL.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- Bump taiki-e/install-action from 2.87.31 to 2.88.1

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- Name the leaked input, not its value, in no_secret_in_logs_or_errors

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Fixed

- Contract 1.65 review sweep 2 (C165-25)

- Contract 1.65 review findings (C165-04, -14, -17, -20)

### Source-breaking changes

- **`OidcBeginParams` gains a public field, `idp_hint`.** A struct literal that names every field
  needs `idp_hint: None`; `OidcBeginParams::new` and `..Default::default()` are unaffected.
  The generated request types named above also gained members (construct them with
  `..Default::default()` where they derive `Default`, or add the new member).

## [1.1.3] - 2026-10-29

### Changed

- Bump rust-lang/crates-io-auth-action from 1.0.5 to 1.0.6

- Bump taiki-e/install-action from 2.87.29 to 2.87.31

- Bump github/codeql-action/upload-sarif

- Bump Swatinem/rust-cache from 2.9.2 to 2.9.3

## [1.1.2] - 2026-10-23

`axiam-sdk` 1.1.2 carries **contract 1.64** as amended (axiam `b3f8687`, the release branch of
AXIAM 1.1.2). `CONTRACT.md` is vendored byte for byte from `b3f8687`; `openapi.json` and
`management-registry.json` from `356a6da` (platform PR #793 merge; `proto/` unchanged). The surface
stays 202 operations in 29 namespaces. Nothing in this release is source-breaking (the gating
below only changes feature sets that did not compile), so it is a patch.

### Changed

- **`/oauth2/*` and the JWKS fetch no longer follow redirects** (recorded here as C163-17 asks; this
  has been so since 1.1.1, when those calls moved to the session-free transport, which is built
  with redirects off): a `3xx` from the token, introspection, revocation, device-authorization,
  PAR, CIBA, token-exchange or UMA-ticket endpoint, or from the JWKS URI, is the answer and is
  not followed (native targets; in the browser build, redirects are the browser's). The SSF
  receiver's JWKS and discovery fetches use that transport too (below).

### Security

- **CIBA PS256 request signing no longer goes through the `rsa` crate** (RUSTSEC-2023-0071, the
  Marvin attack): `CibaRequestSigner` under `CibaSigningAlg::Ps256` signed the caller's RSA key
  through `jsonwebtoken`'s `rust_crypto` backend, whose `rsa` private-key operations are not
  constant time, and so did the construction-time probe. Both are now signed by `ring`
  (`RsaKeyPair`, `RSA_PSS_SHA256`), and the compact JWS is assembled here; EdDSA is unchanged,
  and ES256 moves to `ring` too (below). Both PEM forms are still accepted: PKCS#8 `PRIVATE KEY`
  and PKCS#1 `RSA PRIVATE KEY`.
  The decoded key DER and its base64 text are wiped after parsing. `ring` and `zeroize` are named
  as native-only dependencies of `rest`; both were already in the graph.
  - **Keys ring does not sign with are refused.** A PS256 key must be 2048 to 8192 bits and a
    multiple of 512 bits; one outside that range (for example a 1024-bit key, which `jsonwebtoken`
    took) is refused by `from_pem` with a local validation error that says so. `ring` also
    rejects some keys `rsa` took for other reasons (for example a public exponent below 65537);
    those get the existing "not a private key that signs under the given algorithm" refusal.
  - **The browser (wasm32) build refuses a PS256 signer**, with a local validation error, since
    `ring` is native-only here.
  - The `RUSTSEC-2023-0071` audit ignore stays, with a corrected rationale: `jsonwebtoken` still
    uses `rsa` only to verify PS256/RS256 signatures, which are public-key operations. Review by
    2026-12-23.
- **ES256 request signing no longer runs on `crypto-bigint` 0.5.5** (RUSTSEC-2026-0387, timing
  variability in operations meant to be constant time): `CibaRequestSigner::from_pem` with
  `CibaSigningAlg::Es256` signed the CIBA signed request with the caller's P-256 key through
  `jsonwebtoken`'s RustCrypto backend (`p256` 0.13, whose scalar arithmetic is on that crate). It
  is now signed by `ring` (a randomised nonce; pinned by a test), the key being a PKCS#8
  `PRIVATE KEY` PEM as before. The advisory is held at 0.5.5 by `elliptic-curve` 0.13, which has
  no fix yet, so it is on the audit ignore list with the reachability analysis (no other
  secret-key use of that arithmetic remains: ES256/ES384 are verify-only, OPAQUE is Ristretto255,
  the mTLS key goes to rustls) and a review date of 2026-12-23.
- **Behaviour note:** the browser (wasm32) build refuses an ES256 request signer, since `ring` is
  not built there (as it refuses a PS256 signer, above); EdDSA is unchanged.

### Fixed

- **A `3xx` answer to an `/oauth2/*` POST is a `Network` error even when its body carries an
  `error`** (C165-25, §12.1 rule 3): `oauth2_error_or_fallback` checks the status before the body.
- **A `429 rate_limit_exceeded` on a device poll is waited out** (contract 1.64, §14.2 rule 9; item
  b): `device_login` waits `Retry-After` as a minimum (never less than one interval, capped at the
  `expires_in` deadline), counts it as one interval, does not raise the interval for it, and polls
  again. Only the `400 slow_down` raises the interval. A single `device_poll` still returns the
  `OAuthProtocolError`. Tested on a recorded sleeper, not the wall clock (§14.6).
- **The SSF receiver's JWKS and discovery fetches send no session cookie** (C163-13): they use
  the session-free transport, so a client that signed in by cookie no longer sends `axiam_*` to
  `/oauth2/jwks`.
- **The `plan` refusal for an open-enum value this SDK cannot send carries a `ValidationError`**
  (C163-07): `e.validation()` is `Some`, `fields[0].field` is the member; the message still names
  the value, which `Unknown(String)` keeps.
- **`--no-default-features --features amqp` compiles again** (C163-17; 52 errors since the
  `uma`, `management` and `token` modules were added): the modules that need the REST transport
  are gated on `rest`; `management::error` (the `ValidationError` of
  `AuditEventMessage::check_action`) is not. CI builds that feature set from now on.
- **A `5xx` on the device poll is a transport failure whatever its body** (contract 1.64 amended,
  §14.2 rule 6; C164-03): AXIAM answers an internal fault `500 {"error":"server_error"}`, which
  ended `device_login` with an authentication error; it is now retried like a bodiless `5xx`.
- **Any `429` on a device poll is the rate-limit wait, whatever its body** (§14.2 rule 9 amended;
  C164-04): a `429 {"error":"slow_down"}` (an older server or an intermediary) no longer raises the
  interval, and a bodiless `429` honours `Retry-After` as a floor. Only the `400 slow_down` raises it.
- **The `device_login` deadline is `expires_in` on the clock** (§14.2 rule 4; C164-05): taken when
  the grant is issued, so the time requests and the callback take counts against it, not only the
  waits. Before, a slow server could be polled after the real deadline.
- **The device poll is retried inside the attempt on a `5xx` or a transport failure** (§14.2 rule
  6, §16.2; C164-25): with retry on (the default), a poll that meets one makes up to three requests,
  honouring `Retry-After` as a floor and never waiting past `expires_in`, before `device_login`
  takes its next interval; a `429` and every other `4xx` are not retried. `.retry_enabled(false)`
  keeps one request per poll.
- **A single `device_poll` types a `5xx` as `AxiamError::Network` whatever its body** (§14.2 rule 6;
  C164-27): `500 {"error":"server_error"}` was an `Auth` error with `oauth_error_code()` set, which
  ended a hand-rolled loop. It is now a network error with no OAuth code, as `ciba_poll` has it.
- **Test strength and one more floor, from the second review round** (C164-38, C164-41): the
  in-poll retry is now tested against a real transport failure (a raw socket that drops the
  connection: two drops then the tokens are three requests; three drops surface the network error;
  retry off is one request), through a single `device_poll` and through `device_login`. When the
  in-poll budget is exhausted on a `5xx` that carried `Retry-After`, the loop's next poll now waits
  at least that long (§16.1: the hint is a floor) instead of one interval.
- On wasm32, `/oauth2/*` requests, the JWKS and SSF discovery GETs, the SSF poll and the RFC 7592
  calls use `credentials: "omit"` (C163-17, C164-07).

### Internal

- CHANGELOG text (C164-48): the 1.1.2 intro paragraph and one bullet are wrapped at about 100
  columns, as the rest of the file is.
- The §14.6 control of the no-cookie test (a `logout`) now runs after the `/oauth2/*` calls;
  `check_action` loses its dead non-`rest` branch; `sign_payload`'s doc points to
  `AuditEventMessage::sign`.
- The message of the reserved-action refusal (`AuditEventMessage::check_action` / `sign`) now reads
  `audit.publish: action: the `tenants.` and `gdpr.` namespaces are reserved … (CONTRACT.md §8); no
  request was sent`, as every local refusal of this SDK does (`local_refusal`). Its type, status 400,
  `ValidationError` source, `operation` and `fields[0].field == "action"` are unchanged; it still
  never names the action.

## [1.1.1] - 2026-10-20

`axiam-sdk` 1.1.1 carries **contract 1.63** (axiam `d919ba0cc`, the release branch of AXIAM 1.1.1).
`CONTRACT.md`, `openapi.json` and `management-registry.json` are vendored byte for byte from
`d919ba0cc` (`proto/` is unchanged). The surface stays 202 operations in 29 namespaces; nothing in
this release is source-breaking, so it is a patch.

### Fixed

- **No session cookie and no `X-CSRF-Token` on any `/oauth2/*` request** (contract 1.63, §6.1 rule
  11, §12.1 rule 3; #710 item a): the token, introspection, revocation, device-authorization,
  PAR, CIBA, token-exchange and UMA-ticket calls now go over the session-free transport and carry
  only `X-Tenant-ID`; the JWKS fetch does too. Before, the per-client cookie jar attached the
  `axiam_*` cookies and `maybe_csrf_header` added the captured token. Tested with a jar that holds
  session cookies followed by a device authorization, a device poll and a token request
  (§14.6).
- **`plan` refuses an open-enum value it cannot send** (C162-07; §27.6.2 item 4): a profile whose
  read carries a `termination_action` or `service_type` this SDK has no name for, on a member the
  manifest does not state, no longer has that value re-sent by the `Update`; `plan` (and so
  `apply`) returns an error naming the member and the value, before any write. Stating the member
  resolves it; a `Create` and a `NoChange` are not refused.
- **Build artifacts untracked** (C162-13): the 438 files under `vendor/axiam-opaque/target/` are no
  longer in the index and the path is ignored.

### Added

- **`AuditEventMessage::check_action` and `AuditEventMessage::sign`** (contract 1.63, §8 "Actions
  the audit ingestion refuses"; #710 item 3): an action beginning with `tenants.` or `gdpr.`, ASCII
  case ignored, is refused locally with a validation error (status 400, source of
  `AxiamError::Network`) that names the namespace and never the action; `AuditEventMessage::sign`
  refuses it and never signs it (no SDK ships an audit publisher, §8), and `check_action` is the
  same test on its own. The action-grammar refusal is optional in the contract and is not ported.

## [1.1.0] - 2026-10-16

`axiam-sdk` 1.1.0 carries **contract 1.62** (axiam `d25413506`, the release branch of AXIAM 1.1.0)
and, because the never-tagged 1.0.1 is folded into it, **contract 1.61** (axiam `058d8e0`) as
well. `CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/` are vendored
byte for byte from `d25413506`. The surface is 202 operations in 29 namespaces.

### Source-breaking changes

A contract record may add a member or widen a type in a minor release (see the README's
Stability section); these are the places where that is visible in Rust source. Wire
behaviour is additive in every case.

- **The request `user_id` is a plain string** (contract 1.62, §27.11 rule 5):
  `CreateCertificateRequest::user_id` and `SignCertificateCsrRequest::user_id` are
  `Option<String>`, not `Option<Uuid>`, so that a value that is not a UUID can be sent and the
  server's `400` is what the caller sees. *Migrating:* `Some(id)` becomes `Some(id.to_string())`.
  The **response** members — `Certificate::user_id`, `GeneratedCertificate::user_id` — stay
  `Option<Uuid>`.
- **`ManagementManifest` gains a public field, `network`** (contract 1.62, §27.6.2). A struct
  literal that names every field needs `network: Default::default()`; the fluent constructors
  and `manifest!` are unaffected.
- **Contract 1.61:** `Certificate`, `GeneratedCertificate`, `CreateCertificateRequest`,
  `SignCertificateCsrRequest` and `SsfStreamInput` gain a field, so a struct literal that names
  every field needs `user_id: None` / `expected_updated_at: None`. Decoding and the request
  builders are unaffected.
- Generated management models gain members from the 1.62 spec (documentation text and the
  new `network` types); `AxiamError::Authz` gains the field `reason_code`. The variant is
  `#[non_exhaustive]`, so a pattern that ends in `..` is unaffected.

### Added

- **The `network` management namespace** (contract 1.62, §36; item l): `client.network()` —
  `list_segments`, `list_profiles` (each with an auto-paging `*_all`), `create_segment`,
  `get_segment`, `replace_segment`, `delete_segment`, `create_profile`, `get_profile`,
  `replace_profile`, `delete_profile`, `get_policy` and `replace_policy`, with the models
  `NetworkSegmentResponse`, `NetworkReplyProfile`, `NetworkReplyProfileInput`,
  `NetworkPolicyResponse`, the create and replace requests, and the open enums
  `NetworkSegmentKind`, `RadiusServiceType` and `RadiusTerminationAction`. Every write is
  version-conditional and issued exactly once; `delete_*` take the `version` as an argument.
  The decision route `POST /api/v1/network/decide` is not SDK work and has no method.
- **`AxiamError::reason_code()`** (§36.4): the `reason_code` of a `409` — `stale_version`,
  `strands_profile`, `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`,
  `duplicate_rank`, `profile_exists`, `other` — surfaced verbatim when it is a value this SDK has
  never seen (the vocabulary is open), `None` for anything that is not a `409`. Branch on it,
  never on the message.
- **`network` in a manifest** (§27.6.2; item n): `NetworkSpec`, `NetworkSegmentSpec`,
  `NetworkProfileSpec`, `NetworkPolicySpec` and `ManagementManifest::with_network_policy` /
  `with_network_segment` / `with_network_profile`. A segment is keyed by site + kind + name
  (`access` or `quarantine`, the wire spelling), a profile by its segment, the policy is a
  singleton; they plan last, in that order. Every stated member is judged on the value as read:
  `filter_ids` compare as a set (and a segment listing one twice is refused before any request),
  and a stated `session_timeout_secs` above the cap is an `Update` whose `apply` the server
  refuses with `403`, reported as given with `apply` stopped and nothing retried. The replace
  bodies are built from the read with its `version`, a profile's `segment_version` is the response
  of the segment write the same `apply` made, and a `409` is that action's failure
  (`Outcome::Conflict { message, reason_code }`, `Outcome::reason_code()`,
  `ApplyReport::reason_code()`). `Target` gains `NetworkPolicy`, `NetworkSegment` and
  `NetworkProfile`. There is still no pruning, so no `Delete` is planned for `network` either.
- **`SsfStreamInput::from_stream_with(&stream, SsfStreamChanges)`** (§32.2; item e): the
  change-taking read-modify-write form. It sends `events_requested` and `expected_updated_at` as
  read (`[]` stays `[]`; the timestamp is the server's own string) and cuts `events_requested` to
  a lowered `events_allowed`; an `events_requested` the caller names is sent as given. The plain
  `From<&SsfStream>` converter remains, and its documentation now names the caller's duty.
- **Certificate.user_id** (§27.11 rule 5, contract 1.61): `Option<Uuid>` on `Certificate` and
  `GeneratedCertificate` — a UUID decodes, `null` and an absent member both read `None`, never
  synthesised from `metadata` — and an optional request member on `CreateCertificateRequest`
  and `SignCertificateCsrRequest`, sent exactly as given and left out when `None`.
- **`SsfStreamInput::expected_updated_at`** (§32.2, §32.3 rule 4; contract 1.61): `Option<String>`,
  sent exactly as the stream's `updated_at` was read and left out when `None`. A `409` on the
  update is a conflict error and is not retried.

### Changed

- **The device grant authenticates its client** (§14.1 rule 2, items m and t; replaces 1.60's
  "never sends `client_secret`"): `device_authorize` and every `device_poll` send the client's
  configured secret as `client_secret` in the **form body** — never `Authorization: Basic`,
  whether the client is registered `client_secret_post` or `client_secret_basic` — and the client
  certificate goes with the connection. A public client sends no credential and is not refused.
  The poll sends `client_id` (it already did). A `401 invalid_client` from either is an
  `OAuthProtocolError`, one request, never retried or refreshed. This SDK does not produce DPoP
  proofs or `private_key_jwt` assertions, so neither is sent.
- **`ssf.update_stream` documents the three meanings of `events_requested`** at the call
  (§32.2, item h): absent resets, an empty list is "none", a list is stored as given and refused
  `400` outside `events_allowed`.
- **`SsfStreamInput::from(&SsfStream)` sets `expected_updated_at`** — the read's `updated_at` —
  so an update built from a read of a stream written since (a receiver's pause or
  narrowing) answers `409` instead of putting the old value back; set it to `None` for the
  previous last-writer-wins. It already carried `events_requested` as read; `Some(vec![])`
  stays `[]` (§32.2: absent would reset the receiver's narrowing to every allowed event).
  (Contract 1.61.)

### Notes

- Items already held, with a test or a check: an assigned `null` is "none" (item f) — the four
  members are `Option<String>`, so `None` is the only way to leave them unset and the key is
  omitted; `expected_updated_at` is the server's own string (item g) — `SsfStream::updated_at` and
  `ScimTargetResponse::updated_at` are strings, sent back byte for byte.
- `CibaPendingList::total_pending` and `truncated` (§33.3 rule 16) are not modelled: the type
  belongs to a console route no operation returns and no SDK drives (item d: "SDK work: no").
- The `[1.0.1]` section of this file, never tagged, is merged into this one.
- **Re-vendor of the 1.62 corrections** (axiam `d25413506`; review C162-11, C162-12): `CONTRACT.md`
  (the §34.6 bullets x to ae, §6.1 rule 11, §12.1 rule 3, §14.6, §27.6.2, §27.9, §27.10, §36.10 and
  the Conformance Statement), `openapi.json` and `management-registry.json` (version 1.1.0, digest
  `sha256:cf0fc71c2061576b077afd48d9903f9f4ef26d66e9edbebe5e3020be89fc59a7`); `proto/` is unchanged.
  The generated management surface is unchanged (`tools/gen_management.py --check` is clean). The
  README now names §36 in its conformance statement and says that manifest pruning is not offered
  in any namespace. A regression test (`tests/oauth2_no_session_bearer_test.rs`) pins that neither
  an adopted device credential nor a cookie session puts an `Authorization` header on
  `/oauth2/device_authorization` or `/oauth2/token` (§14.6, C162-05); no source changed.
- **Re-vendor of the atomicity-race fixes** (axiam `e8722b668`, release PR #716): `openapi.json` and
  `management-registry.json` now document the `409` responses (and `403`/`404` on the account-deletion
  cancel) the server gained; digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`. `CONTRACT.md` and `proto/`
  are unchanged and the generated management surface is unchanged (`tools/gen_management.py --check`
  is clean); no source changed.

## [1.0.0] - 2026-10-10

`axiam-sdk` 1.0.0 is the first stable release of the AXIAM Rust SDK: from here its public API
follows semantic versioning, a breaking change waits for 2.0.0, and security fixes ship in
`1.0.x`. It ships the REST transport (`rest`), gRPC (`grpc`: authorization checks, `get_user_info`,
`validate_token` / `introspect_token`), AMQP (`amqp`: the HMAC-verified consumer and the §22
reactor runtime), OPAQUE login (`opaque`), the Actix-Web route guard and the §11 attribute
macros (`actix`, `macros`, `reactor-macros`), and a WebAssembly build for the browser
(`axiam-sdk-wasm`, REST + OPAQUE). It conforms to **contract 1.60**: CONTRACT.md §1 – §13 and
§12.7, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31,
§32 and §33, with §32.7 and §33.2 signed (PS256, ES256, EdDSA), plus the MUST-level §16 retry
policy and §18 deterministic shutdown, and the §34 clarifications P1 – P12 and §34.4 answers.
The vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are those of axiam
`8df0e11`; `proto/` and `vendor/axiam-opaque/src` are identical to it.

### Breaking changes

Since `v1.0.0-beta17`:

- **`ReplayStore::check_and_record` returns `Result<bool, ReplayStoreError>`**, not `bool`
  (D-7, contract 1.60 §34.2 P4, B1). A store has three answers — seen (`Ok(false)`), not seen
  (`Ok(true)`) and cannot answer (`Err`) — and an `Err` is no verdict: the SET stays unjudged
  and is offered again, where the 1.59 advice ("return `false` when you cannot answer") turned
  an outage into a `replayed` refusal that was acknowledged, losing the event.
  *Migrating:* change the return type, wrap each answer in `Ok(..)`, and return `Err(..)` where
  you returned `false` for an outage. `ReplayStoreError` is
  `Box<dyn std::error::Error + Send + Sync>`; return an `AxiamError` if you want it passed
  through unchanged.
- **`SsfPollResult` gains the public field `unjudged`**, the `jti`s of SETs left neither
  accepted nor refused. *Migrating:* struct-literal constructions and exhaustive
  destructuring of `SsfPollResult` add it (or `..`).
- **`UpdateFederationConfigRequest`'s ten nullable members are `Option<Option<String>>`**
  (contract 1.60 §27.15 note 8): `metadata_url`, `idp_signing_cert_pem`,
  `idp_metadata_signing_cert_pem`, `provider_slug`, `authorization_endpoint`,
  `token_endpoint`, `userinfo_endpoint`, `apple_team_id`, `apple_key_id` and `button_icon`.
  `None` leaves the member as stored, `Some(None)` sends `null` and clears it,
  `Some(Some(v))` sets it. *Migrating:* `field: Some(v)` becomes `field: Some(Some(v))`.
- **Generated management models gain members** from the 1.60 spec, which breaks struct
  literals of the types without `Default`: `CreateFederationConfigRequest`
  (`allow_sha1_signatures`, `idp_metadata_signing_cert_pem`), `ScimTargetInput`
  (`expected_updated_at`) and `CreateNotificationRuleRequest` (`window_minutes`).
  *Migrating:* add each as `None`, or use the read-modify-write `From` conversions.
- **`OidcConfiguration` gains four public fields** (the §21.5 revocation and introspection
  members). It is decoded, not built, by every documented path; a struct literal adds them
  as `None`.
- **MSRV 1.89** (was 1.88): uuid 1.27 requires it. `rust-version`,
  `supported_versions::MIN_RUST_VERSION` and the CI matrix agree; the workspace uses resolver 3,
  so a dependency raising its own MSRV no longer breaks the MSRV CI job first.

### Added

- **SSF receiver helper** (§32.7): `axiam_sdk::ssf::SsfReceiver` with `verify_set` and `poll`,
  `SetFailureReason`, `AxiamError::set_failure_reason`, the pluggable `ReplayStore` and the
  default `MemoryReplayStore` (bounded in time, unbounded in count).
- **CIBA** (§33): `ciba_initiate`, `ciba_poll`, `ciba_await`, `ciba_handle_ping`, the signed
  request form `CibaRequestSigner` (PS256, ES256, EdDSA with the caller's key), and
  `AxiamError::is_access_denied` / `is_expired_token`.
- **RFC 7592 client configuration** (§28.12): `read_client_registration`,
  `update_client_registration`, `delete_client_registration` and `ClientRegistration`. The
  registration access token is `Sensitive`, sent only as a bearer on a session-free transport,
  and writes are never retried.
- **Management namespaces** `saml` (§29), `directory` (§30), `scim_targets` (§31) and `ssf`
  (§32), for 190 operations across 28 namespaces. `bind_secret`, `authorization_header` and
  `credential` are `Sensitive`; `UpdateDirectoryConfig` can send an explicit `null`; the
  contract's rules are repeated at each call site; replace updates have read-modify-write
  `From` conversions.
- Contract 1.60 members: `ScimTargetInput::expected_updated_at` (§31.3 rule 4), passed through
  unchanged — a write that another administrator overtook is `409`, and the
  `From<&ScimTargetResponse>` conversion fills it with the `updated_at` it read;
  `window_minutes` on the notification-rule models (§27.15 note 1), passed through and never
  clamped; `allow_sha1_signatures` and `idp_metadata_signing_cert_pem` on the federation
  configuration models (§27.15 notes 6, 7), sent only when set, with
  `FederationConfigResponse::allow_sha1_signatures` reading `false` when an older server omits
  it.
- `OidcConfiguration` decodes the four contract 1.60 discovery members
  (`revocation_endpoint_auth_methods_supported`,
  `introspection_endpoint_auth_methods_supported` and the two `*_auth_signing_alg_values_supported`
  lists) as optional (§21.5), and the four CIBA members (§33).
- `TelemetryEvent::SsfUnjudged` (§19.1, contract 1.60): emitted when `poll` returns with SETs
  unjudged, carrying their count and the cause, never a `jti`.
- `AxiamError::Auth` gains the `set_reason` field (the variant is `#[non_exhaustive]`).

- The federation update_config null rule, and the 1.60 member tests

- The four contract 1.60 discovery members; a refresh's scope is the token's

- A replay store that cannot answer gives no verdict (contract 1.60 B1)

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- `poll` acknowledges rather than reports a `replayed` SET (§34.2 P2): the documentation,
  `RefusedSet` and the README say to pass it in `ack`, not `set_errs` — this receiver accepted
  it on an earlier poll.
- `mtls_endpoint_aliases` decodes the seventh alias, `backchannel_authentication_endpoint`
  (§21.3.1 as amended in contract 1.58), and an mTLS CIBA call honours it. The tests read
  §21.3.1 vector A from the vendored `CONTRACT.md`, its CIBA row included.
- An `/oauth2` error body without `error_description` is still an `OAuthProtocolError`.
- `federation.update_config` documents the null rule at the call site; `OidcTokenSet::scope`
  documents that after `oidc_refresh` it is the token's scope, possibly narrower than the
  original grant's (§12.1, contract 1.60), which is what the SDK already returned.
- `token_exchange`'s documentation, README and example obtain the `actor_token` from the same
  client's `client_credentials` grant (§15.2 rule 9); the server's `400 invalid_request` for
  another client's token surfaces unchanged and unretried.
- The README says a broker confirm is not evidence that AXIAM saw a message, and that a
  minimal-profile server reads no AMQP queue (§8).
- The `ciba_await` deadline stays anchored at the initiate response's receipt, one of the two
  anchors §34.2 P10 allows.

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 8df0e11)

- The actor token is the exchanging client's own; a broker confirm is not evidence (contract 1.60 15.2 rule 9, 8)

- re-vendor CONTRACT.md at contract 1.60 (draft 58df4ee)

- Contract 1.59 conformance statement and changelog (F-59-01)

- Generated and type documentation agrees with the types (R-28, F-13, F-14)

- Rustfmt the CIBA and RFC 7592 changes

- Pin §21.3.1 vector A from the vendored CONTRACT.md, CIBA row included (R-31, F-3)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Redaction assertions never print the secret they caught

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- Raise the MSRV from 1.88 to 1.89

- Revert "ci: test the stable leg against the newest dependency releases"

- Test the stable leg against the newest dependency releases

- Enable MSRV-aware dependency resolution (resolver 3)

- Bump dtolnay/rust-toolchain

- Bump taiki-e/install-action from 2.87.20 to 2.87.22

- re-vendor openapi.json + management-registry.json after utoipa 6

- Bump github/codeql-action/upload-sarif

- Bump taiki-e/install-action from 2.87.15 to 2.87.20

### Fixed

- `SsfReceiver::poll` no longer loses events (§34.2 P1, R-1): steps 1 – 8 run over the whole
  batch before any `jti` is recorded, so a JWKS or discovery fetch that fails part-way returns
  its error having recorded nothing and the transmitter offers the batch again. Before, the
  earlier SETs' `jti`s stayed recorded and read `replayed` when re-offered.
- A replay store that cannot answer is no verdict (§34.2 P3, P4): `verify_set` raises
  `AxiamError::Network` chaining the store's error, with no reason code, and records nothing;
  `poll` stops asking the store, returns the SETs recorded before the failure and lists the
  rest in `unjudged`. An `AxiamError` from the store passes through unchanged; a SET refusal
  from it is wrapped, so no store failure reads as a verdict.
- A failed SSF key fetch counts toward the once-a-minute limit (§34.2 P6): after a failed
  fill, a failed refresh of the five-minute cache or a failed unknown-`kid` refetch, a SET
  inside the minute makes no fetch and gets a `NetworkError`, so a JWKS outage is not one fetch
  per SET. The SSF configuration fetch is limited the same way. The §10 guard and §12 ID-token
  verification are unchanged.
- `ciba_await` stops on a decisive answer (§34.2 P9, R-12): a `4xx` without an `error` member,
  and any failure after a `200` (a body that does not decode, an ID token that does not
  validate or whose key cannot be fetched), end the loop; only a transport failure, `408`,
  `429` and `5xx` are waited out. Before, it re-polled a spent redemption into
  `invalid_grant`.
- `ciba_poll` retries a `5xx` whatever its body (§34.2 P8) — AXIAM answers
  `500 {"error":"server_error"}` — and surfaces it as a `NetworkError`; it never ends
  `ciba_await`.
- A §16 retry inside `ciba_poll`, as `ciba_await` calls it, never waits past the deadline
  `received_at + expires_in` (§34.2 P10, B3): `Retry-After` is capped at the time left, served
  on the injected `CibaClock`, and a wait that reaches the deadline is followed by no request
  and the local `expired_token`. A bare `ciba_poll` keeps §16's bounded budget.
- `update_client_registration` sends no list its read lacked (§34.2 P12.4, R-23), where it sent
  `[]`, and sends a member of unexpected shape back as read rather than trimming it.
  `ClientRegistration::{redirect_uris, grant_types, response_types}` are `Option<Vec<String>>`.
- Generated documentation (R-28): a replace operation with optional members no longer says
  "every field of the body is required", `ParseSamlSpMetadata` is documented as exactly one
  member rather than a sparse body, and `MtlsEndpointAliases` names seven endpoints.

- A failed key fetch counts toward the minute; ssf_unjudged; a store's own error passes through

- A section 16 retry inside ciba_await never waits past the deadline (contract 1.60 B3)

- No wire struct holding a secret derives Debug (R-19, F-16)

- The RFC 7592 replacement sends no list the read lacked and keeps an unexpected shape (R-23, F-4)

- ciba_await stops on a decisive answer or a failure after the 200; a 5xx is transient whatever its body (R-12, F-2; §33.8 t8 / P8)

- Poll records nothing on a non-verdict failure; the replay store fails closed (R-1, F-1; R-4, F-8(a))

- Never retry a 4xx answer to read_client_registration (§28.12.2 rule 5)

### Security

- No crate-private wire struct holding a secret derives `Debug` (R-19, §7 rule 1): the
  eighteen generated management wire twins and six hand-written response wires, so a
  `{:?}` cannot print a `bind_secret`, `credential` or `authorization_header`.
- The SSF receiver honours no `jwk` or `x5c` header member and fetches keys only from the
  configured JWKS or SSF configuration, over §6 TLS (§32.9).

## [1.0.0-beta17] - 2026-09-25
Contract **1.51**, the dogfooding remediation (CONTRACT.md §1.1.1, §5.2 rule
1, §6.1 rules 6–10, §10.1 rule 9, §27.6.1, §27.13). The vendored `CONTRACT.md`,
`openapi.json` and `management-registry.json` come from axiam `56fbe44`;
`proto/` was already identical.

### Added

- Metadata, two-shape role bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Validate_token / introspect_token (CONTRACT §1.1.1, §10.3, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Acting tenant** (§5.2 rule 1). `AxiamClientBuilder::with_acting_tenant(Uuid)`,
  and on a client `acting_tenant(Uuid) -> Result<AxiamClient>` /
  `clear_acting_tenant()`. Each authenticated `/api/v1` REST request of such a
  handle carries `X-Axiam-Tenant` — the server reads the header only in its
  authentication extractor, so a pre-session route (`login`, `verify_mfa`,
  OPAQUE, the device login, SSO completions, the WebAuthn setup pair,
  `/oauth2/*`) reads no acting tenant, whether or not the header happens to
  be sent there.
  - The id is a `Uuid`, so a slug cannot be sent. The server ignores a value
    that does not parse and answers for the caller's own tenant.
  - The header is sent **only when set**. A client that never asks for it
    sends what it sent before.
  - The acting tenant belongs to the handle. `acting_tenant()` returns a new
    handle over the same session, so concurrent tasks can act on different
    tenants.
  - Once a password or MFA login has reported the principal's reach, the
    on-client form refuses client-side (`AxiamError::Authz`, no wire call)
    unless the principal is `organization_level`, and refuses a tenant outside
    `reachable_tenant_ids`. A client holding no login result lets the server's
    `403` answer.
  - The §17 decision memo is keyed on the acting tenant.
  - REST-only: gRPC acts on the token's tenant, and no metadata key is
    invented for it.

- **`AxiamClient::authenticate_device()`**, the mTLS device login (§6.1 rules
  6–10). It is `POST /api/v1/auth/device` with no body and returns
  `rest::DeviceToken { access_token: Sensitive<String>, token_type, expires_in }`.
  - It fails with `AxiamError::Auth`, **with no wire call**, on a client built
    without `with_client_cert`.
  - The token is adopted as the client's credential and sent as
    `Authorization: Bearer`, with the cookie jar withheld. The server reads the
    `axiam_access` cookie first, so a leftover session would otherwise win.
  - It has no refresh. A `401` on it, at login or later, is surfaced, never
    sent to the refresh guard. A `429` is not an authentication failure.
  - New example: `examples/device_mtls_login.rs`. `examples/device_login.rs`
    is still the RFC 8628 grant.

- **gRPC `validate_token` / `introspect_token`** (§1.1.1, §10.3) on the new
  `grpc::TokenGrpcClient`.
  - Every response field is modelled, including `cnf` as
    `Option<CnfClaim>`; absent and empty stay distinct.
  - `status()` returns `Inactive` / `Bearer` / `SenderConstrained` /
    `Unverifiable`, read from `cnf` and never from `token_type`.
  - `verify_possession(PresentedProofs)` applies §10.1 rule 9. An empty
    `CnfClaim` is refused.
  - The inspected token is a separate, required `&Sensitive<String>`.
  - With no caller token the call fails with no wire call. A token from
    another tenant comes back `valid: false`; that is not an error.

- **`JwksVerifier::verify_with_proofs(token, PresentedProofs)`**, the full
  §10.1 set with rule-9 evidence. **`middleware::PeerCertificate`**: record the
  verified peer certificate in `HttpServer::on_connect`, and `AxiamUser`
  accepts a certificate-bound token that names it. `CnfClaim::verify` is the
  one implementation of the rule-9 table, shared by local and gRPC
  validation.

- **Manifest additions** (§27.6.1, §27.5 rule 5).
  - `ResourceSpec::with_metadata`, compared as the whole JSON object.
  - `RoleBinding`, which is a role key or `{ role, resource, inherit }`, on
    groups, users and service accounts. `inherit` is sent only when `false`.
    One role bound twice to one subject is refused before any request. A
    changed binding is unassign-then-assign, carries the `tenant_scope`
    across, and restores the previous binding when the assign fails
    (`Outcome::BindingUpdateFailed`).
  - `ServiceAccountSpec`. It is reconciled by name, and an ambiguous name fails
    `plan`. A `Create` carries the one-time `client_secret` on
    `Outcome::CreatedServiceAccount` (and `ApplyReport::created_service_accounts()`),
    kept even when a later action fails. `apply` never rotates.
  - `manifest!` gains `metadata`, `at <resource>[, here only]` and
    `service_account` statements.
  - `webhooks` stays unimplemented. Contract 1.51 does not require it.

- **Contract 1.51 model changes** (§27.13), from the regenerated surface:
  - `CertificateType::Server`;
  - `SubjectAltName` (`Dns` / `Ip`) and `subject_alt_names` on both leaf
    requests;
  - `server_cert_allowed_names` on the certificate-policy and settings DTOs;
  - `inherit` on the three assign requests and on every assignment listing;
  - `RoleAssignment::inherits()`, which reads an absent `inherit` as `true`.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- Generate the mocked-login passwords added by C-12 instead of hard-coding them

- Correct C-12 findings and fill the 1.51 manifest documentation gap

- Drop the resume ledger — CI green on c853412

- Keep credential literals and tainted Debug renders out of the new tests (CodeQL)

- Ledger — PR #115 open

- README conformance at contract 1.51, CHANGELOG, coverage for the new manifest paths

- Ledger — steps 1-2 done, CI commands recorded

- Progress ledger

- Bump dtolnay/rust-toolchain

- Bump taiki-e/install-action from 2.87.11 to 2.87.15

- Bump github/codeql-action/upload-sarif

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#116) already implement. The README's conformance line
  moves to 1.52.

- **`X-Tenant-ID`** is now set in one place (`tenant_headers`) on the §1
  authorization, §27 management, `refresh` and `logout` requests. The wire is
  unchanged.

- **A manifest binding of a plain role key over a server assignment that is
  resource-scoped is now an `Update`.** Before, only the binding's presence was
  compared. §27.6.1 defines the plain shape as "no resource", so the next
  `apply` re-binds it tenant-wide.

- `tools/gen_management.py` now emits an externally tagged `oneOf` as an enum,
  and gives a required `inherit` a `true` default. Both are described under
  Fixed.

### Fixed

- Gate TokenManager::has_refresh_token behind the grpc feature

- Never enter the gRPC refresh guard for a non-refreshable credential

- Record the acting-tenant gate from OPAQUE/MFA-setup/WebAuthn-setup completions

- Send X-Tenant-ID unconditionally on every REST request

- Present the device credential on account/webauthn calls and logout

- Box the rebind failure (clippy result_large_err on stable 1.98)

- JwksVerifier::verify enforces §10.1 rule 9 (contract 1.51)

- **`JwksVerifier::verify`, and so `AxiamUser`, the §11 macros and the §28 MCP
  guard, accepted sender-constrained tokens as bearer tokens.** A token bound to
  a certificate (`cnf.x5t#S256`, which every §6.1 device token now carries) or
  to a DPoP key was admitted without proof of possession, against §10.1 rule 9.
  `verify` now refuses any token carrying `cnf`, because it has no evidence to
  check it against. See Breaking.

- **`SubjectAltName` was generated as a struct with no fields.** It compiled
  and serialized as `{}`, which the server refuses. It is now
  `enum SubjectAltName { Dns(String), Ip(String) }`, externally tagged.

- The three role-side assignment listings would have failed to decode against
  a server older than 1.51, which omits the now-required `inherit`. The manifest
  reads those listings to plan. Absent now reads as `true` (§27.13 S-10 rule 3).

- `examples/sender_constrained_guard.rs` said `verify()` did not apply rule 9,
  and would have refused the tokens it meant to accept. It now calls
  `verify_with_proofs`.

- **C-12 conformance review (CONTRACT 1.52, unmerged draft).** Four defects
  the §6.1 device credential could hit after `authenticate_device()`:
  - **N4.3.** `account_post`, `webauthn_post` and `logout` sent no bearer
    credential, so a stale cookie from an earlier session rode along instead
    of the device token.
  - **§5 rule 2.** `login`, `verify_mfa`, `password_reset_context`, the
    WebAuthn setup pair, `account_post`, `webauthn_post` and the three OPAQUE
    calls sent no `X-Tenant-ID` at all — the header is unconditional on every
    request, not only once a session exists.
  - **N5.5.** OPAQUE `login/finish`, `mfa_setup_confirm` and
    `webauthn_setup_register_finish` all complete a login and the server's
    response carries a user object, but the §5.2 rule 1 gate was reset to
    unknown rather than recorded from it.
  - **N4.5 (gRPC).** `AuthzGrpcClient`/`TokenGrpcClient`/`UserInfoGrpcClient`
    entered the §9 refresh guard on every `UNAUTHENTICATED`, even for a
    credential with no refresh token to spend; the guard's own generic
    message was surfaced instead of the server's.

### Breaking

- **A guard built on `JwksVerifier::verify` / `AxiamUser` now answers `401` to
  a certificate- or DPoP-bound token for which it has no evidence.** To accept
  device tokens, record `PeerCertificate` in `on_connect`, or call
  `verify_with_proofs` / `verify_sender_constrained` with the connection's
  certificate. An unbound token is unaffected.

- `GroupSpec::roles` and `UserSpec::roles` are `Vec<RoleBinding>`, not
  `Vec<String>`. `with_roles(["key"])`, `ManifestBuilder::group_role(g, "key")`
  and `user_role(u, "key")` still compile, and a plain binding compares equal to
  its key. Code that reads the vector as strings has to change.

- `ManagementManifest` gains `service_accounts`, and `ResourceSpec` gains
  `metadata`. A struct literal must name them, or use `new()` and the builders.

- `Outcome` and `Target` gain variants. Both are `#[non_exhaustive]`, so only
  an exhaustive `match` compiled against a pre-1.51 copy is affected.

- **The N5.5 fix above (OPAQUE `login/finish`, `mfa_setup_confirm`,
  `webauthn_setup_register_finish`) tightens `acting_tenant()`.** It
  previously always succeeded after these three calls, because the gate was
  left unknown; it now refuses (`AxiamError::Authz`) for a tenant outside the
  reach the response actually reported, exactly as it already did after
  `login()`/`verify_mfa()`. A caller relying on the old, unconditionally
  permissive behaviour after one of these three calls will see a new
  client-side refusal for a tenant its principal cannot reach — the server
  was always going to answer that request with its own `403`.

## [1.0.0-beta16] - 2026-09-19

### Added

- MCP resource-server helpers (CONTRACT.md §28, contract 1.48)

- **The resource-server half of the Model Context Protocol authorization
  handshake, on the Actix-Web surface.** Three free functions on
  `axiam_sdk::middleware` — `protected_resource_metadata`,
  `serve_protected_resource_metadata`, `bearer_challenge` — plus one new
  `JwksVerifier` builder method, `with_resource_metadata_url`. AXIAM is the
  authorization server and implements none of this; your MCP server is the
  resource server, and this is its side.

  ```rust,ignore
  let metadata = protected_resource_metadata(
      ProtectedResourceMetadataOptions::new(
          "https://mcp.example.com/mcp",
          vec!["https://axiam.example.com".to_string()],
      )
      .scopes_supported(vec!["mcp:read".to_string(), "mcp:tools".to_string()]),
  )?;
  let verifier = web::Data::new(
      JwksVerifier::new(http, &base)?
          .expect_tenant_id(tenant_id)
          .expect_audience(metadata.document.resource.clone())
          .with_resource_metadata_url(metadata.metadata_url.clone())?,
  );
  serve_protected_resource_metadata(&metadata, Some(&verifier))?;
  ```

  **No operation performs network I/O**, so §16's retry policy and §9's
  single-flight refresh do not apply and nothing here touches the SDK
  client's own session. The client half of the handshake is deliberately not
  shipped: a helper that read a 401 and acted on it would send a credential
  to whatever host the 401 asked it to.

- **Opt-in and off by default, and the regression proves it.** With
  `resource_metadata_url` unset, `AxiamUser` and `RequireAccess` behave
  byte-for-byte as they did before: no `WWW-Authenticate` on any response, no
  status changed, no body changed.

- **`expect_audience` is now required before `with_resource_metadata_url`**,
  which refuses (`ValidationError`, naming both) otherwise. A resource server
  that publishes "tokens for me carry this `aud`" and then does not check
  `aud` has published a claim it does not honour, and a token minted for a
  *different* MCP server opens it — that is the confusion RFC 8707 exists to
  prevent, so it is impossible to configure rather than merely discouraged.
  Centralized on `JwksVerifier` rather than duplicated on every guard:
  `AxiamUser` and `RequireAccess` both read the one precomputed challenge set
  a verifier carries, so there is exactly one place this can go wrong rather
  than one per guard factory (a deliberate divergence from the TypeScript
  reference port's per-factory revalidation — see below).

- **The document's path is derived from the resource, not chosen**, and
  `serve_protected_resource_metadata` registers exactly one `web::resource`
  — RFC 9728 §3.1's insertion between the authority and the path, with a
  trailing slash carried through rather than trimmed. It answers `200
  application/json` with `Cache-Control: public, max-age=3600` and
  `Access-Control-Allow-Origin: *` (never `Access-Control-Allow-Credentials`),
  and needs **no exemption to serve it unauthenticated**: `AxiamUser` is a
  `FromRequest` extractor a handler opts into by declaring it as a parameter,
  never a blanket `App::wrap`, so the registered resource composes no such
  extractor and is unauthenticated by construction. This is a structural
  divergence from the TypeScript reference port, which needs an explicit
  `isMetadataDocumentRequest` path exemption because Express/Fastify apply
  their guard as global middleware in front of every route, the document's
  own included — Actix-Web has no such global-middleware guard to exempt the
  route *from*, so this SDK ships no equivalent function.

- **One class of 403 gains a header, and only one.** A `RequireAccess` check
  that named a `scope` (via `.with_resource_metadata_url(verifier)`) whose
  decision came back `allowed: false` with `reason_code: "no_grant"` now
  carries `error="insufficient_scope", scope="…"`. The JSON body does not
  change — still `authorization_denied`, and `insufficient_scope` appears
  only in the header. A `denied_by_rule` decision, an absent or unrecognised
  `reason_code`, a denial with no `.scope(...)` call, a `require_role_check`
  failure and a §3 CSRF refusal all carry no header. Where a check also
  carries a §20.3 `with_uma_challenge`, a successful UMA mint wins and
  exactly one `WWW-Authenticate` value is emitted; only an unconfigured or
  failed UMA mint falls back to the §28 challenge.

- **The challenge never says why.** Expired, not yet valid, wrong tenant,
  wrong audience, bad signature, an unsatisfiable `cnf`, a revoked `sid` —
  all of them are `invalid_token`, indistinguishably, and the guard adds no
  `error_description`, no header and no body field that tells them apart. A
  request that carried *no* credential gets a challenge with no `error`
  parameter at all, which is a different answer and deliberately so.
  `bearer_challenge` **refuses rather than escapes** any value outside RFC
  6750's character sets, returning `AxiamError::Network` (a `ValidationError`
  source) rather than emitting `\"`. `BearerChallengeError` is a closed
  three-variant enum rather than a validated string — RFC 6750 §3.1 fixes
  the vocabulary at exactly `invalid_request`/`invalid_token`/
  `insufficient_scope` with no escape hatch, so a fourth value (e.g.
  `invalid_grant`) cannot be constructed at all, a stronger guarantee than
  the reference port's runtime refusal of it.

- **Validation refuses; it never repairs.** `protected_resource_metadata`
  applies every §28.2 rule at construction — absolute URI with no query and
  no fragment, `https` except on `127.0.0.1`/`[::1]`/`localhost`, at least
  one issuer with no duplicates and no query, `NQCHAR` scope tokens in the
  caller's order, `bearer_methods_supported` exactly `["header"]` — and
  returns `AxiamError::Network` (carrying a `ValidationError` source, §2's
  taxonomy unchanged; §28 adds no new error type) rather than normalising,
  trimming, lowercasing or re-encoding anything to make it pass. An empty
  `scopes_supported` and an absent `resource_documentation` omit their
  members rather than emitting `null`. Nothing in the document may come from
  a request, and there is no option that would let it.

- **Tests**: §28.9's five required tests, on the fixture §28.9 names, across
  two files — `tests/mcp_contract_test.rs` for the two framework-independent
  ones (document shape and validation negatives; challenge quoting and its
  refusals) and `tests/mcp_actix_test.rs` for the three that need Actix (401
  with the challenge; 403 `insufficient_scope`; a token whose `aud` is not
  the resource), plus the off-by-default regression. A handful of the
  TypeScript port's sub-assertions have no Rust equivalent because the type
  system rules the scenario out entirely (a non-string `authorization_servers`
  entry, an out-of-vocabulary `BearerChallengeError`) rather than merely
  rejecting it at runtime.

- **No gRPC or AMQP guard to extend.** §28.5 rule 8 permits an SDK "whose
  guard also covers gRPC" to attach the challenge as `www-authenticate`
  metadata on an `UNAUTHENTICATED` status, and forbids an AMQP equivalent
  outright. This crate's `grpc` module is an outbound client speaking to
  AXIAM's own `check_access`/`user_info` RPCs and its `amqp` module is a
  Reactor consumer subscribing to AXIAM's hook events — neither is a
  resource-server guard protecting a service this SDK's consumer builds, the
  way `AxiamUser` protects one on the REST/Actix surface. There is therefore
  no transport-appropriate equivalent to extend on either transport in this
  SDK today; this is a structural fact about the crate's existing surface,
  not a gap left by this port.

- **Contract**: the vendored `CONTRACT.md` is re-synced from
  `ilpanich/axiam`'s `claude_dev/mcp-authorization-server-plan.md` branch
  (`claude/t21-2a-public-clients`) to **1.48** (§28). That branch is ahead of
  `axiam` `main` until the phase lands; `openapi.json` and `proto/` are
  re-synced from the same branch in the same change. No existing SDK
  operation changes signature or behaviour either way.

  **The re-synced `openapi.json` also carries other, already-landed phases'
  schema changes** — the branch is ahead of `main` on more than §28 alone.
  `tools/gen_management.py`'s own drift gate caught the resulting staleness
  in the generated §27 management surface, and regenerating it (mechanically,
  per the tool's own instructions — nothing hand-edited) is what the rest of
  this diff in `src/management/models.rs` and
  `tests/management_surface_generated.rs` is: `CreateOAuth2ClientRequest`
  gains `allowed_resources` (RFC 8707) and `OAuth2ClientResponse` gains
  `managed_by` (the new `ManagedBy` enum) and drops the now-optional
  `client_secret` on a `token_endpoint_auth_method: none` registration;
  `SetOrgSettings` gains four `dcr_*` fields, `dynamic_registration` and
  `external_client_allowed_resources`. All additive, all already normative on
  that branch, and none of it is T21.9's own work — it is recorded here
  because it is real generated-code churn a reviewer will otherwise have to
  puzzle out the source of. **Superseded in part by F-28-01 below**: re-syncing
  from a phase branch is what contract 1.49 now forbids, and both artefacts are
  re-synced once, from `main`, after Phase 21 lands.

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Name §28 in the conformance statement; record F-28-01 (T21.9 T9d)

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes,
  §28.11 row R-3, T21.9 T9d). The README claimed *contract 1.38* and did not
  name §28, while the vendored `CONTRACT.md` was already at 1.48 and this
  SDK's §28 support shipped with it. The contract's own rule is that the
  statement follows the code; it now reads *contract 1.48* and names §28.

- **F-28-01 — `CONTRACT.md` (1.49), `openapi.json` and
  `management-registry.json` re-synced from a merged `main`** (CONTRACT.md
  §28.11 row R-1, contract 1.49's vendoring rule). The phase-branch re-sync
  above left this repository matching neither `ilpanich/axiam`'s tree nor the
  other ten SDKs. All three artefacts are now byte-copies of
  `ilpanich/axiam` `main` @ `e4c62180e`, after Phase 21 landed there:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.49) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  `proto/` is unchanged (byte-identical to `main`). The §27 management
  surface is regenerated in the same commit with `tools/gen_management.py`,
  nothing hand-edited: **160 → 162 operations across the same 24
  namespaces**. `oauth2_clients()` gains `create_registration_token`
  (`POST /api/v1/oauth2-clients/registration-tokens`) and
  `list_registration_tokens` (`GET` on the same path) — the T21.4
  initial-access tokens for RFC 7591 dynamic client registration. New models:
  `CreateRegistrationTokenRequest`, `CreateRegistrationTokenResponse` (carries
  the one-time `initial_access_token`), `RegistrationTokenResponse`, and
  `CimdPolicy` (T21.5 client ID metadata documents), which appears as an
  optional `cimd` field on `OidcPolicy`, `SetOrgSettings` and
  `TenantSettingsOverride`. The `dcr_*` field docs now say "externally
  registered" and record T21.8's per-mechanism counting. Every change is
  additive; no existing field or signature moves. The README's conformance
  statement now reads *contract 1.49*, and its operation counts read 162.

### Fixed

- 1.50 — initial_access_token becomes Sensitive<String> (#480)

### Breaking

- **`CreateRegistrationTokenResponse::initial_access_token` is now
  `Sensitive<String>`, was `String`** (CONTRACT.md §27.5, contract 1.50, #480).
  The RFC 7591 §1.2 initial access token is returned exactly once and never
  retrievable, but it was missing from the registry's curated `(schema, field)`
  table, so the generator emitted a bare `String` and the credential appeared in
  the model's `Debug` rendering — the leak §7 rule 1 and §27.5 exist to prevent.
  `management-registry.json` now publishes
  `sensitive_response_fields: ["initial_access_token"]` for
  `oauth2_clients.create_registration_token`, making it the **fifteenth**
  §27.5 operation, and `tools/gen_management.py` wraps the field like the
  fourteen before it.

  Migration — read the token through the explicit reveal:

  ```rust,ignore
  let resp = client.oauth2_clients().create_registration_token(&tenant, body).await?;
  // before: let token: String = resp.initial_access_token;
  let token: &String = resp.initial_access_token.expose();
  ```

  There is deliberately **no** plain-string accessor kept alongside it: the plain
  accessor is precisely the leak (contract 1.50). `CreateRegistrationTokenResponse`
  also no longer derives `Serialize`, `Deserialize` or `PartialEq`, matching every
  other secret-carrying response model; the wire shape is unchanged, so
  `openapi.json` and `proto/` did not move.

- **`CONTRACT.md` (1.50) and `management-registry.json` re-synced from a merged
  `main`** — byte-copies of `ilpanich/axiam` `main` @ `da94e1d04`:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.50) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |

  `openapi.json` (`b75e30eaa3597d2e1063bb50e7c0e469634ba60b`) and `proto/` are
  unchanged and were not touched. The §27 surface is regenerated in the same
  commit with `tools/gen_management.py` — still **162 operations across 24
  namespaces**, the one field above being the only generated change. The
  README's conformance statement now reads *contract 1.50*.

## [1.0.0-beta15] - 2026-09-15

### Added

- Certificates.sign_csr and the passkey setup pair (contract 1.45) (#105)

- **`certificates.sign_csr` — an end-entity certificate for a key AXIAM never
  sees (CONTRACT.md §27.1, §27.5, contract 1.45).**
  `client.management().certificates().sign_csr(...)`, generated from
  `management-registry.json` like every other operation (§27.8):
  `POST /api/v1/certificates/sign-csr`. The management surface moves
  **159 → 160 operations across the same 24 namespaces**.

  The request, `SignCertificateCsrRequest`, is entirely generator-output —
  the generator already emits a model for it, so nothing needed hand-writing.
  It carries no `subject` and no `key_algorithm`: both are read out of the CSR
  by the server, which is the only place they can be stated without the row
  and the certificate being able to disagree.

  The response is the **existing** `Certificate`, not `GeneratedCertificate` —
  CONTRACT.md §27.5 states this explicitly, because `GeneratedCertificate`'s
  `private_key_pem` field is mandatory and would always be absent here: the
  subscriber's own key never crosses the wire in either direction. A model
  round-trip test constructs every field of `Certificate` and asserts the
  serialized form carries nothing that reads as a private key; a companion
  test round-trips `sign_csr` itself against a fixture that sends a
  `private_key_pem` anyway and confirms it cannot resurface on the decoded
  value — `Certificate` has nowhere to put it.

- **`webauthn_setup_register_start` / `webauthn_setup_register_finish` — a
  passkey or security key as the first factor at forced setup (CONTRACT.md
  §24.1, §24.3, §24.5, §24.7, §24.8, §25.1, §25.2, contract 1.45).** The
  WebAuthn twin of `mfa_setup_enroll` / `mfa_setup_confirm`: a user of a
  tenant that requires MFA, reached via `login()` answering
  `mfa_setup_required` with no factor of their own yet, is no longer limited
  to TOTP for their first factor.

  Both take **no session at all** — the setup token from the interrupted
  login's `403` is the sole credential and travels in the request body.
  Neither call attaches this client's own session credential, even when one
  happens to be configured: a dedicated `webauthn_post_no_session` helper
  skips the `X-CSRF-Token` forwarding every other `webauthn_*` call does, and
  pre-empts `reqwest`'s cookie jar with an explicit empty `Cookie` header
  (the jar only auto-populates one when the outgoing request does not already
  carry one). §24.8 requires a test asserting this on the transport; one is
  included, alongside the happy path and the `400` an account that already
  has a factor gets back.

  `webauthn_setup_register_finish` adopts credentials **exactly as
  `mfa_setup_confirm` does** (§25.2 rule 2): both are completions of the same
  interrupted login and both answer `LoginSuccessResponse`, so this mirrors
  that function's tail — clearing the §17 decision memo, absorbing the
  `axiam_access`/`axiam_refresh`/`axiam_csrf` cookie triple, and leaving the
  client authenticated — rather than the authenticate/discoverable pair's,
  which carries tokens in the body instead. A test asserts the adoption (the
  client's own resolved state, the captured CSRF token, and a state-changing
  call made immediately afterwards carrying it) and a second asserts the
  decision memo is cleared, mirroring `logout_clears_the_memo`.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Bump github/codeql-action/upload-sarif

- Bump taiki-e/install-action from 2.87.5 to 2.87.11

- Re-vendored `CONTRACT.md` (1.45), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam` at `3d5b279`, and regenerated the §27 management
  surface (`tools/gen_management.py`) for `certificates.sign_csr`.

## [1.0.0-beta14] - 2026-09-13

### Added

- The revocation feed, vector C refusal, and the 503 retry pin (contract 1.44)

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `token::revocation::RevocationFeed`, attached with
  `JwksVerifier::with_revocation_feed`.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you attach one. It never fetches on the request path;
  `verify` reads a cached set. And it never fails closed — an unreachable feed,
  a non-`200`, an unparseable body or an unknown `alg` all behave exactly as no
  feed at all, and specifically not as an empty list, which would assert that
  nothing has been revoked. A token with no `sid` is never matched against it.

  `Claims` gains `sid`, read only by this path and with no fallback to `jti`.

- A test pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and §16.1
  already honoured `Retry-After` as a floor. The test asserts both halves on
  the wire, because a retry policy nobody exercises through the public surface
  is the failure §16.7 exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry now fails the call instead of
  falling back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C,
  contract 1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias
  for an `http` endpoint (a development deployment) is still accepted.

  A client built without `with_client_cert` never reads the member at all, so a
  deployment whose aliases are malformed cannot break the clients that never
  use them.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

### Fixed

- Mint the login fixture password instead of writing it down

## [1.0.0-beta13] - 2026-09-12

### Added

- Read the two RFC 8414 discovery members contract 1.42 added

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **SDK contract 1.42 — the two RFC 8414 discovery members the first OpenID
  Foundation conformance run found missing (CONTRACT.md §21.5).**
  `OidcConfiguration` gains `code_challenge_methods_supported` (RFC 7636 §4.3;
  AXIAM publishes `["S256"]` and refuses `plain`) and
  `token_endpoint_auth_signing_alg_values_supported` (the JWS algorithms
  accepted on a `private_key_jwt` client assertion).

  Both are `Option<Vec<String>>` despite `openapi.json` marking them required,
  because RFC 8414 defines no default for either: absence means "this client
  cannot establish that the capability is available", which is a different
  answer from an empty list, and modelling them required would refuse every
  document served by a pre-1.42 AXIAM or a third-party OP.

- **RFC 9449 §10 `dpop_jkt` on pushed authorization requests.**
  `OidcParParams` gains an optional `dpop_jkt`, emitted in the `POST
  /oauth2/par` form only when set. It binds the authorization code to a DPoP
  key at push time, so a code intercepted in the browser cannot be redeemed by
  anyone else.

  Caller-supplied: this SDK verifies DPoP proofs but does not generate them
  (§21.9), so the caller computes the thumbprint from its public JWK with
  `axiam_sdk::token::jwk_thumbprint_s256` — the same function the
  resource-server half uses for §21.7.2 check 10.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  field (the new `MtlsEndpointAliases` type, re-exported from
  `axiam_sdk::oidc`), and the §12 helpers now prefer an alias over the
  top-level entry of the same name on any call made over mutual TLS — that is,
  from a client built with `with_client_cert`. Six operations reach the token
  endpoint (`oidc_exchange`, `oidc_refresh`, `login_client_credentials`,
  `device_poll`, `token_exchange`, `uma_exchange_ticket`), plus `introspect`,
  `revoke`, `device_authorize` and `oidc_par`.

  Absence of the field means "this deployment terminates mutual TLS on the
  issuer's own host", never "mTLS is unsupported": a client without it keeps
  using the conventional endpoints instead of failing. Every field of
  `MtlsEndpointAliases` is itself `Option`, so an endpoint a partial object
  does not name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

### Changed

- Record the contract 1.42 sync, its one break, and the stale op count

- Pin the contract 1.42 behaviour, and adopt dpop_jkt at every call site

- Re-vendor CONTRACT.md, openapi.json, management-registry.json at 1.42

- Bump taiki-e/install-action from 2.87.0 to 2.87.5

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract **1.42** (upstream `cdedf33`). This repo was
  vendored at 1.40, so the sync absorbs **two** revisions.

  The registry grows from 155 to **158 operations across 24 namespaces** — the
  `privacy` namespace gains `list_consents`, `grant_scope_consent` and
  `withdraw_scope_consent` — and the generated §27 surface is regenerated
  accordingly. `openapi.json` adds the `Address`, `AuthnRequestParamsMode`,
  `ConsentView`, `GrantScopeConsent`, `OidcPolicy` and `UserInfoPostForm`
  schemas, `client_secret_basic` to `ClientAuthMethod`, and optional members to
  nine existing schemas. `proto/` is byte-identical upstream, so the gRPC and
  AMQP surfaces are untouched.

  Everything above is additive on the wire. The one source-level break is
  listed below.

### Fixed

- Always send the tenant on the PAR redirect, not only when advertised

- Stop doubling and stop dropping a tenant the document already scoped

- Wrap generated doc lists as lists, and regenerate at 158 ops

- **The tenant is no longer doubled on, or stripped from, an endpoint URL the
  discovery document already scoped (contract 1.42).** Since the conformance
  run, AXIAM publishes `?tenant_id=<uuid>` *inside* the endpoint URLs it
  advertises — `authorization_endpoint`, `token_endpoint`,
  `revocation_endpoint`, `introspection_endpoint`,
  `device_authorization_endpoint`, `pushed_authorization_request_endpoint` and
  `end_session_endpoint` — whenever the discovery request named a tenant or the
  deployment configures a default one. Two call paths got this wrong:

  - the shared `/oauth2/*` URL builder **appended** a second `tenant_id`,
    producing `?tenant_id=A&tenant_id=B`, which the server cannot deserialise
    into one `Uuid`. It now replaces any `tenant_id` the endpoint already
    carries and preserves every other query parameter, as RFC 6749 §3.1/§3.2
    require of a client adding parameters of its own;
  - `oidc_par` **cleared the query outright** when building the redirect
    target, so the browser arrived at `/oauth2/authorize` with no tenant at
    all. That endpoint reads `tenant_id` for a request carrying no
    authenticated principal — which is every browser on a PAR redirect,
    since logging in is what the redirect is for — and answers `401`
    without it. The redirect now always carries the tenant the push was made
    under.

    Sent unconditionally rather than copied from the advertised endpoint:
    `oidc_discover` fetches `/.well-known/openid-configuration` with no
    tenant of its own, so a multi-tenant deployment configuring no
    `oauth2_default_tenant_id` serves a document with no tenant in it, and
    copying only what the document published would have left exactly that
    deployment at the same `401`.

    §26.2 rule 2 is unaffected: `tenant_id` is AXIAM's tenant routing
    parameter, never part of the pushed body, so no query-string copy can
    contradict a pushed one. Every other pre-existing query parameter is
    still dropped.

  Both `/oauth2/*` back-channel calls and the PAR redirect are covered by
  tests verified to fail without the fix.

- **Generated `///` doc comments no longer reflow Markdown lists into invalid
  Markdown.** `tools/gen_management.py` collapsed each paragraph wholesale,
  which ran an upstream description's bullets together mid-line and left their
  continuations flush against the margin — enough for rustdoc to stop
  rendering the list and for `clippy::doc_lazy_continuation` to fire on every
  continuation line, failing a `-D warnings` build of code nobody had edited.
  List items are now wrapped individually with their continuations indented.
  No pre-existing doc comment changed.

### Breaking

- **`OidcParParams` gains a `dpop_jkt` field.** Code constructing it with a
  struct literal must add `dpop_jkt: None` to keep its current behaviour; the
  emitted request is unchanged when it is `None`. No other public type gained
  or lost a field, and no behaviour changed for a caller that passes `None`.

- **Not a source break, but read it as one if you depend on the ID token:**
  as of contract 1.42 AXIAM no longer puts `tenant_id`, `org_id` or `email` in
  the ID token (OIDC Core §5.4). This SDK never typed them — they arrived in
  `IdTokenClaims::extra` and simply stop arriving — so nothing here changed,
  but code reading `id_claims.extra["tenant_id"]` will now find nothing.
  Resolve the tenant and organisation from the access-token claims returned by
  login (which still carry both), or from UserInfo.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Enforce TLS on the discovery-supplied jwks_uri (X-2)

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 tools/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- The four public "Sign in with X" operations (CONTRACT §12.1, 1.38)

- **Contract 1.38: the four public "Sign in with X" operations.** `sso_providers`,
  `sso_start_oauth2`, `sso_complete_oauth2` and `sso_complete_handoff`, under the
  exact CONTRACT.md §12.2 Rust names, as methods on `AxiamClient` beside the nine
  §12 operations that came before — §12.2's host rule is unchanged by their
  arrival, and this SDK has no packaging constraint that would justify a second
  host. New module `src/oidc/federation.rs`; new public types
  `oidc::FederationProvider` and `oidc::FederationProviderList`, matching the
  §12.1 SDK-type table. Upstream: ilpanich/axiam#398.

  Four things worth naming, because each is a rule an implementation can satisfy
  by accident and break by accident:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `sso_providers` returns `Ok` with an
    empty list for every one of them and synthesises no not-found: the endpoint
    is shaped so it cannot enumerate organization or tenant slugs, and an SDK
    that told the three apart would rebuild that oracle in the client.
  - **`protocol` selects the start operation** (§12.1 note 10), never
    `provider_kind`: `OidcConnect` → `sso_start`, `OAuth2` → `sso_start_oauth2`,
    `Saml` → the SAML login endpoint, which is not a §12 vocabulary operation.
    `FederationProvider::protocol` is therefore surfaced as the wire string,
    alongside `PROTOCOL_OIDC_CONNECT` / `PROTOCOL_OAUTH2` / `PROTOCOL_SAML` to
    compare against; narrowing it to an SDK enum would turn a value added
    server-side into a deserialization failure for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). This SDK
    computes no verifier and sends no challenge on that path, and a test asserts
    the absence rather than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a,
    new at 1.38). On the SAML and Apple flows the identity provider never
    validates the SPA `redirect_uri`, so the server confines it to its own issuer
    origin plus `AXIAM__AUTH__SSO_SPA_ORIGINS`. It surfaces as
    `AxiamError::Network` — §2's `400` row, the taxonomy's
    configuration/programming-error member, distinct from the `AxiamError::Auth`
    a `401` gets — and is not retried, because the deployment will refuse the
    same origin every time.

  `oidc::HANDOFF_QUERY_PARAM` (`axiam_handoff`) and `oidc::HANDOFF_CODE_TTL_SECS`
  (60) are exported for callers driving the browser hop, in the same style as the
  module's existing protocol constants. A handoff `401` is terminal: the
  redemption makes exactly one wire call, so it cannot become a retry by
  accident.

- `tests/oidc_login_providers_test.rs` — 17 tests. The wire-shape half reads the
  vendored `openapi.json` and asserts method, path, media type, the success
  schema names, that the `sso_providers` identifiers are declared `in: query`,
  and that neither OAuth2 start schema carries PKCE material; the SDK half
  asserts that what actually reaches the wire matches. The rule half covers note
  9 (all three empty-list cases), note 10 (all three dispatch branches, with a
  `Saml` provider whose `provider_kind` is `google` so that a kind-based dispatch
  fails), note 12 (a handoff `401` is terminal and exactly one request is sent)
  and rule 12a (a `400` from either start operation is `Network`, not retried,
  and does not collapse into the `401` case).

### Changed

- Regenerate the §27 surface from the re-vendored artifacts

- State contract 1.38 conformance and document the thirteen §12 operations

- Wire shape and the four load-bearing rules for the 1.38 operations

- Re-vendor CONTRACT.md 1.38, openapi.json and management-registry.json

- Bump taiki-e/install-action from 2.86.5 to 2.87.0

- Bump github/codeql-action/upload-sarif

- Update argon2 requirement from 0.5 to 0.6

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/`, `opaque-test-vectors.json` and `vendor/axiam-opaque/src`
  did not change upstream and were re-verified as already identical rather than
  re-copied. `management-registry.json` moves only its `spec_digest`:
  `operation_count` stays at 155, so the §27 surface is untouched.

- The README's contract-conformance statement now names **contract 1.38** and
  §12's thirteen operations; the §12 section documents the four new ones and the
  rules above.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  the acting-tenant header is named in exactly one doc comment
  (`src/rest/auth.rs`) and is never emitted; every request sets `X-Tenant-ID`
  from `tenant_header_value()`, and nothing varies it per endpoint.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35, carrying 1.34 — service-account RBAC, principal tenant, tenant scope

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been
  fanned out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds
  155 operations across 24 namespaces — 1.35 changed only its `spec_digest` —
  so the eight §27 operations below arrived with 1.34 and are new here
  regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight
  generated operations: `roles.list_service_accounts`,
  `roles.assign_to_service_account`, `roles.unassign_from_service_account`,
  `groups.list_service_accounts`, `groups.add_service_account`,
  `groups.remove_service_account`, `service_accounts.list_roles` and
  `service_accounts.list_groups`. `unassign_from_service_account` takes the
  same optional `resource_id` query parameter as the user and group unassign
  calls: omitting it removes the *global* grant specifically, not every grant
  of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains `tenant_id`, `principal_tenant_id`,
  `principal_tenant_slug` and `org_id`. Absent means equal — a server older
  than 1.34 omits them and cannot switch the acting tenant either, so
  `principal_tenant_id` falls back to `tenant_id` rather than to `None`. Read
  `org_id` from the session instead of resolving a slug through `GET
  /api/v1/organizations`, which is `super-admin`-only.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenant_scope`
  appears on the three assignment request bodies and on the assignment objects
  the read paths return, and `LoginResult::reachable_tenant_ids` reports a
  narrowed principal's reach. Omitted means unrestricted, which is what every
  assignment written before the field existed already meant.

### Fixed

- Point the intra-doc link at where AxiamClient actually lives

- Format the new test file, and stop spelling credentials out in it

- Retain the packaged tarball so build-provenance has a subject (#90)

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the
  tenant the *account* lives in, not whichever tenant the client is currently
  pointed at, and a record sealed against the acting tenant is refused with
  "the OPAQUE session was issued for a different tenant".

  `opaque_enrollment` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour, which is
  correct for creating *another* account; the new
  `opaque_enrollment_for_self` seals against `principal_tenant_id` and is what
  a self-service password change must call.

  The two collapse to the same request for every ordinary principal, so this
  only bit an organization-level account that had switched tenant — which is
  why it survived every test written against an ordinary one.

- **An empty `tenant_scope` is no longer put on the wire.** The server refuses
  `[]` with `400`: an assignment reaching no tenant is a grant that does not
  exist rather than a restriction. `Option::is_none` alone did not prevent it,
  because the natural way to build the field is to collect into a `Vec` and
  wrap it, which yields `Some([])` for "no tenants named". Both spellings of
  absent now serialize the same way — by not appearing.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but
the AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin
UI, and the `openapi.json` vendored alongside that contract. The server never
reads `X-Tenant-ID` at all.

Documentation added here for §5.2.3 rule 4 therefore names `X-Axiam-Tenant`,
because a tenant switch sent under the other name is not refused — it is
ignored, and the request quietly acts on the principal's own tenant instead.
The discrepancy has been reported upstream; this SDK's existing `X-Tenant-ID`
sends are left as they are, being out of scope for a contract re-vendor.

- **The release job no longer fails after publishing.** `cargo publish`
  assembles its tarball under `target/package/tmp-crate/` and deletes it once
  the upload returns, leaving only the unpacked verification directory behind.
  The `actions/attest-build-provenance` step therefore globbed
  `target/package/*.crate`, matched nothing, and failed the beta04 release with
  `Could not find subject at path target/package/*.crate` — *after* both crates
  were already live on crates.io and could never be republished.

  Both members are now packaged with `cargo package` (which runs the same
  verification build *and* retains the tarball) before being published with
  `--no-verify`, and a guard step asserts the attestation subject exists before
  anything is uploaded. The retained tarball is byte-identical to the one cargo
  uploads, so the attestation still covers exactly the bytes crates.io serves.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Attest the published crates, pin actions by digest, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this crate reaches it through the ordinary builder and
  needs no new surface:

  ```rust
  AxiamClient::builder()
      .base_url("https://iam.example.com")?
      .tenant_slug("organization")
      .org_slug("globex")
      .build()?
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Refuse a blank tenant_slug instead of sending it as ""

- **`build()` now refuses a blank `tenant_slug` or `org_slug`** (CONTRACT.md §5,
  §5.2.1 rule 2). `.tenant_slug("")` used to build a client that put
  `tenant_slug: ""` on the wire on every login. Nothing can carry an empty
  slug, so the server resolved nothing; on `/auth/opaque/login/start` it failed
  on the workspace *before* the tenant's OPAQUE mode was read, so the `404` of
  §23.4 rule 10 never arrived, this crate had no fallback to take, and sign-in
  failed even against a tenant with OPAQUE **disabled** — reported as `invalid
  credentials`, which sends a user off to reset a password that works.

  Checked at `build()` rather than in `tenant_slug()`, which returns `Self` and
  has nowhere to put an error. `""` is exactly as much of a tenant as none at
  all, so it earns §5's existing refusal.

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- The manifest! declarative form, plus §27 examples

- Declarative manifests — plan and apply (§27.6)

- Generate the §27 surface — 146 operations, 24 namespaces

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`search` on all twenty paginated management operations** (§27.4 rule 4).
    It is a third field on `PageRequest`, not a third argument on twenty
    generated `list` methods:

    ```rust
    client.users().list(PageRequest::first(50).search("ada")).await?;
    client.users().list_all(PageRequest::first(200).search("ada")).await?;
    ```

    Putting it on the page request is what makes `list_all` carry the term
    across the whole walk. A walk that filtered its first request and not the
    rest returns the matches followed by the unfiltered tail, which from the
    caller's side looks like a server bug.

    The server applies it **before** `offset`/`limit`, so `Page::total` counts
    matches rather than rows — which is what lets a pager built on it show a
    page count belonging to the result set it is paging. A blank or
    whitespace-only term sends no `search` key at all, so a search box that
    fires on every keystroke does not ask a different question once it is
    cleared. The server's length cap is deliberately **not** copied here: a
    client-side truncation the server would not have made is a silently
    different query.

  - **`resend_own_verification()`** (§25.1, §25.7) —
    `POST /api/v1/users/me/resend-verification`, for a caller that is signed in
    to the account it is asking about. It takes no address, and reports what
    happened: `Ok(())` for enqueued, a conflict for already-verified-or-
    ineligible, a network error for the daily limit.

    `resend_verification` still exists and still answers `Ok(())` whatever
    happens, because it takes an address from an anonymous caller and a truthful
    answer there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult::organization_level`** (§5.2) — whether the account that just
    signed in is an organization-level principal, whose global grants apply in
    every tenant of its organization. Check it before offering a tenant switch:
    an ordinary tenant principal changing `X-Tenant-ID` gets a `403`. `false`
    against a server older than contract 1.31, which is the safe reading of
    absent.

  - **`Tenant::kind` and `models::TenantKind`** (§27.11) — ordinary tenant or
    the organization's own scope. `None` on a row written before that scope
    existed. Read-only: it is not on `CreateTenantRequest` or
    `UpdateTenantRequest`, and a client that could set it could ask for a second
    organization scope and be refused at the database rather than at the type.

  - **`MtlsTrustAnchorResponse::trusted_anchors`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `None` is **not** zero: it
    means there was no listener to ask (plaintext, or `client_auth` off), which
    is the case `restart_required: true` already reports.

  - **`Certificate::bound_service_account_id`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `certificates().list()` and `None` on `certificates().get()`. The SDK does
    not spend a second request filling it in there.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#87)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#85)

- Gate the generated §27 surface against the registry

- Raise coverage on the paths the first pass missed

- Document the §27 management surface

- The §27.9 semantics a generator cannot write

- Generate a conformance test that reaches all 146 operations

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated management enums are now open.** A value this SDK's copy of the
  spec does not list decodes to `Unknown(String)` carrying it verbatim, instead
  of failing the response it arrived in (§27.11 rule 1). A closed enum turns the
  next `kind` or `status` the server adds into a parse error on the whole
  `list` — taking down every record on the page over one field of one of them,
  including the records the caller was after. Re-serializing round-trips the
  original string, so read-modify-write does not silently rewrite a field this
  SDK did not understand.

  Consequence: these enums are `Clone` and no longer `Copy`.

- **`PageRequest` is `Clone` and no longer `Copy`**, because it now holds an
  owned search term. Call sites that relied on the implicit copy — reusing one
  value across several `list` calls — need an explicit `.clone()`, or a fresh
  `PageRequest::first(n)` per call.

### Fixed

- Two rustdoc links in the contract 1.31 doc comments

- Resolve broken intra-doc links in the §27 management module

- **`tools/gen_management.py` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so regenerating against the new
  registry crashed on `certificates.list` — a page with no element type. The
  generator now takes the base name through the `allOf` and folds the
  projection's added fields onto the base model as optional. (The registry-side
  half of this is AXIAM PR #386.)

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- Bump taiki-e/install-action from 2.85.13 to 2.86.5

- Update scrypt requirement from 0.11 to 0.12

- Bump github/codeql-action from 4.37.7 to 4.37.8

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

### Fixed

- Drop the removed length argument from scrypt::Params::new

## [1.0.0-alpha43] - 2026-08-24

### Added

- Expose the supported-version range and pin the policy in a test (#79)

- **`axiam_sdk::supported_versions`** — `MIN_RUST_VERSION`, `EDITION` and
  `NEWEST_TESTED`, making the supported range readable from code. This crate already
  gated on both ends of that range (D-10, `toolchain: ["1.88", stable]`), which is why
  it was the model the other ten AXIAM SDKs were brought in line with; this adds the
  readable surface those SDKs now expose, so the family is consistent.

- **`tests/version_policy.rs`** — binds `rust-version`, `edition`, the CI matrix and
  the three constants together.

  Two of its assertions are worth more than the parity checks. It asserts the upper
  leg stays **`stable` rather than a pinned version**, because pinning would freeze
  the newest end at whatever was current the day someone wrote it and quietly stop
  testing anything after that — while still looking like a two-legged matrix. And it
  asserts the **MSRV is high enough for the declared edition** (2024 needs 1.85+),
  since those are set independently in the same file and lowering one without the
  other yields a manifest promising a toolchain the edition cannot compile on.

- **`examples/version_compatibility`** — reports the supported range and how to build
  against either end. Declared with no `required-features`, so it builds in the same
  minimal configuration a consumer might use.

- **A "Supported Rust versions" section in the README**, stating why the floor needs
  no preflight (Cargo enforces `rust-version` during resolution) and why the upper end
  cannot be enforced at all.

### Changed

- Nothing in the build or the CI matrix. `rust-version`, `edition` and
  `toolchain: ["1.88", stable]` are all unchanged — this crate was already correct,
  and the additions above only make that state legible and hard to drift out of.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Act on `mode` when KE2 fails — CONTRACT.md §23.4 rule 7

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)

- Re-vendor CONTRACT.md 1.29 and openapi.json 1.0.0-alpha40

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **OPAQUE `login/start` now reports the tenant's mode, and §23.4 rule 7 acts
  on it.** The response gained an optional `mode` field carrying `opaque_mode`
  — `"optional"` or `"required"`, never `"disabled"` (that path still answers
  `404`). When `KE2` fails to open, `login_opaque` still sends no `KE3`, but
  what it does next now depends on that field and on nothing else: under
  `optional` it retries over `POST /api/v1/auth/login` with the same
  credentials and returns that call's outcome; under `required`, an
  unrecognised value, or no `mode` at all (a server older than the field) the
  failure stays an `AuthError` and the plaintext path is never tried. Without
  the `optional` clause, enabling `optional` locked out every user of a tenant
  mid-migration — every account has no OPAQUE record until its password is
  next set, so the exchange fails for all of them. `mode` is **not** downgrade
  protection and is not documented as such: a hostile server wanting the
  plaintext could simply answer `404`.

- Re-vendor `CONTRACT.md` at 1.29 and `openapi.json` at 1.0.0-alpha40.

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- Add WebAuthn (§24), account lifecycle (§25) and PAR (§26)

- **WebAuthn and passkeys — CONTRACT.md §24.** Six relying-party operations on
  `AxiamClient`: `webauthn_register_start`/`_finish`,
  `webauthn_authenticate_start`/`_finish`,
  `webauthn_discoverable_start`/`_finish`. The native build has no
  authenticator, so §24.6b's linked-API helper is deliberately absent —
  §24.6b rule 2 forbids emulating one in software. `axiam-sdk-wasm` is the one
  build that reaches `navigator.credentials`.

- **The §24.6a JSON bridge.** `WebauthnChallenge::request_json()` produces the
  exact string a platform authenticator API takes, and
  `webauthn_response_from_json` accepts the platform's response JSON string —
  so a service driving an Android or iOS client passes both directions through
  untouched. Plus `WebauthnFailure::classify`/`message`, which give a
  server-side caller the same five outcomes a browser sees.

- **Account lifecycle and MFA enrolment — CONTRACT.md §25.** Nine operations:
  `mfa_enroll`/`mfa_confirm`, `mfa_setup_enroll`/`mfa_setup_confirm`,
  `verify_email`, `resend_verification`, `request_password_reset`,
  `confirm_password_reset`, `password_reset_context`.

- **Pushed authorization requests — CONTRACT.md §26 (RFC 9126).** `oidc_par`,
  plus `pushed_authorization_request_endpoint` on `OidcConfiguration`.

- Examples: `webauthn_relying_party`, `account_lifecycle`, `par_login`.

### Changed

- Test the redacting Debug impls on the new request bodies

- Re-vendor CONTRACT.md at 1.28

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- Re-vendor `vendor/axiam-opaque/src/lib.rs`. Doc-comment only — the crate-level
  doctest stopped using a hardcoded password literal — but the drift gate compares
  blob hashes, so a doc change drifts exactly like a behavioural one.

- **`LoginResult` gains `mfa_setup_required` and `setup_token`** (§25.2 rule 1).
  A tenant that requires MFA answers `403 mfa_setup_required` with a setup token
  for an account that has none; that used to arrive as `AxiamError::Authz`,
  telling the caller they lacked permission to log in when what the server said
  was recoverable and came with the means to recover.

  **Additive, not breaking.** `LoginResult` has always been a struct with flags
  rather than a discriminated enum, so nothing that reads `mfa_required` has to
  change — unlike the SDKs whose login result is a union, where the same
  contract rule adds a variant. A genuine authorization refusal still returns
  `AxiamError::Authz`: the branch is matched on the body's discriminant, not the
  status.

## [1.0.0-alpha37] - 2026-08-21

### Added

- An `axiam-sdk-wasm` README section for readers arriving from 1.0.0-alpha31
  or earlier, mapping `loginSrp`/`srpEnrollment`/`srpAvailable` onto their
  OPAQUE replacements and saying plainly that a verifier does not migrate into
  a record.

### Changed

- Get the OPAQUE README onto the npm package page

### Fixed

- The `axiam-sdk-wasm` package page on npmjs.com documented SRP. The README in
  the repository has described OPAQUE since alpha34 and each tarball carried
  it, but npm renders the README of whatever version the `latest` dist-tag
  names, and `latest` had pointed at 1.0.0-alpha31 — the last SRP release —
  ever since the first publish. While no stable version exists, the npm
  release workflow now publishes each prerelease to `latest` rather than to a
  channel tag nobody reads; once 1.0.0 ships, prereleases go back to their own
  channel and never displace it.

- `axiam-sdk-wasm`'s quickstart called `init()`. The published package is
  wasm-pack's `bundler` target, which has no default export to call — that
  form belongs to the `web` target, and is now shown where the `web` target is
  built. Same fix in the crate doc comment, which becomes the shipped
  `.d.ts`.

- `axiam-sdk-wasm`'s README listed local JWKS verification and the §12 OIDC
  relying-party helpers among what the module offers. Neither crosses the wasm
  boundary; they are in the "what is not, and why" table now, with the reason
  (session tokens are `HttpOnly` cookies, so page script holds no token to
  verify).

## [1.0.0-alpha36] - 2026-08-21

### Fixed

- Issue with SDK release on crates.io

## [1.0.0-alpha35] - 2026-08-21

### Fixed

- Issues with the crates.io trusted publishing flow

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807) — CONTRACT 1.26

### Changed

- Link to the AXIAM platform documentation site
- Re-vendor openapi.json at alpha32 (#71)
- Publish to crates.io and npm by Trusted Publishing
- Added environment to NPM publish action

### Fixed

- Drop a needless borrow flagged by clippy under -D warnings
- Lower the vendored axiam-opaque MSRV to 1.88, which is its real floor
- Derive the conformance password instead of hard-coding it

## [1.0.0-alpha33] - 2026-08-21

### Added

- `vendor/axiam-opaque`, a vendored copy of the implementation, on the same
  terms as the existing `CONTRACT.md`/`openapi.json`/`proto/` copies: the
  source of truth is the server repository and a drift gate fails if it falls
  behind. It becomes an ordinary crates.io version requirement once the crate
  is published.

### Changed

- Added environment to NPM publish action
- **BREAKING: `login_srp` becomes `login_opaque`** — CONTRACT.md §23 is now
  OPAQUE (RFC 9807), and SRP-6a is removed from AXIAM entirely.
  - `login_srp` → `login_opaque`, `srp_enrollment` → `opaque_enrollment`,
    `srp_available` → `opaque_available`; the `srp` feature becomes `opaque`.
  - `opaque_enrollment` is now **async** and takes only a password. The SRP
    version took four arguments including the account's canonical username,
    and passing an email produced a verifier no login could satisfy. A record
    binds to a credential identifier the server chooses, so that mistake is
    not expressible — and a later rename no longer invalidates a credential.
  - `SrpEnrollment`'s seven fields become `OpaqueEnrollment`'s two. The server
    chose the identifier, the suite and the costs and sealed them into
    `opaque_session`.
- **This SDK no longer implements the protocol.** CONTRACT §23.1 forbids it:
  SRP was hand-written eleven times because it is modular arithmetic every
  language has, whereas OPAQUE needs an OPRF, `hash_to_curve`,
  `expand_message_xmd` and a three-message AKE. `src/srp/` — three modules,
  ~870 lines of group arithmetic, RFC 5054 constants and a hand-rolled PBKDF2 —
  is replaced by a dependency on `axiam-opaque`, the same crate the AXIAM
  server links.

- Release CI now authenticates by **Trusted Publishing (OIDC)** on both
  registries rather than long-lived tokens: `rust-lang/crates-io-auth-action`
  mints a short-lived crates.io token, and npm authenticates by workflow
  identity with no `NODE_AUTH_TOKEN`. Provenance is implied on both.
  - The npm job now **fails** if an `NPM_TOKEN` secret is still present. A
    token takes precedence over OIDC, so leaving one would mean Trusted
    Publishing is configured, believed to be in use, and silently bypassed.
  - Both publishers are bound to this repository, the workflow file path and
    the `production` environment. **Renaming or moving either workflow file
    breaks publishing** until the trusted publisher is updated on the registry.
  - The `CRATES_IO_TOKEN` and `NPM_TOKEN` repository secrets can be deleted.
- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- The server-proof check. RFC 9807's AKE authenticates the server during the
  handshake, so opening `KE2` *is* the proof it holds the record. §23.3 rule 6
  had to mandate an `M2` check in capitals because skipping it kept only half
  the protocol; there is now nothing to skip.
- `num-bigint` from the feature's dependency set.
- `srp-test-vectors.json`, replaced by the smaller `opaque-test-vectors.json`
  — see CONTRACT §23.7 for why the fixture shrank rather than being ported.
- `__conformanceVerifier` from the wasm build, replaced by
  `__conformanceRoundTrip`, which runs both halves of a real exchange inside
  the published artifact. Same purpose — catching a `wasm-opt` miscompilation —
  by the only means OPAQUE offers, since its blind is not injectable.

## [1.0.0-alpha31] - 2026-08-20

### Fixed

- Release: `npm publish` of the `axiam-sdk-wasm` package is called with an
  explicit `--tag`, derived from the version, so a prerelease publishes under
  `alpha` instead of being refused. npm >= 11 rejects publishing a prerelease
  with no dist-tag, and the publish job upgrades to npm@latest because Trusted
  Publishing needs >= 11.5.1 — so v1.0.0-alpha30 failed at the pre-publish dry
  run after the build, the wasm smoke test and all six contract verifiers had
  already passed. The fix landed on main after the alpha30 tag was cut, so this
  is the first release to carry it. The crates.io publishers were unaffected.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client + WASM port and the axiam-sdk-wasm npm package (#68)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Add the named D5 conformance suite covering §19 telemetry, and re-vendor openapi.json (#67)
- Bump taiki-e/install-action from 2.85.10 to 2.85.13
- Bump github/codeql-action from 4.37.6 to 4.37.7

## [1.0.0-alpha27] - 2026-08-17

### Added

- §22.14 declarative handler binding — ReactorRouter + #[reactor_handler]
- **A named D5 conformance suite, and §19 telemetry is finally tested (F7).**
  `tests/d5_conformance.rs` carries the §19 assertions this SDK did not have —
  `src/telemetry.rs` had no test at all — and names where the rest of D5
  already lives, so the suite is locatable the way the other ten SDKs' is.

  New assertions: a request pair per attempt with a `Retry` between them and in
  that order; a panicking hook cannot fail an authorization check, and does not
  poison later calls; **no event carries a token, a password, a CSRF value or a
  resource id**; `Retry.reason` is redacted prose rather than the server's
  body; the emitted variant set is closed; a memo hit emits no request events;
  and retry-disabled makes exactly one attempt. All of it is asserted through
  the public client surface against a `wiremock` server, counting what reaches
  the wire and the sink rather than testing helpers in isolation.

- **A CA bundle and client identity for the broker connection (§8b rules 2 and
  3).** `AmqpTlsConfig` carries `ca_cert_pem` (for a privately-issued broker
  certificate) and a `client_cert_pem`/`client_key_pem` pair (for mutual TLS),
  reaching lapin through `Connection::connect_with_config`.

  Rule 2 is a **MUST**, and it was previously not merely unimplemented here but
  unimplementable: both AMQP entry points dialled with `Connection::connect`,
  which takes no TLS material at all, so an `amqps://` broker could only ever be
  verified against the platform root store. That excludes the common deployment
  — an in-cluster broker whose certificate is issued by a private CA, or by
  AXIAM's own `axiam-pki` organization CA.

- `consume_with_tls()` (the TLS-carrying sibling of `consume()`, which keeps its
  signature and delegates), `ReactorConfigBuilder::tls()`, and the exported
  `ensure_amqps()` for validating a broker URL at config-load time.

### Changed

- Do not intra-doc-link a private module from public docs
- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **BREAKING (AMQP only): plaintext `amqp://` is refused on loopback too.** The
  broker URL no longer goes through `url_guard`, whose `localhost` /
  `127.0.0.1` / `::1` exception is right for §6's REST and gRPC rules and wrong
  for §8b's: rules 1 and 5 carry no host carve-out, the five other SDKs that
  ship AMQP dialers enforce them without one, and the AXIAM server is now
  TLS-only with no plaintext listener for such an exception to reach.

  `http://localhost` for REST and gRPC is **unchanged** — this is an AMQP-only
  narrowing. If you develop against a local broker, give it a TLS listener;
  `scripts/gen-broker-tls.sh` in the server repo mints suitable material, and
  its certificate carries `localhost` in the SAN for exactly this case.

### Fixed

- Make §8b rule 2 implementable, and stop the guard failing open
- **The §8b scheme guard failed open on an unparseable URL.** It was written as
  `if let Ok(parsed) = url::Url::parse(amqp_url) { … }`, so a URL that did not
  parse skipped the check entirely and went straight to lapin. That is backwards
  for a security check — an input nobody can parse is the one to refuse, not the
  one to wave through. It is now an error, in both `consume()` and the reactor
  builder.

## [1.0.0-alpha25] - 2026-08-16

### Added

- Ship the CONTRACT.md §22 reactor runtime (R2.5)
- Implement §21.7.2 proof verification — all ten checks (#59)
- Subject_token_type is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- Wire §20.3 challenge emission into the §11 route guard, plus the example pair (#52)
- §20 — UMA 2.0 Protection API and ticket grant
- Report clamped settings via §19 ConfigClamped (contract 1.9)
- Contract 1.8 — §16 retry, §17 memo, §18 close(), §19 telemetry (D5) (#45)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — Reactors (AMQP extension actors).** New `amqp::reactor`
  module and the `reactor_serve(config, handler)` runtime: it consumes the
  server-declared per-reactor queue, verifies every event (§8 v2 — `key_version`,
  MAC, ±300 s freshness, nonce seen-set) *before* user code sees it, dispatches
  to a handler returning `Allow` / `Deny` / `Mutate`, then signs and publishes
  the reply. Also ships the event registry with its mutable-field allow-lists,
  the strictest-wins `failure_policy` composition (§22.8), `ReactorShutdown`
  for the §18 drain, and `examples/reactor/`.

  **§8's HMAC now runs in both directions**, with one canonicalization
  difference that produces a MAC that never verifies and no other symptom: a
  reactor body signs `hmac_signature` as **`null`**, where `AuthzRequest` and
  `AuditEventMessage` omit it. That is pinned by the server-generated vectors
  in `testdata/reactor_v2_reference_vectors.json` — same master key, tenant and
  derived subkey as the §8 fixture — rather than by a paragraph to remember.

  Three behaviours are structural rather than documented. The runtime **declares
  no topology**: the transport seam it is written against has no declare or bind
  operation at all, and a test asserts the source calls none (§22.1). It **fails
  closed on its own errors**: a panicking handler, an undecodable body or an
  expired window publishes *nothing*, so the operator's `failure_policy` decides
  rather than a synthesized `allow` from inside the library (§22.10 rule 2). And
  it **does not filter a patch** — one forbidden key rejects the whole patch
  server-side, and pruning it would leave the author believing a field was set
  (§22.4 rule 1).

  §22.7's hot-path exclusion is honoured by absence: `authz.check`,
  `authz.check_batch` and `token.introspect` appear in no constant, no registry
  row and no example, and a test asserts it against the data rather than a
  comment.

  Not shipped, deliberately: a typed client for the §22.9 admin CRUD endpoints.
  That subsection is informative, and §22.9 specifically warns against
  re-deriving `PUT` merge semantics or the `failure_policy` re-derivation
  client-side — so the right surface is the server's, called through
  `AxiamClient`'s HTTP layer.

- **CONTRACT.md §21.7.2 DPoP proof verification (RFC 9449).** New
  `token::dpop` implements all ten checks and returns the proof key's RFC 7638
  thumbprint, so a value passed on to `verify_token_binding` could only have
  come from a proof that verified. `InMemoryJtiStore` covers check 8 for a
  single process; the `JtiStore` trait is a required argument, not an optional
  one, because there is no safe default that skips replay tracking.

  Gated on `rest`/`actix` (the checks need `sha2`, `base64`, `subtle`). A
  `--no-default-features` consumer keeps `verify_token_binding` and has no proof
  verifier — which per §10.1 rule 9 means refusing `jkt`-bound tokens.

  **One recorded divergence from the Python and TypeScript SDKs:** `jsonwebtoken`
  refuses a token whose header `alg` disagrees with the allowlist it was handed,
  so this SDK *rejects* a lying `alg` header where those two ignore it and verify
  anyway. Both satisfy check 2 — neither lets the header choose the algorithm —
  and this is the stricter of the two. There is a test named for the divergence
  so it stays a decision rather than a surprise.

- **CONTRACT.md §10.1 rule 9 extended for DPoP (contract 1.16/1.17).**
  `CnfClaim` gains `jkt` (RFC 9449 §6.1), and a new
  `Claims::verify_token_binding(PresentedProofs)` applies the full ten-row
  rule: a certificate thumbprint, a verified DPoP key thumbprint, or **both**.
  A `cnf` naming both methods is a **conjunction** — satisfying only the more
  convenient one is not compliance — and a `cnf` naming nothing this SDK can
  check (including an *empty* one) is refused rather than read as unbound.
  `Claims::verify_certificate_binding` remains as the narrower entry point for
  transports that can only produce a certificate, and now **refuses** a
  DPoP-bound or both-bound token rather than ignoring the half it cannot
  check.
  New example: `examples/sender_constrained_guard.rs`.

  Not a breaking change: an unbound token is still accepted with no
  certificate and no proof, which is asserted directly by
  `an_unbound_token_is_accepted_with_no_proofs_at_all`.

  §10.3 (sender-constrained tokens over gRPC) needs no work in this SDK — its
  gRPC client calls `AuthorizationService` only and never introspects through
  `TokenService`, so there is no gRPC path here that could read a `cnf`. The
  vendored `proto/` is re-synced regardless, so the fields are present the day
  that changes.
- **§15.7 external-IdP subject tokens (X4).** `token_exchange` can now exchange a token minted
  by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped
  to what the resolved AXIAM user may actually do. No new operation: the same method, plus
  `TokenExchangeParams::subject_token_type` and the new `JWT_TOKEN_TYPE` constant alongside the
  existing `ACCESS_TOKEN_TYPE`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test. (This shipped with an `…:access_token` default; contract 1.13 removed it — see
  *Changed* above.)

  Also asserted: an `actor_token` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as
  a different type; the one normative description — `the subject token's issuer is not
  configured for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your
  token* — reaches the caller intact; and nothing re-exchanges an exchanged token, which both
  server paths refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20.3 challenge emission wired into the §11 route guard.** `RequireAccess::with_uma_challenge`
  takes a new `middleware::UmaChallenger`; on denial the guard mints a permission ticket for
  the action it just refused and returns `WWW-Authenticate: UMA` alongside the 403. New
  `AuthzGuardError::DeniedWithChallenge` carries the formatted header, because minting is a
  wire call and `ResponseError::error_response` is synchronous — by the time the variant
  exists the ticket is already in hand.

  **Opt-in by construction.** Emitting a challenge means minting a credential, so a guard
  that did it by default would turn every unauthorized request into a Protection API call.
  And **failure is not escalation**: if minting fails the denial still surfaces as a plain
  403, because a caller who was going to be refused is refused either way and an outage must
  not turn a deny into a 500 — still less into an allow.

- **A runnable UMA example pair**: [`examples/uma_resource_server.rs`](examples/uma_resource_server.rs)
  mints a PAT, registers a resource and guards a route with the challenger;
  [`examples/uma_client.rs`](examples/uma_client.rs) catches the refusal, parses the
  challenge, **makes the trust decision about `as_uri` explicitly**, exchanges the ticket and
  retries with the RPT. The client half exists partly to show what §20.3 is protecting: the
  `as_uri` is chosen by the server you just failed against, and the example refuses to redeem
  against a host that is not the issuer it already trusts.

- **§20 UMA 2.0 — Protection API and ticket grant (contract 1.10).** New `uma` module:
  `uma_register_resource` / `uma_read_resource` / `uma_update_resource` /
  `uma_delete_resource` / `uma_list_resources`, `uma_request_ticket`,
  `uma_exchange_ticket`, and the `WWW-Authenticate: UMA` challenge helpers
  (`uma_parse_challenge`, `uma_challenge_header`).

  Two behaviours are load-bearing rather than incidental, and both are asserted at
  the wire. **`uma_exchange_ticket` never retries** — it is the one documented
  exception to the §16 retry policy, because a ticket is consumed before the
  request is evaluated, so a retry cannot succeed and under concurrency is exactly
  the second redemption that ilpanich/axiam#302's measured residual describes.
  And **`uma_parse_challenge` does not exchange the ticket it parsed**: the
  `as_uri` names an authorization server the client has not chosen to trust.

  The PAT is an explicit parameter on every Protection API call rather than being
  taken from the client's session, because that session is usually a *user*
  session and a ticket binds to a `client_id`.

- **§19 `TelemetryEvent::ConfigClamped` (contract 1.9).** The SDK now reports a clamped
  setting at construction rather than applying it silently — currently the §17.1 rule 2 memo
  TTL. Clamping is right; clamping *silently* is not: an operator who set a 60-second TTL
  believes their staleness bound is 60 seconds, and it is five. Nothing is emitted for a value
  already within its limit, or for the disabled default — an event that fires when nothing
  happened trains its reader to ignore it.
- **§16 bounded read-only retry policy.** §11.2 rule 5 and §14.2 rule 6 had both been
  *requiring* retries "under the SDK's existing bounded read-only retry policy" while no
  such policy existed in the contract; this crate's improvisation was `backon`'s defaults
  with `with_max_times(2)`. Contract 1.8 wrote the table down and `src/retry.rs`
  implements it: 3 attempts, 200 ms base, 5 s cap, **full jitter** over `[0, backoff]`,
  and `Retry-After` honored as a floor. Hand-rolled rather than reconfigured because
  `backon`'s `with_jitter()` adds a value in `[0, min_delay)` — a much narrower
  distribution, and partial jitter is what *causes* the thundering herd retries are meant
  to prevent — and because it has no seam for `Retry-After`. Both non-deterministic inputs
  are injected, so the tests pin the jitter fraction to 0.0 and 1.0 to prove the range and
  record delays instead of sleeping.
- **§18 deterministic shutdown.** `AxiamClient::close()`, idempotent, with use-after-close
  raising rather than silently reconnecting. It does **not** log out and never reaches the
  network: the server-side session outlives the client object, and a `close()` that logged
  out would end every user's session on each deploy.
- **§19 telemetry hooks.** `AxiamClientBuilder::telemetry_hook` and the `telemetry` module,
  so callers can wire OpenTelemetry or Prometheus without this crate depending on either.
  A panicking hook cannot fail the operation that fired it, and `TelemetryEvent` has a
  closed field set so no payload can carry a token. One request pair per *attempt*, not per
  logical call, so callers can count real wire calls.
- **§17 client-side decision memo — opt-in, off by default.**
  `AxiamClientBuilder::decision_memo_ttl`, TTL clamped to 5 s. Allows and denies are
  memoized identically (asymmetric caching leaks the outcome through latency), failures
  are never memoized, and the memo is cleared on any credential change. **Reads-your-own-
  writes is not guaranteed** — an admin UI that grants a role and immediately re-checks is
  the case that breaks, and it breaks silently.
- `AxiamClientBuilder::retry_enabled` (§16.6), default on. There is deliberately no knob
  for the attempt cap, base or delay cap: §16.1 forbids raising them.
- `examples/telemetry_hook.rs` — a runnable §19 sink aggregating request counts, latency
  and retries, with the exact OpenTelemetry mapping alongside it. Running it against an
  unreachable host prints `count=3` and `retries=2`, which is the §16 attempt cap made
  observable: without the hook a retried call is indistinguishable from a slow one.

### Changed

- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#61)
- Name the no-401-interceptor invariant at the transport seam (R5.7, F-14) (#60)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#58)
- Drop a needless borrow in the timeout test
- Rustfmt import order
- Add the §20.7 required timeout assertion
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Bump github/codeql-action from 4.37.4 to 4.37.6
- Bump Swatinem/rust-cache from 2.9.1 to 2.9.2
- Bump dtolnay/rust-toolchain
- Bump taiki-e/install-action from 2.85.5 to 2.85.10
- **Re-sync vendored `CONTRACT.md`, `openapi.json` and `proto/` to contract 1.19**
  (upstream **R5.8**). The vendored copies had been pinned at the 1.15-era artifacts
  and drifted three contract revisions behind `ilpanich/axiam@main`. All five files are
  now byte-identical to upstream, and `proto/axiam/v1/reactor.proto` (contract 1.18
  §22, the AMQP reactor protocol) is vendored here for the first time.

- **CONTRACT.md §11.2 rule 9 — the gRPC decision reads `reason`, not `deny_reason`**
  (**SDK-Q10**, contract 1.19). `CheckAccessResponse` gains `reason` (field 4, explicit
  presence) carrying the same string the REST decision body has always called `reason`;
  `deny_reason` (field 2) is now `[deprecated = true]` and is removed at AXIAM 2.0.
  `AccessDecision::from` reads `reason` and falls back to `deny_reason` only when
  `reason` is **absent on a refusal** — which is exactly what a pre-SDK-Q10 server
  sends, and the reason field 4 has explicit presence rather than being a plain
  `string`. `AccessDecision` still exposes one reason accessor, so this is not a
  breaking change for callers and nothing changes on the wire today.

  **Known residual, deliberately not taken here:** contract 1.19 also relaxes gRPC
  `subject_id` to optional (an *empty* value meaning "the subject in the verified
  token"). `grpc::CheckAccessRequest::subject_id` stays a required `Uuid` — relaxing it
  to `Option<Uuid>` is a breaking signature move and belongs in its own change, not in
  an artifact re-sync. Passing the subject explicitly remains valid and is what a
  service-mesh caller does anyway; the type's doc comment now records the gap.

- **The "no reactive 401→refresh interceptor" invariant is now written down at the
  transport seam** (cross-SDK conformance review follow-up **F-14**; docs only, no
  behaviour change). CONTRACT.md §12 requires that a 401 from an `/oauth2/*` endpoint
  never enters the §9 single-flight refresh guard — that 401 means the *client
  credentials* are bad, not that the user's session expired, so refreshing would burn a
  single-use rotating refresh token for someone else's failure. Three sibling SDKs
  enforce this with an explicit `/oauth2/*` skip list; this SDK has always enforced it
  **structurally**, by installing no reactive 401 interceptor on its `reqwest::Client`
  at all. That made the SDK correct but the reason invisible: a future maintainer adding
  blanket retry-on-401 middleware would have broken a contract MUST with no compile error
  and no obvious symptom. The invariant, and what a future interceptor would have to do
  instead, are now stated on `AxiamClientInner::http` and on `AxiamClient::http()`. The
  regression test that pins it
  (`introspect_401_becomes_oauth_protocol_error_and_does_not_trigger_the_refresh_guard`)
  already existed and is named from the docs so the two stay connected.

- **Vendored `proto/axiam/v1/token.proto` re-synced** to pick up `cnf`,
  `token_type`, `scope`, `client_id`, `permissions` and `ext_exchange_iss` on
  the token responses.

  Additive proto fields are wire-compatible, but Rust struct literals are
  exhaustive — so **code that constructs `ValidateTokenResponse` or
  `IntrospectTokenResponse` literally will stop compiling** until it adds the
  new fields or `..Default::default()`. In practice that means mock servers,
  not production code, which reads the responses rather than building them.
  This crate's own test mocks now use `..Default::default()` so they do not
  need editing again the next time the schema grows.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). AXIAM can now issue tokens carrying a
  `cnf.x5t#S256` confirmation naming the client certificate they were issued to. Such a
  token is **not** a bearer token, and a guard that accepts it without checking has
  silently converted it back into one.
  - `Claims::cnf` (`CnfClaim`) — the decoded confirmation claim.
  - `Claims::verify_certificate_binding(Option<&str>)` — the rule, standalone. Available
    with **no features enabled**: it is pure claim logic, and a `--no-default-features`
    consumer must be able to apply it to a token it obtained through its own transport.
  - `JwksVerifier::verify_sender_constrained(token, presented_thumbprint)` — the guard
    entry point for a resource server that accepts bound tokens.
  - `certificate_thumbprint_s256(der)` — RFC 8705 §3.1 `x5t#S256`: base64url, **unpadded**,
    SHA-256 over the DER certificate. Feature-gated (`rest`/`actix`/`amqp`) because it needs
    `sha2` and `base64`; most callers already have the thumbprint from their TLS stack.

  **This is not a breaking change and does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate present — asserted directly by
  `an_unbound_token_is_accepted_with_or_without_a_certificate`, because the likeliest wrong
  implementation of this rule is one that starts demanding certificates from every caller.

  Two design points worth knowing at the call site:

  - **`verify()` does not enforce rule 9**, deliberately: it has no transport to ask, and
    folding an `Option<&str>` into it would have every existing caller pass `None`, which
    reads as "no certificate" and rejects every bound token. Use
    `verify_sender_constrained` where bound tokens are in play.
  - **The thumbprint must come from the transport** — the TLS peer certificate, or a value
    a *trusted* terminating proxy forwarded over a channel you control. Never from a
    caller-settable request header; a forgeable input makes the mechanism decorative.

  A `cnf` naming a confirmation method this SDK cannot check (a DPoP `jkt`, say) is
  **rejected**, never read as "unconstrained" — otherwise a sender-constrained token
  silently degrades to a bearer token the day a newer AXIAM issues a constraint this SDK
  predates.

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it: client-registration fields
  (`profile`, `token_endpoint_auth_method`, the `tls_client_auth_*` parameters,
  certificate binding), RFC 9207 `iss` on authorization responses, and the discovery
  additions. Only rule 9 above is normative for this SDK; the rest is informative.
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.** The spec gains the
  `ClientProfile`, `ClientAuthMethod` and `CnfClaim` schemas and seven client-registration
  fields.

- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `TokenExchangeParams::subject_token_type` is now required**, and
  its type narrows from `Option<String>` to `String`. `TokenExchangeParams::new` takes it as a
  second argument.

  It shipped optional, defaulting to `ACCESS_TOKEN_TYPE` when `None` — which satisfied §15.7's
  "never inspect the subject token" while leaving the rule it serves unenforced: an optional
  field with a default *is* a default the SDK applies whenever the caller says nothing. §15.1
  now makes it required.

  **Dropping the `Option` is the point rather than a side effect.** A field that can hold "no
  answer" forces the SDK to have an answer ready for that case, and any answer it picks is the
  guess §15.7 forbids. A plain `String` cannot represent "the caller declined to say", so the
  type system carries the rule and omitting it does not compile — asserted by a `compile_fail`
  doc-test, which will fail the build if a default is ever reintroduced. (A `trybuild` UI case
  would have been the other option, but this repo's UI suite deliberately avoids depending on
  rustc's diagnostic formatting.)

  **Migration** — one argument, naming what you were previously getting by silence:

  ```rust
  let params = TokenExchangeParams::new(
      Sensitive::new(user_token),
      ACCESS_TOKEN_TYPE,          // <- add this
  );
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed. For a caller who actually held a refresh token, the old default
  traded the `invalid_request` that names the type for a generic `invalid_grant`.
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` with the UMA paths.
- Re-vendored `CONTRACT.md` at **1.8**. `openapi.json` is unchanged — 1.8 is docs-only.
- `check_access`/`can`/`batch_check` now run under the §16 runner rather than `backon`, so
  they gain full jitter and `Retry-After` handling. The retry-eligible set is unchanged and
  remains authz reads only; no mutation became retryable.

### Removed

- The direct `backon` dependency. Nothing referenced it after §16 landed; it remains in
  the lockfile only as a transitive dependency of `lapin` under the `amqp` feature.

### Fixed

- Never print the raw UMA challenge header (#53)

### Notes

- `Retry-After` is **not** clamped to the 5 s delay cap. That cap governs the computed
  backoff, while §16.1 makes the hint a floor with no ceiling — clamping it would retry
  sooner than the server said it would be ready. Exposure stays bounded by the attempt cap.
- The hint rides on an internal type rather than on `AxiamError`. §16 requires the policy
  to *honor* `Retry-After`, not callers to read it, so the public error type is unchanged.
- `backon` remains a dependency; removing it is a separate cleanup once the other call
  sites migrate.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Enforce the full CONTRACT §10.1 local-verification set
- Add CONTRACT §13 verify_webhook; trim build-time dependency surface
- **Conditional issuer/audience expectations (CONTRACT §10.1 rules 5 and 6).**
  New `JwksVerifier::expect_issuer(impl Into<String>)` and
  `JwksVerifier::expect_audience(impl Into<String>)`, both optional and unset
  by default — the rules are explicitly conditional on configuration, and the
  SDK never hardcodes an expected issuer. When configured, a mismatched value
  is rejected, and the corresponding claim additionally becomes required (an
  absent `aud` does not "contain" the expected audience).
- **`JwksVerifier::verify_signature_only_unchecked`** — the §10.1 raw
  signature-only primitive, for integrators deliberately implementing their
  own policy. It verifies the EdDSA signature and *nothing else*: no `exp`,
  `nbf`, `tenant_id`, `iss` or `aud` check. The `_unchecked` suffix is the
  contract's reference spelling, chosen so the omission is obvious at the call
  site. It is not, and must not become, the documented guard entry point.
- `tests/local_verification_set_test.rs` — the complete §10.1 required
  negative-test set: expired; no `exp`; non-numeric `exp`; future `nbf`;
  different tenant; no `tenant_id`; no configured tenant; `alg: none`;
  HS-signed token bearing the EdDSA `kid`; foreign signature; plus
  issuer-mismatch and audience-mismatch cases for the newly-configurable
  expectations, and proof that the raw primitive waves through exactly what
  the guard rejects.
- CONTRACT.md in this repository is re-synced with the upstream
  `ilpanich/axiam` copy: §10.1 is vendored verbatim.
- **Webhook signature verification (CONTRACT §13, T-145).** New
  `axiam_sdk::webhook::verify_webhook`: HMAC-SHA256 over `<t>.<raw_body>`,
  `t=`/`v1=` header parsing with forward-compatible unknown-key tolerance,
  constant-time comparison over the *decoded* MAC bytes via `subtle`, and a
  two-sided freshness window defaulting to 300 s (a future-dated timestamp is
  rejected as well as a stale one). The secret is taken as `Sensitive<String>`
  (§7) and the typed `WebhookVerifyError` never surfaces the expected
  signature. Compiled whenever `rest` **or** `amqp` is enabled — both already
  vendor `hmac`/`sha2`/`hex`/`subtle`, so no new dependency is added.
- `benches/jwks_verify.rs` — a dependency-free (`harness = false`) micro-benchmark
  for the SDK's hottest CPU path, per-request access-token verification behind
  the §10/§11 route guard, including a "floor" row that measures
  `jsonwebtoken::decode` directly so SDK-side overhead can be read off
  independently of the Ed25519 cost.

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#43)
- Device (mTLS) tokens now carry aud=axiam:m2m (#42)
- Service accounts can use login_client_credentials (#41)
- Bump github/codeql-action from 4 to 4.37.4
- Bump taiki-e/install-action from 2.85.2 to 2.85.5
- Sync CONTRACT.md §10.1 rule 8 — subject of the decision (#38)
- **`actix-web` is now depended on with `default-features = false`**
  (`features = ["cookies", "macros"]`). The SDK only uses `HttpRequest`,
  `web::Data`, `HttpResponse`, `Responder` and `ResponseError`; actix-web's
  default set additionally forced its response-compression stack
  (brotli/zstd/flate2), `h2` 0.3 — a second `h2` major alongside the 0.4 that
  tonic and reqwest already use — `encoding_rs`, `language-tags`, WebSockets
  and the `regex`-based router onto every build. A cold
  `cargo build --all-features` graph drops from 295 to 276 crates, removing
  roughly 60 s of measured compile work (zstd-sys 15.9 s, h2 0.3 15.7 s,
  brotli 8.1 s, regex-automata 7.6 s, encoding_rs 7.1 s, language-tags 5.1 s,
  regex-syntax 3.9 s). This takes nothing away from applications: an app using
  the `actix`/`macros` features has its own `actix-web` dependency, and Cargo
  unifies features across the graph.
- Documented the scope of `[profile.release]` in `Cargo.toml` and README:
  Cargo honours only the **top-level workspace's** profile tables, so the
  release-build settings in this repository govern its own examples/benches and
  are *not* inherited by consumers. README gains a "Release-profile tuning (for
  consumers)" section with the block to copy into their own manifest, and a
  "Build-time notes" section identifying `aws-lc-sys` (pulled in by `rustls`'s
  default crypto provider via both `reqwest` and `lapin`) as the dominant
  remaining cold-build cost.

### Removed

- The `[profile.release]` table in `axiam-sdk-macros/Cargo.toml`. Cargo ignores
  profile tables in non-root workspace members and printed
  "profiles for the non root package will be ignored" on **every** cargo
  invocation in this repository; the table had no effect other than that
  warning. The workspace-root profile already covers both members.

### Security — BREAKING

- **`JwksVerifier::verify` now applies the complete CONTRACT §10.1 "minimum
  local-verification set".** §10.1 is a new normative section written because
  `SEC-071` and `SEC-080` were the same defect found independently in two
  SDKs: each verified a *different subset* of the token, and each subset
  looked complete in isolation. This SDK was audited against the stated
  complete set for the first time; three rules were missing and are now
  enforced. Every §10 / §11 entry point routes through the same call — the
  Actix `AxiamUser` extractor, and the `require_auth` / `require_access` /
  `require_role` macros, which inject that extractor rather than verifying
  anything themselves.

  This **tightens acceptance** and is therefore breaking, as §10.1 requires it
  to be called out. A token minted by the AXIAM server is unaffected — it
  always carries `exp` and never a future `nbf` — but a guard fed tokens from
  another signer sharing the organization JWKS may start rejecting what it
  used to accept. That is the intent.

  - **`nbf` is now honoured (rule 3).** `jsonwebtoken` defaults `validate_nbf`
    to `false`, so a token dated into the future previously verified.
    `validate_nbf` is now enabled; an absent `nbf` remains valid.
  - **`tenant_id` is now asserted (rule 4).** The `/oauth2/jwks` trust anchor
    is *organization-wide*, so a valid signature only ever proved "some tenant
    in this organization". `verify` now requires an expected tenant, set with
    the new `JwksVerifier::expect_tenant_id(Uuid)`, and rejects a token whose
    `tenant_id` is absent, unparseable, or different. **A verifier with no
    expected tenant configured now rejects every token (fail closed).** Any
    application registering a `JwksVerifier` as Actix `app_data` for the §10
    extractor must add `.expect_tenant_id(...)`; an `AxiamClient` built with
    `tenant_id(uuid)` pre-configures the verifier it owns.
  - **Clock skew is now a named, bounded constant (rule 7).** The previous
    inline `validation.leeway = 0` becomes the exported
    `axiam_sdk::token::CLOCK_SKEW_LEEWAY_SECS` at the contract's RECOMMENDED
    60 seconds, applied to both `exp` and `nbf`. It is deliberately not
    operator-configurable, so it can never be widened to an unbounded value.
    Note this makes the `exp` check 60 s *more* tolerant than before.
  - `exp` (rule 2) and the `alg`-pinned signature check (rule 1) were already
    correct and are unchanged: `Claims::exp` is a non-`Option` `i64` and
    `required_spec_claims` contains `"exp"`, so an absent or non-numeric `exp`
    was — and is — rejected; `alg` is read from the header and compared to
    `EdDSA` *before* the JWKS is consulted, so `alg: none` and an HS-signed
    token bearing an EdDSA `kid` are both rejected without a key lookup.

- The client's own session-absorption path (`login`/`verify_mfa`/`refresh`/
  `logout`) now calls a new crate-internal `verify_session_token` instead of
  `verify`. It applies every §10.1 rule except the tenant assertion, which
  cannot apply there: that path decodes a token the client just received over
  TLS from its own authenticated request, and the `tenant_id` claim is what it
  is *learning* (a `tenant_slug`-built client has no tenant UUID to compare
  against yet). No public API changes; no relaxation of any check that
  previously ran on that path.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Add OIDC/SSO relying-party helpers (CONTRACT §12)
- CONTRACT.md §12 OIDC/SSO relying-party helpers (contract 1.4): nine new
  methods directly on `AxiamClient` — `oidc_discover`, `oidc_begin`,
  `oidc_exchange`, `oidc_refresh`, `login_client_credentials`, `introspect`,
  `revoke`, `sso_start`, `sso_complete` — covering "Login with AXIAM"
  (authorization-code + PKCE, S256-only), service-account
  `client_credentials` login, RFC 7662 introspection, RFC 7009 revocation,
  and the upstream-IdP federation SSO pair. New module `src/oidc/`
  (`discovery`, `authorize`, `exchange`, `state`, `id_token`).
- Full CONTRACT.md §12.4 ID-token validation checklist (`EdDSA`-only,
  single-JWKS-refetch-on-unknown-`kid`, issuer/audience/time/nonce checks,
  all-or-nothing discard), extending the existing `JwksVerifier` rather than
  forking it.
- `OidcStateStore` trait + `MemoryOidcStateStore` reference implementation
  (10-minute TTL, single-use `consume`) for framework glue bridging the
  login-redirect and callback requests — strictly optional; the core
  operations remain stateless (§12.3 rule 1).
- `AxiamClientBuilder::oidc_client_id`/`oidc_client_secret`/
  `oidc_discovery_ttl`/`oidc_clock_skew` builder methods.
- `OAuthProtocolError`, a language-idiomatic sub-type of the existing
  `AxiamError::Auth` (carried via its new `oauth` field, not a new top-level
  error variant), for RFC 6749 `OAuth2ErrorResponse` bodies from
  `/oauth2/*`. `AxiamError::Auth` also gained a `reason: Option<IdTokenFailureReason>`
  field carrying the stable §12.4 reason code for ID-token validation
  failures. Existing `AxiamError::Auth { message, .. }` **matches** keep
  compiling and keep catching these as authentication failures; **constructions
  and exhaustive destructures do not** — see the ⚠ Breaking section above.
- Public `AxiamError` constructors — `auth`, `authz`, `network`,
  `network_with_source` — so downstream code can build the taxonomy variants
  without struct-expression syntax now that they are `#[non_exhaustive]`.
- `Clone` for `Sensitive<T>` (hand-written, not derived) and for
  `OidcTokenSet`. Required by CONTRACT.md §9 rule 2: the single in-flight
  `oidc_refresh` must hand the *same* token set to every concurrent waiter.
  Cloning duplicates the redacting wrapper, never the exposure — `Debug` and
  `Display` still redact on a clone, and `expose()` remains the one and only
  accessor. `Serialize`/`Deserialize` remain deliberately unimplemented.
- New example `examples/oidc_login.rs`.

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Update base64 requirement from 0.22 to 0.23
- Update ed25519-dalek requirement from 2 to 3
- Update jsonwebtoken requirement from 10 to 11
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8
- Bump taiki-e/install-action from 2.84.0 to 2.85.2
- Re-sync vendored CONTRACT.md to contract 1.5
- `Sensitive::expose()` is now `pub` (previously `pub(crate)`): §12's
  `OidcTokenSet` hands `access_token`/`refresh_token`/`id_token` directly to
  the caller (unlike the §1 cookie-only session), so a relying party needs a
  way to read them back out to use them. Still the only path to the wrapped
  value; still never touched by `Debug`/`Display`.
- Conformance statement updated to "CONTRACT.md §1–§12 (including §6.1
  mTLS)".

### Fixed

- Publish the single-flight refresh outcome before vacating the slot
- Read axiam_refresh from its REFRESH_PATH-scoped URL, not base_url (H8 SDK bench)
- Disable aud validation in JwksVerifier::verify (H8 SDK bench)
- Share the single-flight oidc_refresh result (CONTRACT §9 rule 2)
- **`oidc_refresh` now satisfies CONTRACT.md §9 rule 2 (result sharing).** It
  previously took a bare `tokio::sync::Mutex<()>` with no result slot, so a
  burst of N concurrent callers produced **N serialized wire calls**; because
  AXIAM refresh tokens are single-use with rotation, callers 2..N replayed an
  already-consumed token and each failed `invalid_grant`. The mutex is
  replaced by a leader/waiter election over a shared publication — a
  `watch::Sender` carrying `Running | Settled(Result<OidcTokenSet,
  Arc<AxiamError>>) | Cancelled` (`src/oidc/single_flight.rs`): exactly one
  caller per burst performs the wire call and publishes its outcome, and every
  other caller receives *that* outcome — the same token set on success, an
  equivalent error (same taxonomy variant, same `oauth` payload, same `reason`)
  on failure. A cancelled leader publishes a typed `Cancelled` state and
  releases the slot rather than wedging the guard. No new dependency: `tokio`'s
  `sync` feature was already enabled. Covered by ≥5-caller burst tests for both
  the success and failure paths, each asserting exactly one request reaches the
  server.
- **`oidc_refresh`'s single-flight guard no longer has a publish/retire race
  that could issue a second, doomed `refresh_token` grant.** The guard's first
  implementation held a `tokio::sync::broadcast::Sender` and had to retire the
  in-flight slot *before* sending (a `broadcast` receiver never observes sends
  that predate its `subscribe`, so a caller subscribing after the send would
  have hung). That left the slot **empty while the refresh had already
  settled**: a concurrent caller landing there — no `.await` separates the two
  statements, but another runtime worker thread can — became a second leader
  and replayed the single-use refresh token the first leader had just consumed,
  failing `invalid_grant`. The slot now holds a *value-retaining*
  `tokio::sync::watch` publication, so **publication precedes vacating the
  slot**: a caller at any instant either joins the shared outcome or finds the
  slot empty with the refresh already settled and published, never "empty and
  nothing published". Occupancy alone no longer means "join this": a `Settled`
  publication is joinable (and cannot be stale — while it occupies the slot no
  later refresh can have been elected), a `Cancelled` one never is, and a
  caller arriving once the slot is empty still starts a genuinely fresh
  refresh rather than being handed the previous burst's tokens. Observable §9
  behaviour is unchanged: one wire call per burst, that outcome shared, no
  retry loop, and a cancelled leader still frees the slot and wakes its
  waiters (now with a typed cancellation signal instead of a channel-closed
  error).
- **`oidc_begin` now percent-encodes spaces as `%20`, not `+`.**
  `url::Url::query_pairs_mut` is an `application/x-www-form-urlencoded`
  serializer, so a multi-valued `scope` was emitted as
  `openid+profile+email`; CONTRACT.md §12.1 rule 5 requires literal RFC 3986
  encoding, which is what every other AXIAM SDK emits. The query component is
  now re-encoded before the URL is returned.
- **`sso_complete` now performs the post-login session sync.** It captured
  cookies and the CSRF token but never ran `absorb_session_cookies`, so it did
  not seed the token manager or resolve `tenant_id`/`org_id` — a subsequent
  `refresh()` failed with "no access token to refresh". It now runs the exact
  same sync `login()`/`verify_mfa()` do (CONTRACT.md §4/§3), leaving the client
  in an identical authenticated state.
- Removed an unreachable tenant-context guard in `sso_start`
  (`TenantIdentifier` is a two-variant enum and §5 guarantees one is set), and
  corrected the `compute_code_challenge` doc link, which pointed at
  `tests/oidc_pkce_test.rs` for the RFC 7636 Appendix B vector that actually
  lives in this module's own unit tests. `oidc::id_token::ID_TOKEN_ALG` is no
  longer a dead constant — it is the single definition of the wire spelling
  reported in the `invalid_alg` error.

### ⚠ Breaking

This release is **source-breaking for downstream code that constructs
`AxiamError` variants with struct-expression syntax.** The earlier draft of
these notes described the §12 work as "additive, not breaking"; that was
wrong, and this section replaces it.

- **`AxiamError::Auth` gained two fields** (`oauth: Option<OAuthProtocolError>`
  and `reason: Option<IdTokenFailureReason>`) for CONTRACT.md §12.3 rule 3 and
  §12.4. Because the variant was not `#[non_exhaustive]`, that addition alone
  already broke downstream code: every `AxiamError::Auth { message: … }`
  construction became `E0063` (missing fields) and every exhaustive
  destructure `AxiamError::Auth { message }` became `E0027`. 33 constructions
  and 9 patterns inside this repository — including one in a shipped
  `examples/` file — had to be rewritten. Nothing prevented the same break
  recurring on the next field addition.
- **All three variants are now `#[non_exhaustive]`** (`Auth`, `Authz`,
  `Network`) so that no future field addition can break a consumer again. The
  cost is a one-time break, taken deliberately at `1.0.0-alpha18`:
  - **Constructing** a variant from outside this crate with struct-expression
    syntax is no longer possible (`E0639`). Use the constructors instead — the
    new `AxiamError::auth`, `AxiamError::authz`, `AxiamError::network`,
    `AxiamError::network_with_source`, alongside the existing
    `AxiamError::oauth_protocol_error`, `AxiamError::id_token_invalid`,
    `AxiamError::from_http_status` and `AxiamError::from_grpc_code`. They cover
    every shape the SDK itself builds.
  - **Destructuring** now requires a trailing `..`
    (`AxiamError::Auth { message, .. }`, `E0638` without it). Patterns that
    already ended in `..` — including every `matches!(e, AxiamError::Auth { .. })`
    — are unaffected.
  - The **enum itself is deliberately *not* `#[non_exhaustive]`**: CONTRACT.md
    §2 fixes the taxonomy at exactly three error types, so no fourth variant
    can ever be added and `match`ing all three exhaustively stays valid.
- **`AxiamClient::oidc_begin` now panics** instead of returning
  `Err(AxiamError::Network { .. })` when caller-supplied `extra_params` try to
  override one of the eight SDK-owned authorization query parameters. Per
  CONTRACT.md §12.1 rule 5 that is a programming error, not a §2 taxonomy
  outcome; every sibling SDK raises its language's unchecked
  programming-error type there, and a panic is Rust's equivalent. Correct code
  cannot trigger it — the condition depends only on parameter names the
  calling code chooses. Tenant/organization resolution failures remain
  `AxiamError::Auth` (§12.3 rule 4).
- **`AxiamClient::sso_complete` now fails** (with `AxiamError::Auth`) when the
  callback response sets no usable `axiam_access` cookie, where it previously
  returned `Ok`. This is the same behaviour `login()` has always had, and is
  required by the post-login session sync described under *Fixed* below.

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Update syn requirement from 2 to 3 (#24)
- Bump dtolnay/rust-toolchain (#20)
- Bump taiki-e/install-action from 2.83.2 to 2.84.0 (#21)
- Bump actions/checkout from 7.0.0 to 7.0.1 (#22)
- Update rcgen requirement from 0.13 to 0.14 (#23)
- Rust SDK 89.3% → ≥92% + ratchet gate 89→90 (Phase C) (#26)

### Fixed

- Use CertifiedKey.signing_key for rcgen 0.14 API rename (#27)

## [1.0.0-alpha17] - 2026-07-22

### Changed

- Updated dependencies

## [1.0.0-alpha16] - 2026-07-22

### Added

- Add get_user_info (UserInfoGrpcClient)
- gRPC `get_user_info` (`UserInfoGrpcClient`) — OIDC-style identity read over
  `axiam.v1.UserInfoService/GetUserInfo` (CONTRACT §1.1). Returns a `UserInfo`
  with `sub`/`tenant_id`/`org_id` and scope-gated `email`/`preferred_username`,
  reusing the shared `tonic::Channel`, auth/tenant interceptor, and
  single-flight refresh guard. Adopts CONTRACT.md 1.3.

### Changed

- Exclude generated gRPC stubs from the line-coverage gate
- Expand userinfo coverage above the 89% gate
- Vendor userinfo.proto + CONTRACT 1.3

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#19)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- **Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1).** New
  builder method `AxiamClient::builder().with_client_cert(cert_pem, key_pem)`
  configures a PEM client-certificate chain + private key, applied to **both**
  transports: the REST client (`reqwest::Identity`) and any gRPC channel built
  from the same client via the new `AxiamClient::grpc_channel_config()` helper
  (`ClientTlsConfig::identity`). `GrpcChannelConfig` gains `client_cert_pem`
  and `client_key` fields for direct `grpc`-only configuration. The private key
  is retained behind `Sensitive<T>` and never exposed via any getter, `Debug`,
  or log output. Presenting a client certificate never relaxes server
  verification — strict TLS stays on (kept as a separate code path from
  `with_custom_ca`). Malformed cert/key PEM is rejected at construction time.
  The crate now states conformance to "§1–§10 (including §6.1 mTLS)".

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

## [1.0.0-alpha7] - 2026-07-17

### Fixed

- Build failure under Rust edition 2024 that broke the crates.io publish job:
  the generated gRPC stub module was declared `pub mod gen`, but `gen` is a
  reserved keyword in edition 2024, so the crate (and every `grpc`-feature
  consumer) failed to compile with "expected identifier, found reserved
  keyword `gen`". The module is now declared and referenced as the raw
  identifier `r#gen` (`axiam_sdk::grpc::r#gen`); the on-disk `src/gen/`
  generated-code path is unchanged.
- Clippy `collapsible_if` failure (denied by the CI clippy gate) surfaced by
  edition 2024 stabilising `let_chains`: the refresh-guard double-check now
  uses a single `if let … && …` let-chain. No behavioural change.

### Changed

- Reformatted the workspace with edition-2024 `rustfmt` style (import ordering)
  so `cargo fmt --check` passes under the crate's declared edition. Formatting
  only — no code or API changes.

## [1.0.0-alpha2] - 2026-07-16

### Added

- Declarative authorization helpers (CONTRACT.md §11), behind the new `macros`
  feature: the `#[require_access]`, `#[require_auth]` and `#[require_role]`
  Actix-Web attribute macros (from the new companion `axiam-sdk-macros` crate,
  re-exported as `axiam_sdk::…`), plus the programmatic `middleware::RequireAccess`
  guard and the `middleware::AuthzGuardError` / `resource_from_path` /
  `resource_from_static` / `require_role_check` building blocks. Checks are
  issued for the request's authenticated user (`subject_id`), fail closed on
  transport error (503), and cache no decisions.
- `AxiamClient::check_access_as(subject_id, action, resource_id, scope)` — the
  subject-aware access-check form used by the §11 helpers.
- Contract conformance statement raised to CONTRACT.md §1–§11.

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official Rust client SDK for AXIAM. This is an
early, pre-production preview published to crates.io for evaluation and
feedback — the public API may still change before the beta and stable releases.

### Added

- REST client covering the AXIAM API surface (authentication, authorization
  checks, tenant/user/role/resource management).
- gRPC client for low-latency authorization checks (stubs generated at build
  time; no `protoc`/`proto/` needed by consumers).
- AMQP consumer support for async/deferred authorization decisions.
- Actix-Web route-guard integration.
- Strict TLS by default, with `with_custom_ca()` as the only opt-in escape
  hatch; no certificate-verification bypass surface.
- `Sensitive<T>` wrapper that keeps token/secret values out of debug output.
- Runnable examples: login + MFA, REST and gRPC access checks, AMQP consumer,
  and Actix route guard.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-rust-sdk/releases/tag/v1.0.0-alpha
