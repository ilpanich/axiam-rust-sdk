//! The AXIAM management API — CONTRACT.md §27.
//!
//! Every other part of this SDK assumes a populated tenant. [`login`] signs a
//! user in; [`check_access`] asks about a resource; [`webhook`] verifies a
//! delivery signature. None of them can create the user, declare the resource
//! or register the webhook. This module is the part that can: **216 operations
//! across 30 namespaces** (contract 1.76 added `email_templates`), which is the
//! whole server API minus what other contract sections already own and minus
//! organization creation and deletion, which §27.0 keeps deliberately out of
//! reach of a client library.
//!
//! [`login`]: crate::client::AxiamClient::login
//! [`check_access`]: crate::client::AxiamClient::check_access
//! [`webhook`]: crate::webhook
//!
//! # Shape
//!
//! Operations hang off **namespace handles**, not off the client:
//!
//! ```no_run
//! # use axiam_sdk::client::AxiamClient;
//! # use axiam_sdk::management::PageRequest;
//! # async fn demo(client: &AxiamClient) -> Result<(), axiam_sdk::AxiamError> {
//! let users = client.users().list(PageRequest::first(50)).await?;
//! let role = client.roles().get(some_uuid()).await?;
//! # fn some_uuid() -> uuid::Uuid { uuid::Uuid::nil() }
//! # let _ = (users, role);
//! # Ok(())
//! # }
//! ```
//!
//! §27.2 makes that normative rather than stylistic: nineteen namespaces have a
//! `list` and nineteen a `get`, so a flat surface would need a disambiguating
//! prefix invented once per operation — and some 200 more methods on `AxiamClient`
//! would bury the eight most callers actually want.
//!
//! Acquiring a handle performs no I/O. It borrows the client, so it cannot
//! outlive it, and it cannot be constructed without one — a handle with its
//! own transport would be a second client with none of §3–§9 attached.
//!
//! # What you get for free
//!
//! Every operation here goes through the same request path as [`§1`]'s, so it
//! inherits the CSRF forwarding of §3, the cookie jar of §4, the `X-Tenant-ID`
//! header of §5, the TLS policy of §6, the single-flight refresh of §9, the
//! retry policy of §16 and the telemetry of §19. None of it is reimplemented
//! here, and none of it can be forgotten per-operation.
//!
//! [`§1`]: crate::rest
//!
//! # Four things worth knowing before you call anything
//!
//! **Reads retry; writes do not.** §27.4 rule 8. `certificates().generate()`
//! twice mints two certificates and `service_accounts().rotate_secret()` twice
//! invalidates the secret the first call returned — so no write on this
//! surface is retried, including the ones that look idempotent.
//!
//! **Some `PUT`s replace rather than patch.** Eighteen update bodies are
//! sparse: set the field you mean, leave the rest `None`, and nothing else
//! changes. Eleven are replacements — [`settings().set_org()`], the
//! organization-level email config, the WebAuthn attestation policy, the mTLS
//! trust anchor, the directory configuration, SAML service providers, SSF
//! streams, SCIM targets and the three `network` `PUT`s — where the fields you
//! omit are not preserved. The generated types make the difference visible: a
//! replacement body has required fields and will not compile half-filled.
//!
//! [`settings().set_org()`]: crate::management::ops::settings::Settings::set_org
//!
//! **Seven operations return a secret exactly once.** Creating a service
//! account or an OAuth2 client, generating a certificate, a CA, a signing CA
//! or a PGP key, minting a SCIM token. No later `get` returns that material
//! again — and the `get` projection has no field where it used to be, so
//! nothing tells you it is missing. Store it, or lose it.
//!
//! **404 means "absent, or not yours".** The server answers 404 for a resource
//! in another tenant on purpose: a distinguishable "exists but not yours" lets
//! a caller enumerate another tenant's ids. Both arrive as
//! [`AxiamError::Authz`] with [`AuthzKind::NotFound`], which is what
//! [`AxiamError::is_not_found`](crate::AxiamError::is_not_found) tests.
//!
//! [`AxiamError::Authz`]: crate::AxiamError::Authz
//! [`AuthzKind::NotFound`]: crate::AuthzKind::NotFound
//!
//! # How this module is built
//!
//! `models.rs` and `ops/` are **generated** by `tools/gen_management.py` from
//! the vendored `management-registry.json` — §27.8 requires that, because a
//! hand-maintained table of 147 names is wrong by the next release. Everything
//! else here is written by hand. CI regenerates and diffs.

// `error` (the `ValidationError` a local refusal carries) is pure data and
// builds under any feature set, `--no-default-features --features amqp`
// included; everything that makes a request needs the `rest` transport.
#[cfg(feature = "rest")]
pub(crate) mod checks;
pub mod error;
#[cfg(feature = "rest")]
pub mod manifest;
#[cfg(feature = "rest")]
pub mod models;
#[cfg(feature = "rest")]
pub mod ops;
#[cfg(feature = "rest")]
pub mod page;
#[cfg(feature = "rest")]
pub(crate) mod request;
#[cfg(feature = "rest")]
pub(crate) mod scope;
#[cfg(feature = "rest")]
mod users_proofs;

#[cfg(feature = "rest")]
pub use checks::SsfStreamChanges;
pub use error::{FieldError, ValidationError};
#[cfg(feature = "rest")]
pub use page::{Page, PageRequest};

#[cfg(feature = "rest")]
impl models::RoleAssignment {
    /// Whether this assignment reaches the descendants of its resource —
    /// CONTRACT.md §27.13 S-10 rule 3.
    ///
    /// The generated field is `Option<bool>` because the schema makes it
    /// optional on this, the subject-side listing. Absent means `true`: it is
    /// what every assignment written before the field existed means, and what a
    /// server older than contract 1.51 means by omitting it. Reading absent as
    /// `false` would turn every pre-existing assignment into a non-inheritable
    /// one on this side of the wire, which is why this reader exists rather
    /// than leaving each caller to pick a default.
    #[must_use]
    pub fn inherits(&self) -> bool {
        self.inherit.unwrap_or(true)
    }
}

#[cfg(feature = "rest")]
impl models::UserRoleAssignment {
    /// Whether this assignment reaches the descendants of its resource; absent
    /// means `true`, exactly as [`models::RoleAssignment::inherits`].
    #[must_use]
    pub fn inherits(&self) -> bool {
        self.inherit.unwrap_or(true)
    }
}
