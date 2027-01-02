//! Status → error mapping for the §27 management surface.
//!
//! §2 fixes the taxonomy at three error types and §27.4 rule 7 does not widen
//! it. What it adds is a *classification* inside two of them, because a
//! management surface produces refusals §2 never had to describe: §2 has no
//! 404 row at all, since nothing before §27 could return one.
//!
//! In a language with exceptions those classifications are subclasses. Rust
//! has no subtyping, so they are realized the two ways Rust actually offers:
//! a discriminant on the variant ([`crate::AuthzKind`]) for 404/409, and a
//! typed [`std::error::Error`] source for 400/422. Both leave
//! `matches!(e, AxiamError::Authz { .. })` and
//! `matches!(e, AxiamError::Network { .. })` compiling and true, which is what
//! "additive" has to mean.

// Under `--no-default-features --features amqp` only `ValidationError` and
// `local_refusal` are reached (the audit producer's local refusal); the
// status mapping below belongs to the `rest` transport.
#![cfg_attr(not(feature = "rest"), allow(dead_code))]

use serde::Deserialize;

use crate::error::AuthzKind;
use crate::{AxiamError, Sensitive};

/// A rejected management request, carried as the `source` of an
/// [`AxiamError::Network`] (CONTRACT.md §27.4 rule 7).
///
/// §2 maps 400 to `NetworkError`, described as an "SDK programming error".
/// That description was written when nothing but the SDK itself could produce
/// a 400. On the management surface a 400 is usually a *user's* invalid input
/// — an email that is not an email, a slug that is taken — and an application
/// needs to tell that from a broken socket without matching on message text.
///
/// The parent type is inherited from §2 rather than chosen here. Retrieve one
/// with [`AxiamError::validation`].
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct ValidationError {
    /// The HTTP status the server answered with — 400 or 422.
    pub status: u16,
    /// The registry operation that was rejected, e.g. `"users.create"`.
    pub operation: &'static str,
    /// The server's message.
    pub message: String,
    /// Per-field detail, where the server sent any. Empty is normal.
    pub fields: Vec<FieldError>,
}

/// One field-level complaint inside a [`ValidationError`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FieldError {
    /// The offending field's name, as the server names it.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
}

/// The two body shapes the server uses for field-level validation detail.
///
/// Parsed leniently and on a best-effort basis: a body that carries no field
/// detail, or carries it in a shape neither arm matches, yields an empty
/// `fields` rather than an error. Failing to parse an error body would replace
/// a useful message with a useless one.
#[derive(Deserialize)]
#[serde(untagged)]
enum FieldErrorBody {
    Keyed {
        errors: Vec<FieldError>,
    },
    /// `{"errors": {"email": "is not valid", ...}}`
    Map {
        errors: std::collections::BTreeMap<String, String>,
    },
}

impl AxiamError {
    /// The §27.4 rule 7 validation detail, when this error carries any.
    ///
    /// `None` for every error that is not a management 400/422 — including
    /// every transport failure, which is the distinction this exists to make.
    pub fn validation(&self) -> Option<&ValidationError> {
        match self {
            AxiamError::Network {
                source: Some(source),
                ..
            } => source.downcast_ref::<ValidationError>(),
            _ => None,
        }
    }

    /// Whether this is a management 404 — absent, or another tenant's.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            AxiamError::Authz {
                kind: AuthzKind::NotFound,
                ..
            }
        )
    }

    /// Whether this is a management 409 — a uniqueness or state conflict.
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            AxiamError::Authz {
                kind: AuthzKind::Conflict,
                ..
            }
        )
    }

    /// The `reason_code` of a management `409` — `stale_version`,
    /// `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
    /// `duplicate_vlan`, `duplicate_rank`, `profile_exists` or `other`
    /// (CONTRACT.md §36.3 rule 2, §36.4; contract 1.62).
    ///
    /// The vocabulary is **open** (§27.13): a value this SDK has never seen is
    /// returned verbatim, and a caller treats it as a conflict whose message is
    /// for a human. `None` for any other error, and for a `409` from a server
    /// that predates the member. Since contract 1.75 it also answers for a
    /// `401` (`link_offer_invalid`) and for a `403` whose
    /// [`AxiamError::error_code`] is `step_up_required` (`current_password`) or
    /// `step_up_unavailable`. Branch on this, **never** on the
    /// message (§36.4), which this SDK does not parse. It is not the `reason`
    /// of an authorization decision (§3).
    ///
    /// The `error` slug beside it (`conflict` or `already_exists`) maps to the
    /// same [`AuthzKind::Conflict`] either way.
    pub fn reason_code(&self) -> Option<&str> {
        match self {
            AxiamError::Authz {
                kind: AuthzKind::Conflict,
                reason_code: Some(reason_code),
                ..
            } => Some(reason_code),
            // Contract 1.75 (§38): a `401` names its one, and so do the two
            // step-up refusals. Every other `403` stays without, as released.
            AxiamError::Auth { .. } => self.refusal()?.reason_code.as_deref(),
            AxiamError::Authz {
                kind: AuthzKind::Denied | AuthzKind::SecondFactorRequired,
                ..
            } if matches!(
                self.error_code(),
                Some("step_up_required" | "step_up_unavailable")
            ) =>
            {
                self.refusal()?.reason_code.as_deref()
            }
            _ => None,
        }
    }
}

/// Map a failed management response onto the §2 taxonomy.
///
/// Delegates to [`AxiamError::from_http_status`] for everything §27 does not
/// classify, so the two mappers cannot drift: this function's whole job is the
/// three statuses §27.4 rule 7 names, and 404 is the one §2 genuinely lacks.
pub(crate) fn from_management_status(
    operation: &'static str,
    status: u16,
    body: String,
) -> AxiamError {
    match status {
        // §2 has no 404 row. In a multi-tenant IAM the server answers 404 for
        // a resource in another tenant *on purpose* — a distinguishable
        // "exists but not yours" is an enumeration oracle — so "absent" and
        // "not yours" are one outcome, and `AuthzError` is where it belongs.
        404 => AxiamError::not_found(
            format!("{operation}: not found (or not visible to this tenant): {body}"),
            &body,
        ),
        400 | 422 => {
            let fields = parse_field_errors(&body);
            AxiamError::network_with_source(
                format!("{operation}: request rejected: {body}"),
                Box::new(ValidationError {
                    status,
                    operation,
                    message: body,
                    fields,
                }),
            )
        }
        // 401/403/409/5xx and everything else keep §2's mapping exactly;
        // `from_http_status` already splits 409 into `AuthzKind::Conflict`.
        other => match AxiamError::from_http_status(other, body) {
            // §2 folds these into `Network` with the transport failures, so the
            // status is kept: the server answered, and did nothing (§27.6.1).
            AxiamError::Network { message, .. } if (400..500).contains(&other) && other != 408 => {
                AxiamError::network_with_source(message, Box::new(Refused(other)))
            }
            error => error,
        },
    }
}

/// A `4xx` answer that no other error type keeps the status of.
#[derive(Debug, thiserror::Error)]
#[error("HTTP {0}")]
struct Refused(u16);

/// Whether a failed write is known to have changed nothing: the server refused
/// it, or the SDK never sent it. Everything else (no answer, a `408`, a `5xx`)
/// leaves the outcome unknown.
pub(crate) fn is_definite_refusal(error: &AxiamError) -> bool {
    match error {
        AxiamError::Auth { .. } | AxiamError::Authz { .. } => true,
        AxiamError::Network { source, .. } => source
            .as_ref()
            .is_some_and(|s| s.is::<ValidationError>() || s.is::<Refused>()),
    }
}

fn parse_field_errors(body: &str) -> Vec<FieldError> {
    match serde_json::from_str::<FieldErrorBody>(body) {
        Ok(FieldErrorBody::Keyed { errors }) => errors,
        Ok(FieldErrorBody::Map { errors }) => errors
            .into_iter()
            .map(|(field, message)| FieldError { field, message })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Redaction guard for generated request models that carry a secret.
///
/// The generated wire structs hold plain `String`s so `serde` can write them;
/// the public models hold [`Sensitive`]. This is the one place the two meet,
/// so that "unwrap a secret to put it on the wire" is a single greppable call
/// rather than fourteen (§7 rule 4).
pub(crate) fn expose_for_wire(value: &Sensitive<String>) -> String {
    value.expose().clone()
}

/// The inverse: wrap a secret the server returned exactly once.
pub(crate) fn wrap_from_wire(value: String) -> Sensitive<String> {
    Sensitive::new(value)
}

/// A local, pre-request refusal raised as §2's `ValidationError` — the same
/// shape a server `400` takes on this surface ([`ValidationError`] as the
/// `source` of an [`AxiamError::Network`]), with `status` 400 although no
/// request was sent.
///
/// Used where the contract makes a refusal local: an RFC 7592 URI at another
/// origin (§28.12.2 rule 1), a `parse_sp_metadata` with both or neither
/// member (§29.2), a CIBA request the SDK will not send (§33), a malformed
/// ping body (§33.1). `detail` MUST NOT carry a secret: it is the message.
pub(crate) fn local_refusal(
    operation: &'static str,
    field: &str,
    detail: impl std::fmt::Display,
) -> AxiamError {
    let detail = detail.to_string();
    let message = format!("{operation}: {field}: {detail}; no request was sent");
    AxiamError::network_with_source(
        message.clone(),
        Box::new(ValidationError {
            status: 400,
            operation,
            message,
            fields: vec![FieldError {
                field: field.to_string(),
                message: detail,
            }],
        }),
    )
}
