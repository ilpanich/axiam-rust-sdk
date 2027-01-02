//! REST transport (owned by 16-02): `AxiamClient` + builder, login/MFA/
//! refresh/logout, `check_access`/`batch_check`.

pub mod account;
pub mod auth;
pub mod authz;
pub mod federation_links;
#[cfg(feature = "opaque")]
pub mod opaque;
pub mod webauthn;

pub use account::{
    MfaEnrollment, PasswordResetConfirmation, PasswordResetContext, PasswordResetRequest,
    SecondFactorProof,
};
pub use auth::{DeviceToken, LoginResult};
pub use federation_links::{
    LinkProof, LinkableProvider, LinkedProvider, MyProviderLinks, ProviderLinkOffer,
    ProviderLinkResult, ProviderLinkStart, ProviderLinkStepUp,
};
pub use webauthn::{
    WebauthnChallenge, WebauthnCredential, WebauthnFailure, WebauthnLoginResult, WebauthnWorkspace,
    webauthn_response_from_json,
};
