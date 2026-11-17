//! Who signs: the end user behind a system, verified by Zitadel (`X-Signer-Token`).

use crate::{BoxFuture, Micros, Result, SignerIssuer};

/// End user verified from a Zitadel token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerIdentity {
    /// Zitadel `sub`.
    pub subject: String,
    pub name: String,
    pub email: String,
    /// DNI from the user's metadata; empty when Zitadel has none.
    pub dni: String,
    /// Logged in with a second factor (`amr` has mfa, otp, u2f or a passkey).
    pub mfa: bool,
    /// Login time (`auth_time`), epoch µs.
    pub auth_time: Option<Micros>,
    /// Entity whose Zitadel issued the token; `None` = the global issuer.
    pub tenant_id: Option<String>,
}

/// Verifies a signer token: Unauthenticated when invalid, Internal when signer auth is not configured.
/// `issuer` = the entity's Zitadel the token must come from; `None` = the global configuration.
pub trait SignerAuthenticator: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        token: &'a str,
        issuer: Option<&'a SignerIssuer>,
    ) -> BoxFuture<'a, Result<SignerIdentity>>;
}

/// What the user's session lacks to sign with a server certificate (RFC 9470 step-up).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpReason {
    /// No second factor in the session's `amr`.
    MfaRequired,
    /// `auth_time` missing or older than the allowed age.
    ReauthRequired,
}

impl StepUpReason {
    /// `code` value in the REST error body.
    pub fn code(self) -> &'static str {
        match self {
            Self::MfaRequired => "mfa_required",
            Self::ReauthRequired => "reauth_required",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::MfaRequired => {
                "Firmar con un certificado del servidor requiere iniciar sesión con segundo factor"
            }
            Self::ReauthRequired => {
                "El inicio de sesión es antiguo: vuelva a iniciar sesión para firmar"
            }
        }
    }
}

/// The user must log in again (with a second factor) before signing; `max_age_secs` is the allowed login age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpRequired {
    pub reason: StepUpReason,
    pub max_age_secs: u64,
}

impl std::fmt::Display for StepUpRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason.message())
    }
}

impl std::error::Error for StepUpRequired {}

/// Where only domain errors fit (gRPC, audit) a step-up is a plain Forbidden.
impl From<StepUpRequired> for crate::DomainError {
    fn from(s: StepUpRequired) -> Self {
        Self::forbidden(s.reason.message())
    }
}
