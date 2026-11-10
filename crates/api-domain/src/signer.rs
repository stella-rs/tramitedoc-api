//! Who signs: the end user behind a system, verified by Zitadel (`X-Signer-Token`).

use crate::{BoxFuture, Micros, Result};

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
}

/// Verifies a signer token: Unauthenticated when invalid, Internal when signer auth is not configured.
pub trait SignerAuthenticator: Send + Sync {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SignerIdentity>>;
}
