//! Certificates kept on the server (encrypted `.pfx`), usable only by Zitadel users they belong to.

use crate::{BoxFuture, CertificateKeyState, KeyRefusal, Micros, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCertificate {
    pub id: String,
    pub name: String,
    pub subject: String,
    pub issuer: String,
    /// Decimal serial number.
    pub serial: String,
    /// DNI in the certificate; a user with this DNI may use it.
    pub dni: String,
    pub not_before: Micros,
    pub not_after: Micros,
    /// Zitadel `sub`s also allowed (e.g. an institutional certificate without the user's DNI).
    pub allowed_subjects: Vec<String>,
    /// Entity whose users may use it; `None` = users of the global issuer (legacy).
    pub tenant_id: Option<String>,
    /// Only for console test runs, never for real signatures; always has an entity.
    pub is_test: bool,
    /// Protected: signing with it asks for its key.
    pub has_key: bool,
    pub is_active: bool,
    pub created_at: Micros,
    pub last_used_at: Option<Micros>,
}

impl ServerCertificate {
    /// A user of the same entity who owns it (same DNI) or is explicitly allowed; never a test certificate.
    pub fn usable_by(&self, signer: &crate::SignerIdentity) -> bool {
        if self.is_test || self.tenant_id != signer.tenant_id {
            return false;
        }
        let dni = signer.dni.trim();
        (!self.dni.is_empty() && !dni.is_empty() && self.dni == dni)
            || self.allowed_subjects.contains(&signer.subject)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewServerCertificate {
    pub name: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub dni: String,
    pub not_before: Micros,
    pub not_after: Micros,
    pub allowed_subjects: Vec<String>,
    pub tenant_id: Option<String>,
    pub is_test: bool,
    /// Argon2id hash of its key; `None` = signs without one.
    pub key_hash: Option<String>,
    /// `.pfx` and its password, encrypted with the master key ([`SecretBox`]).
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerCertificateUpdate {
    pub name: Option<String>,
    pub allowed_subjects: Option<Vec<String>>,
    pub is_active: Option<bool>,
    /// `Some(None)` = users of the global issuer.
    pub tenant_id: Option<Option<String>>,
    pub is_test: Option<bool>,
    /// Hash of a new key; also forgets the failed attempts and the lock.
    pub key_hash: Option<String>,
}

/// Server certificates (implemented by `api-postgres`).
pub trait ServerCertificateRepository: Send + Sync {
    fn insert(&self, cert: NewServerCertificate) -> BoxFuture<'_, Result<ServerCertificate>>;
    /// Most recent first.
    fn list(&self) -> BoxFuture<'_, Result<Vec<ServerCertificate>>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ServerCertificate>>>;
    /// The encrypted `.pfx` + password.
    fn sealed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
    /// `None` when the certificate has no key.
    fn key_state<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateKeyState>>>;
    /// Applies [`CertificateKeyState::settle`] atomically.
    fn settle_key<'a>(
        &'a self,
        id: &'a str,
        matches: bool,
        now: Micros,
    ) -> BoxFuture<'a, Result<std::result::Result<(), KeyRefusal>>>;
    fn update<'a>(
        &'a self,
        id: &'a str,
        update: &'a ServerCertificateUpdate,
    ) -> BoxFuture<'a, Result<Option<ServerCertificate>>>;
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>>;
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>>;
}

/// Authenticated encryption with the master key (`CERT_MASTER_KEY`); Unavailable when not configured.
pub trait SecretBox: Send + Sync {
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>>;
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>>;
}
