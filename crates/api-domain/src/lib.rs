//! Server-mode domain: API keys, domains, audit, admins, profiles; dates are epoch µs, ids text UUIDs.

pub use td_domain::ports::BoxFuture;
pub use td_domain::{DomainError, Result};

mod audit;
mod certificate_keys;
mod certificates;
mod doc_type_stamps;
mod logos;
mod profiles;
mod sessions;
mod sgd;
mod sgd_templates;
mod signer;
mod tenant_assets;
mod tenant_users;
mod tenants;
mod test_certificates;
mod type_tests;

pub use audit::{
    AuditAction, AuditActor, AuditDetails, AuditEntry, AuditEvent, AuditFilter, AuditKind,
    AuditLog, AuditTarget, NewAuditEntry, NewAuditEvent,
};
pub use certificate_keys::{
    CertificateKeyHasher, CertificateKeyState, KEY_LOCK_MINUTES, KeyRefusal, MAX_CERTIFICATE_KEY,
    MAX_KEY_FAILURES, MIN_CERTIFICATE_KEY,
};
pub use certificates::{
    NewServerCertificate, SecretBox, ServerCertificate, ServerCertificateRepository,
    ServerCertificateUpdate,
};
pub use doc_type_stamps::{DocTypeStamp, DocTypeStampRepository, NewDocTypeStamp};
pub use logos::{
    LOGO_KINDS, NewSystemLogo, StoredLogo, SystemLogo, SystemLogoRepository, logo_kind_order,
};
pub use profiles::{
    NewSigningProfile, SigningProfile, SigningProfileRepository, SigningProfileUpdate,
};
pub use sessions::{
    SESSION_PROTOCOL, SessionOptions, SessionPlacement, SessionStatus, SignSession,
    SignSessionStore,
};
pub use sgd::{NewSgdStatus, SgdStatus, SgdStatusRepository};
pub use sgd_templates::{
    NewSgdDocumentType, NewTenantTemplate, SgdDocumentType, SgdTemplateRepository, StoredTemplate,
    TEMPLATE_SOURCES, TenantTemplate,
};
pub use signer::{SignerAuthenticator, SignerIdentity, StepUpReason, StepUpRequired};
pub use tenant_assets::{
    DOC_TYPE_TAKEN, NewTenantLogo, NewTenantSample, StoredSample, StoredTenantLogo, TenantLogo,
    TenantLogoRepository, TenantSample, TenantSampleRepository, TenantSampleUpdate,
};
pub use tenant_users::{NewTenantUser, TenantUser, TenantUserRepository};
pub use tenants::{NewTenant, SignerIssuer, Tenant, TenantRepository, TenantUpdate};
pub use test_certificates::{TEST_CA_NAME, TestCertificateIssuer, TestCertificateRequest};

/// Microseconds since the epoch (UTC).
pub type Micros = i64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub id: String,
    /// Public 18-char `[a-z0-9]` identifier used in console URLs (`/system/<slug>`).
    pub slug: String,
    pub name: String,
    pub is_active: bool,
    /// Only PFX files from the key's allowed domains are accepted.
    pub check_domains: bool,
    /// Every signature must carry a Zitadel-verified user (`X-Signer-Token`).
    pub require_signer: bool,
    /// Owning entity, whose Zitadel validates its users' tokens; `None` = legacy key (global `zitadel.issuer`).
    pub tenant_id: Option<String>,
    pub created_at: Micros,
    pub last_used_at: Option<Micros>,
    /// `None` means no expiration.
    pub expires_at: Option<Micros>,
}

impl ApiKey {
    /// Active and not expired at `now`.
    pub fn usable(&self, now: Micros) -> bool {
        self.is_active && self.expires_at.is_none_or(|e| e >= now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApiKey {
    pub name: String,
    /// 18-char `[a-z0-9]` public identifier, unique.
    pub slug: String,
    /// Hex SHA-256 of the plaintext key (the plaintext is never stored).
    pub key_hash: String,
    pub check_domains: bool,
    pub require_signer: bool,
    pub tenant_id: Option<String>,
    pub expires_at: Option<Micros>,
}

/// Partial changes: `None` leaves the field untouched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiKeyUpdate {
    pub name: Option<String>,
    pub check_domains: Option<bool>,
    pub require_signer: Option<bool>,
    /// `Some(None)` removes the expiration.
    pub expires_at: Option<Option<Micros>>,
    /// `Some(None)` detaches the key from its entity.
    pub tenant_id: Option<Option<String>>,
}

impl ApiKeyUpdate {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.check_domains.is_none()
            && self.require_signer.is_none()
            && self.expires_at.is_none()
            && self.tenant_id.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedDomain {
    pub domain: String,
    pub created_at: Micros,
}

/// API keys and their allowed domains (implemented by `api-postgres`).
pub trait ApiKeyRepository: Send + Sync {
    fn insert(&self, key: NewApiKey) -> BoxFuture<'_, Result<ApiKey>>;
    fn find_by_hash<'a>(&'a self, key_hash: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>>;
    /// Marks the last use (`last_used_at = now()`).
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>>;
    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>>;
    /// Most recent first.
    fn list(&self) -> BoxFuture<'_, Result<Vec<ApiKey>>>;
    fn update<'a>(&'a self, id: &'a str, update: &'a ApiKeyUpdate) -> BoxFuture<'a, Result<()>>;
    /// Deactivates an active key; false if it doesn't exist or was already revoked.
    fn revoke<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>>;
    /// The key's own domains, by creation date.
    fn domains<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Vec<AllowedDomain>>>;
    /// False if the domain was already registered for the key.
    fn add_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<bool>>;
    fn remove_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<()>>;
    /// Allowed for the key or globally (domains without a key).
    fn is_domain_allowed<'a>(&'a self, id: &'a str, domain: &'a str)
    -> BoxFuture<'a, Result<bool>>;
}

/// Who administers (JWT subject).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub subject: String,
    /// Empty when the token doesn't carry it (see [`AdminAuthenticator::describe`]).
    pub name: String,
    pub email: String,
}

/// Verifies an admin Zitadel JWT: Unauthenticated, Forbidden (no role) or Internal (no config).
pub trait AdminAuthenticator: Send + Sync {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Admin>>;
    /// Fills in the name and email for the audit; never fails, at worst they stay empty.
    fn describe<'a>(&'a self, _token: &'a str, admin: Admin) -> BoxFuture<'a, Admin> {
        Box::pin(async move { admin })
    }
}
pub use type_tests::{DocTypeGuide, PdfConverter, TypeTestRepository};
