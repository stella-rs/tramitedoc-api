//! Server-mode domain: API keys, domains, audit, admins, profiles; dates are epoch µs, ids text UUIDs.

pub use td_domain::ports::BoxFuture;
pub use td_domain::{DomainError, Result};

mod certificates;
mod doc_type_stamps;
mod logos;
mod profiles;
mod sessions;
mod sgd;
mod sgd_templates;
mod signer;
mod tenant_assets;
mod tenants;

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
pub use tenants::{NewTenant, SignerIssuer, Tenant, TenantRepository, TenantUpdate};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    SignDocument,
    SignMembreteDocument,
    /// DNIe signature through a sign session (agent on the user's PC).
    SignSession,
    /// A system reports a PDF its users signed with the agent (user declared by the system).
    AgentReceipt,
}

impl AuditAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignDocument => "sign_document",
            Self::SignMembreteDocument => "sign_membrete_document",
            Self::SignSession => "sign_session",
            Self::AgentReceipt => "agent_receipt",
        }
    }
}

/// Record of a signature (successful or not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditEntry {
    pub api_key_id: Option<String>,
    pub action: AuditAction,
    /// PFX domain, not the full URL.
    pub pfx_domain: Option<String>,
    /// Hex SHA-256 of the signed PDF.
    pub pdf_hash: Option<String>,
    pub pages_stamped: i32,
    pub success: bool,
    pub error: Option<String>,
    pub details: AuditDetails,
}

/// 2.x audit fields: who signed, with which certificate and from where; all optional for 1.x rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditDetails {
    pub signer: Option<SignerIdentity>,
    pub cert_subject: Option<String>,
    pub cert_serial: Option<String>,
    pub client_ip: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub api_key_id: Option<String>,
    /// Current key name (`None` if it was deleted).
    pub key_name: Option<String>,
    pub action: String,
    pub pfx_domain: Option<String>,
    pub pdf_hash: Option<String>,
    pub pages_stamped: Option<i32>,
    pub success: bool,
    pub error: Option<String>,
    pub details: AuditDetails,
    pub time: Micros,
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

/// Server signature log.
pub trait AuditLog: Send + Sync {
    fn record(&self, entry: NewAuditEntry) -> BoxFuture<'_, Result<()>>;
    /// Most recent first.
    fn list(&self, limit: i64, offset: i64) -> BoxFuture<'_, Result<Vec<AuditEntry>>>;
}

/// Who administers (JWT subject).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub subject: String,
}

/// Verifies an admin Zitadel JWT: Unauthenticated, Forbidden (no role) or Internal (no config).
pub trait AdminAuthenticator: Send + Sync {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Admin>>;
}
