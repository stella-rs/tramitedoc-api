//! Server-mode domain: API keys, domains, audit, admins, profiles; dates are epoch µs, ids text UUIDs.

pub use td_domain::ports::BoxFuture;
pub use td_domain::{DomainError, Result};

mod certificates;
mod logos;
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
pub use logos::{
    LOGO_KINDS, NewSystemLogo, StoredLogo, SystemLogo, SystemLogoRepository, logo_kind_order,
};
pub use sessions::{SessionOptions, SessionStatus, SignSession, SignSessionStore};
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

/// Firma Perú-style signing parameters an admin stores and a system references when signing (`profile_id`).
#[derive(Debug, Clone, PartialEq)]
pub struct SigningProfile {
    pub id: String,
    /// `None` = global (usable by every key).
    pub api_key_id: Option<String>,
    pub name: String,
    /// "B" | "T" | "LT" (PAdES baseline level).
    pub signature_level: String,
    /// RFC 3161 TSA; empty = the server default.
    pub tsa_url: String,
    pub reason: String,
    pub cargo: String,
    pub lugar: String,
    /// "first" | "last" | "all" | "list".
    pub page_mode: String,
    /// 1-based pages for `page_mode = "list"`.
    pub pages: Vec<i64>,
    /// Stamp position as page fractions (0..1); 0,0 = engine default position.
    pub stamp_x: f64,
    pub stamp_y: f64,
    /// Always `stamp_style == "visto_bueno"` (kept for 1.x clients).
    pub visto_bueno: bool,
    /// "firma" | "visto_bueno" | "solo_logo" | "recibido".
    pub stamp_style: String,
    pub logo_url: String,
    pub created_at: Micros,
    pub updated_at: Micros,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewSigningProfile {
    pub api_key_id: Option<String>,
    pub name: String,
    pub signature_level: String,
    pub tsa_url: String,
    pub reason: String,
    pub cargo: String,
    pub lugar: String,
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub visto_bueno: bool,
    /// Empty: derived from `visto_bueno` on validation.
    pub stamp_style: String,
    pub logo_url: String,
}

/// Partial changes (PATCH): `None` leaves the field untouched.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SigningProfileUpdate {
    /// `Some(None)` makes the profile global.
    pub api_key_id: Option<Option<String>>,
    pub name: Option<String>,
    pub signature_level: Option<String>,
    pub tsa_url: Option<String>,
    pub reason: Option<String>,
    pub cargo: Option<String>,
    pub lugar: Option<String>,
    pub page_mode: Option<String>,
    pub pages: Option<Vec<i64>>,
    pub stamp_x: Option<f64>,
    pub stamp_y: Option<f64>,
    pub visto_bueno: Option<bool>,
    /// Wins over `visto_bueno` when both are sent.
    pub stamp_style: Option<String>,
    pub logo_url: Option<String>,
}

impl SigningProfileUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Applies the present fields to `p` (timestamps untouched).
    pub fn apply_to(&self, p: &mut SigningProfile) {
        fn set<T: Clone>(dst: &mut T, src: &Option<T>) {
            if let Some(v) = src {
                *dst = v.clone();
            }
        }
        set(&mut p.api_key_id, &self.api_key_id);
        set(&mut p.name, &self.name);
        set(&mut p.signature_level, &self.signature_level);
        set(&mut p.tsa_url, &self.tsa_url);
        set(&mut p.reason, &self.reason);
        set(&mut p.cargo, &self.cargo);
        set(&mut p.lugar, &self.lugar);
        set(&mut p.page_mode, &self.page_mode);
        set(&mut p.pages, &self.pages);
        set(&mut p.stamp_x, &self.stamp_x);
        set(&mut p.stamp_y, &self.stamp_y);
        set(&mut p.logo_url, &self.logo_url);
        // An explicit style wins; a lone visto_bueno switches it (validation re-syncs `visto_bueno`).
        match (&self.stamp_style, self.visto_bueno) {
            (Some(style), _) => p.stamp_style = style.clone(),
            (None, Some(true)) => p.stamp_style = "visto_bueno".into(),
            (None, Some(false)) if p.stamp_style == "visto_bueno" => p.stamp_style = "firma".into(),
            _ => {}
        }
    }
}

impl From<SigningProfile> for NewSigningProfile {
    fn from(p: SigningProfile) -> Self {
        Self {
            api_key_id: p.api_key_id,
            name: p.name,
            signature_level: p.signature_level,
            tsa_url: p.tsa_url,
            reason: p.reason,
            cargo: p.cargo,
            lugar: p.lugar,
            page_mode: p.page_mode,
            pages: p.pages,
            stamp_x: p.stamp_x,
            stamp_y: p.stamp_y,
            visto_bueno: p.visto_bueno,
            stamp_style: p.stamp_style,
            logo_url: p.logo_url,
        }
    }
}

/// Signing profiles (implemented by `api-postgres`); unique `(api_key_id, name)` reported as Conflict.
pub trait SigningProfileRepository: Send + Sync {
    fn insert(&self, profile: NewSigningProfile) -> BoxFuture<'_, Result<SigningProfile>>;
    /// `None` = every profile; `Some(None)` = global only; `Some(Some(id))` = that key's. Most recent first.
    fn list<'a>(
        &'a self,
        api_key_id: Option<Option<&'a str>>,
    ) -> BoxFuture<'a, Result<Vec<SigningProfile>>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SigningProfile>>>;
    /// Replaces every editable field of `id` (and sets `updated_at`); `None` if it doesn't exist.
    fn update<'a>(
        &'a self,
        id: &'a str,
        profile: &'a NewSigningProfile,
    ) -> BoxFuture<'a, Result<Option<SigningProfile>>>;
    /// False if it didn't exist.
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>>;
}
