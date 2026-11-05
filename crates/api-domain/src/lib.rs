//! Server mode (`tramitedoc-api`): API keys, domains, audit, admins; dates are epoch µs (timestamptz), ids text UUIDs.

pub use td_domain::{DomainError, Result};
pub use td_domain::ports::BoxFuture;

/// Microseconds since the epoch (UTC).
pub type Micros = i64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub is_active: bool,
    /// Only PFX files from the key's allowed domains are accepted.
    pub check_domains: bool,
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
    /// Hex SHA-256 of the plaintext key (the plaintext is never stored).
    pub key_hash: String,
    pub check_domains: bool,
    pub expires_at: Option<Micros>,
}

/// Partial changes: `None` leaves the field untouched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiKeyUpdate {
    pub name: Option<String>,
    pub check_domains: Option<bool>,
    /// `Some(None)` removes the expiration.
    pub expires_at: Option<Option<Micros>>,
}

impl ApiKeyUpdate {
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.check_domains.is_none() && self.expires_at.is_none()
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
}

impl AuditAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignDocument => "sign_document",
            Self::SignMembreteDocument => "sign_membrete_document",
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
    pub time: Micros,
}

/// API keys and their allowed domains (implemented by `api-postgres`).
pub trait ApiKeyRepository: Send + Sync {
    fn insert(&self, key: NewApiKey) -> BoxFuture<'_, Result<ApiKey>>;
    fn find_by_hash<'a>(&'a self, key_hash: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>>;
    /// Marks the last use (`last_used_at = now()`).
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>>;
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

/// Verifies an admin token (Zitadel JWT in `api-zitadel`): Unauthenticated, Forbidden (no role) or Internal (no config).
pub trait AdminAuthenticator: Send + Sync {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Admin>>;
}
