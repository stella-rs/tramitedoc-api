//! Audit log: signatures, and events (changes, tests and rejected attempts).

use crate::{BoxFuture, Micros, Result, SignerIdentity};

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
    /// The signer; in an event, whoever did it (`event.actor` says what they are).
    pub details: AuditDetails,
    pub tenant_id: Option<String>,
    /// Current entity name (`None` if it was deleted).
    pub tenant_name: Option<String>,
    /// `None` in a signature.
    pub event: Option<AuditEvent>,
    pub time: Micros,
}

/// Who did something that isn't a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditActor {
    /// Console administrator.
    Admin,
    /// A system, with its API key.
    System,
    /// A user of a system (`X-Signer-Token`).
    Signer,
}

impl AuditActor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::System => "system",
            Self::Signer => "signer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Admin, Self::System, Self::Signer]
            .into_iter()
            .find(|a| a.as_str() == s)
    }
}

/// What it was done to; the name is the one it had then.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditTarget {
    pub kind: String,
    pub id: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditEvent {
    pub actor: Option<AuditActor>,
    pub target: Option<AuditTarget>,
    /// Extra data of the action: a domain, a stamp style, a count…
    pub detail: Option<String>,
    /// Names of the fields sent, comma separated; never their values.
    pub fields: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewAuditEvent {
    pub action: String,
    pub event: AuditEvent,
    /// The administrator or signer.
    pub who: Option<SignerIdentity>,
    pub api_key_id: Option<String>,
    pub tenant_id: Option<String>,
    pub success: bool,
    pub error: Option<String>,
    pub client_ip: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuditKind {
    /// What 1.x clients read.
    #[default]
    Signatures,
    Events,
    All,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub kind: AuditKind,
    pub tenant_id: Option<String>,
    pub action: Option<String>,
    pub success: Option<bool>,
    /// Case-insensitive text in who, what, error, hash…
    pub text: Option<String>,
}

/// Audit log.
pub trait AuditLog: Send + Sync {
    fn record(&self, entry: NewAuditEntry) -> BoxFuture<'_, Result<()>>;
    fn record_event(&self, event: NewAuditEvent) -> BoxFuture<'_, Result<()>>;
    /// Most recent first.
    fn list<'a>(
        &'a self,
        filter: &'a AuditFilter,
        limit: i64,
        offset: i64,
    ) -> BoxFuture<'a, Result<Vec<AuditEntry>>>;
    fn count<'a>(&'a self, filter: &'a AuditFilter) -> BoxFuture<'a, Result<i64>>;
}
