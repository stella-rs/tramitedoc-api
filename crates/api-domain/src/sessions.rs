//! DNIe sign sessions: the API prepares a document, the user's agent signs it and the API verifies the result.

use crate::{BoxFuture, Micros, Result, SignerIdentity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Waiting for the agent.
    Pending,
    /// Signed and verified; the result can be downloaded.
    Signed,
    /// The agent's result was rejected (see `error`).
    Failed,
}

impl SessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Signed => "signed",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "signed" => Some(Self::Signed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Signing parameters the agent applies (already merged with the profile).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionOptions {
    pub visto_bueno: bool,
    pub motivo: String,
    pub cargo: String,
    pub lugar: String,
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub vb_orden: u32,
    pub tsa_url: String,
    pub logo_url: String,
    /// `""` (legacy: `visto_bueno` decides), "firma", "visto_bueno", "solo_logo" or "recibido".
    pub stamp_style: String,
    /// The system's stored PNG, resolved at creation (sent to the agent as `logo_png_base64`).
    pub logo_png: Option<Vec<u8>>,
    /// «| Firma Digital» after the logo of a `firma` stamp (older agents ignore it).
    pub logo_label: bool,
    /// Letterhead signature (one signature on page 1) instead of a stamp.
    pub membrete: bool,
    /// Letterhead texts (required with `membrete`).
    pub lugar_y_fecha: String,
    pub nombre_doc: String,
    /// Several stamp positions, signed one after another; empty = the single position above.
    pub placements: Vec<SessionPlacement>,
}

/// One stamp position of a session with several.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionPlacement {
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
}

/// Agent session protocol that understands `membrete` and `placements` (header
/// `X-Tramitedoc-Session-Protocol`); older agents would sign such a session as a plain stamp.
pub const SESSION_PROTOCOL: u32 = 2;

impl SessionOptions {
    /// Lowest agent protocol that signs this session as intended.
    pub fn required_protocol(&self) -> u32 {
        if self.membrete || !self.placements.is_empty() {
            SESSION_PROTOCOL
        } else {
            1
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SignSession {
    pub id: String,
    pub api_key_id: String,
    /// Hex SHA-256 of the ticket the agent presents (the ticket itself is never stored).
    pub ticket_hash: String,
    pub signer: SignerIdentity,
    pub filename: String,
    pub options: SessionOptions,
    /// Hex SHA-256 of the original PDF.
    pub original_hash: String,
    /// Signatures the agent must add (one per stamped page).
    pub expected_signatures: usize,
    pub status: SessionStatus,
    pub error: Option<String>,
    pub created_at: Micros,
    pub expires_at: Micros,
}

/// Short-lived session storage (Redis in production): metadata, original and signed PDF.
pub trait SignSessionStore: Send + Sync {
    /// Stores a new session with its original PDF for `ttl_secs`.
    fn create<'a>(
        &'a self,
        session: &'a SignSession,
        original: &'a [u8],
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SignSession>>>;
    fn original<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
    /// Takes the one-time completion slot; false if another completion already took it.
    fn claim_completion<'a>(&'a self, id: &'a str, ttl_secs: u64) -> BoxFuture<'a, Result<bool>>;
    /// Final state, with the signed PDF when it succeeded, kept for `ttl_secs`.
    fn finish<'a>(
        &'a self,
        session: &'a SignSession,
        signed: Option<&'a [u8]>,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<()>>;
    fn signed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
}
