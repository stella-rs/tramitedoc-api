//! Per-system stamp logos (one PNG per kind and API key), applied when a signature has no explicit logo.

use crate::{BoxFuture, Micros, Result};

/// Logo kinds in display order: one per stamp style plus the letterhead.
pub const LOGO_KINDS: [&str; 5] = ["firma", "visto_bueno", "solo_logo", "recibido", "membrete"];

/// Metadata of a stored logo (the PNG itself only via [`SystemLogoRepository::get`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLogo {
    pub api_key_id: String,
    /// One of [`LOGO_KINDS`].
    pub kind: String,
    /// Hex SHA-256 of the PNG.
    pub sha256: String,
    pub width: i32,
    pub height: i32,
    pub size_bytes: i32,
    pub updated_at: Micros,
}

/// A validated PNG to store (replaces the key's logo of that kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSystemLogo {
    pub api_key_id: String,
    pub kind: String,
    pub png: Vec<u8>,
    pub sha256: String,
    pub width: i32,
    pub height: i32,
}

/// A logo's metadata and its PNG bytes.
pub type StoredLogo = (SystemLogo, Vec<u8>);

/// Logos per API key (implemented by `api-postgres`; deleted with the key).
pub trait SystemLogoRepository: Send + Sync {
    /// The key's logos, in [`LOGO_KINDS`] order.
    fn list<'a>(&'a self, api_key_id: &'a str) -> BoxFuture<'a, Result<Vec<SystemLogo>>>;
    fn get<'a>(
        &'a self,
        api_key_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredLogo>>>;
    /// Inserts or replaces (sets `updated_at`).
    fn upsert(&self, logo: NewSystemLogo) -> BoxFuture<'_, Result<SystemLogo>>;
    /// False if there was none.
    fn delete<'a>(&'a self, api_key_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>>;
}

/// Position of `kind` in [`LOGO_KINDS`] (unknown kinds last), for ordering.
pub fn logo_kind_order(kind: &str) -> usize {
    LOGO_KINDS
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(LOGO_KINDS.len())
}
