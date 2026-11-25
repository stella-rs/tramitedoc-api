//! SGD ↔ tramitedoc sync: the last status each SGD (one per system API key) reports.

use crate::{BoxFuture, Micros, Result};

/// Last report of a system (one row per API key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgdStatus {
    pub api_key_id: String,
    pub version: String,
    /// `http(s)://` URL of the SGD, or empty.
    pub app_url: String,
    /// Serialized JSON object with the SGD's own health checks.
    pub checks: String,
    pub remote_ip: Option<String>,
    pub reported_at: Micros,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSgdStatus {
    pub api_key_id: String,
    pub version: String,
    pub app_url: String,
    /// Serialized JSON object.
    pub checks: String,
    pub remote_ip: Option<String>,
}

/// SGD statuses (implemented by `api-postgres`; deleted with the key).
pub trait SgdStatusRepository: Send + Sync {
    /// Inserts or replaces the key's status (sets `reported_at`); NotFound if the key doesn't exist.
    fn upsert(&self, status: NewSgdStatus) -> BoxFuture<'_, Result<SgdStatus>>;
    /// Statuses of these keys (those that reported), newest first.
    fn list_for_keys<'a>(
        &'a self,
        api_key_ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<SgdStatus>>>;
}
