//! Fixed stamp position per SGD document type and stamp style, per entity.

use crate::{BoxFuture, Micros, Result};

/// Where a stamp style goes on documents of one type.
#[derive(Debug, Clone, PartialEq)]
pub struct DocTypeStamp {
    pub tenant_id: String,
    pub doc_type_code: String,
    /// "firma", "visto_bueno", "solo_logo" or "recibido".
    pub stamp_style: String,
    /// "first", "last", "all" or "list".
    pub page_mode: String,
    /// 1-based pages when `page_mode` is "list".
    pub pages: Vec<i64>,
    /// Fractions of the page (0–1).
    pub stamp_x: f64,
    pub stamp_y: f64,
    /// The request cannot change the position or the pages.
    pub locked: bool,
    /// Starts at 1 and goes up on every change.
    pub version: i32,
    /// Who made the last change ("console:<sub>" or "sgd:<key id>").
    pub updated_by: String,
    pub updated_at: Micros,
}

/// A validated stamp to save.
#[derive(Debug, Clone, PartialEq)]
pub struct NewDocTypeStamp {
    pub tenant_id: String,
    pub doc_type_code: String,
    pub stamp_style: String,
    pub page_mode: String,
    pub pages: Vec<i64>,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub locked: bool,
    pub updated_by: String,
}

/// Stamps per entity and type (implemented by `api-postgres`; deleted with the entity).
pub trait DocTypeStampRepository: Send + Sync {
    /// The entity's stamps, by type and style.
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeStamp>>>;
    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<Option<DocTypeStamp>>>;
    /// Inserts (version 1) or replaces (version + 1). With `expected_version`, only if the stored one
    /// matches (`None` from the repository = it did not match, or the stamp is missing when a version
    /// was expected).
    fn save(
        &self,
        stamp: NewDocTypeStamp,
        expected_version: Option<i32>,
    ) -> BoxFuture<'_, Result<Option<DocTypeStamp>>>;
    /// False if there was none.
    fn delete<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<bool>>;
}
