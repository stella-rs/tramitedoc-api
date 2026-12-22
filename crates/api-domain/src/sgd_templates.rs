//! SGD document templates: the catalog each entity's SGD pushes and the DOCX templates tramitedoc keeps for it.

use crate::{BoxFuture, Micros, Result};

/// Template sources ("console": uploaded by an admin; "sgd": bootstrap import from the SGD).
pub const TEMPLATE_SOURCES: [&str; 2] = ["console", "sgd"];

/// A document type of an entity's SGD catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgdDocumentType {
    pub tenant_id: String,
    /// Unique within the entity.
    pub code: String,
    pub name: String,
    pub group_code: String,
    pub active: bool,
    /// Hex SHA-256 of the template the SGD has (`None`: it has none).
    pub sgd_template_sha256: Option<String>,
    pub updated_at: Micros,
}

/// A catalog entry as the SGD sends it (already validated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSgdDocumentType {
    pub code: String,
    pub name: String,
    pub group_code: String,
    pub active: bool,
    pub sgd_template_sha256: Option<String>,
}

/// Metadata of an entity's DOCX template (the bytes only via [`SgdTemplateRepository::get_template`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantTemplate {
    pub tenant_id: String,
    pub doc_type_code: String,
    pub filename: String,
    /// Hex SHA-256 of the DOCX.
    pub sha256: String,
    pub size_bytes: i32,
    /// One of [`TEMPLATE_SOURCES`].
    pub source: String,
    pub updated_at: Micros,
}

/// A validated DOCX to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenantTemplate {
    pub tenant_id: String,
    pub doc_type_code: String,
    pub filename: String,
    pub docx: Vec<u8>,
    pub sha256: String,
    pub source: String,
}

/// A template's metadata and its DOCX bytes.
pub type StoredTemplate = (TenantTemplate, Vec<u8>);

/// Catalog and templates per entity (implemented by `api-postgres`; deleted with the entity).
pub trait SgdTemplateRepository: Send + Sync {
    /// Upserts `types` and deletes the entity's unlisted ones, atomically (sets `updated_at`); by code.
    fn replace_catalog<'a>(
        &'a self,
        tenant_id: &'a str,
        types: Vec<NewSgdDocumentType>,
    ) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>>;
    /// The entity's catalog, by code.
    fn catalog<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>>;
    fn get_type<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<SgdDocumentType>>>;
    /// The entity's templates (catalog or not), by code.
    fn list_templates<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TenantTemplate>>>;
    fn get_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTemplate>>>;
    /// Inserts or replaces (sets `updated_at`).
    fn upsert_template(&self, t: NewTenantTemplate) -> BoxFuture<'_, Result<TenantTemplate>>;
    /// Inserts only if the type has none yet: `None` when one already exists.
    fn insert_template(
        &self,
        t: NewTenantTemplate,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>>;
    /// Replaces the type's template only while its stored SHA-256 is `expected_sha256` (`None`: it
    /// changed or there is none).
    fn replace_template(
        &self,
        t: NewTenantTemplate,
        expected_sha256: String,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>>;
    /// False if there was none.
    fn delete_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<bool>>;
}
