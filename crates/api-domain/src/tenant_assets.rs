//! Entity-level assets: stamp logos inherited by its systems and sample PDFs for console test runs.

use crate::{BoxFuture, Micros, Result};

/// Metadata of an entity's logo (the PNG itself only via [`TenantLogoRepository::get`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLogo {
    pub tenant_id: String,
    /// One of [`LOGO_KINDS`](crate::LOGO_KINDS).
    pub kind: String,
    /// Hex SHA-256 of the PNG.
    pub sha256: String,
    pub width: i32,
    pub height: i32,
    pub size_bytes: i32,
    pub updated_at: Micros,
}

/// A validated PNG to store (replaces the entity's logo of that kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenantLogo {
    pub tenant_id: String,
    pub kind: String,
    pub png: Vec<u8>,
    pub sha256: String,
    pub width: i32,
    pub height: i32,
}

/// An entity logo's metadata and its PNG bytes.
pub type StoredTenantLogo = (TenantLogo, Vec<u8>);

/// Logos per entity (implemented by `api-postgres`; deleted with the entity).
pub trait TenantLogoRepository: Send + Sync {
    /// The entity's logos, in [`LOGO_KINDS`](crate::LOGO_KINDS) order.
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantLogo>>>;
    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTenantLogo>>>;
    /// Inserts or replaces (sets `updated_at`).
    fn upsert(&self, logo: NewTenantLogo) -> BoxFuture<'_, Result<TenantLogo>>;
    /// One PNG for every kind in [`LOGO_KINDS`](crate::LOGO_KINDS), all or none; `logo.kind` is ignored.
    fn upsert_all(&self, logo: NewTenantLogo) -> BoxFuture<'_, Result<Vec<TenantLogo>>>;
    /// Every logo of the entity; false if there was none.
    fn delete_all<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<bool>>;
    /// False if there was none.
    fn delete<'a>(&'a self, tenant_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>>;
}

/// Conflict message: a document type already has its sample PDF.
pub const DOC_TYPE_TAKEN: &str = "Ese tipo ya tiene un PDF de prueba";

/// A sample PDF of the entity (e.g. its SGD's templates), linked to the guide it is signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSample {
    pub id: String,
    pub tenant_id: String,
    /// Unique within the entity.
    pub name: String,
    pub description: String,
    pub filename: String,
    pub pages: i32,
    pub size_bytes: i32,
    /// Hex SHA-256 of the PDF.
    pub sha256: String,
    /// Signing profile applied by default in test runs.
    pub profile_id: Option<String>,
    /// Stamp style used when there is no profile.
    pub stamp_style: Option<String>,
    /// SGD document type this PDF previews (unique within the entity).
    pub doc_type_code: Option<String>,
    pub created_at: Micros,
    pub updated_at: Micros,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenantSample {
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub filename: String,
    pub pdf: Vec<u8>,
    pub pages: i32,
    pub sha256: String,
    pub profile_id: Option<String>,
    pub stamp_style: Option<String>,
    pub doc_type_code: Option<String>,
}

/// Partial changes: `None` leaves the field untouched, `Some(None)` clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantSampleUpdate {
    pub name: Option<String>,
    pub description: Option<String>,
    pub profile_id: Option<Option<String>>,
    pub stamp_style: Option<Option<String>>,
    pub doc_type_code: Option<Option<String>>,
}

impl TenantSampleUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A sample's metadata and its PDF bytes.
pub type StoredSample = (TenantSample, Vec<u8>);

/// Sample PDFs per entity (implemented by `api-postgres`); a duplicate name or document type is reported as Conflict.
pub trait TenantSampleRepository: Send + Sync {
    /// By name.
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantSample>>>;
    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredSample>>>;
    fn insert(&self, sample: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>>;
    /// Inserts it in place of the sample of its `doc_type_code`, if any (both or nothing).
    fn replace_for_type(&self, sample: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>>;
    fn update<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
        update: &'a TenantSampleUpdate,
    ) -> BoxFuture<'a, Result<Option<TenantSample>>>;
    /// False if it didn't exist.
    fn delete<'a>(&'a self, tenant_id: &'a str, id: &'a str) -> BoxFuture<'a, Result<bool>>;
}
