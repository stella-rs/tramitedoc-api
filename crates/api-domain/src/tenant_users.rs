//! Active users of each entity's SGD (DNI and name), pushed by it: whose each stored certificate is.

use crate::{BoxFuture, Micros, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantUser {
    pub tenant_id: String,
    /// Unique within the entity.
    pub dni: String,
    pub full_name: String,
    /// Last time the name changed.
    pub updated_at: Micros,
}

/// A user as the SGD sends it (already validated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenantUser {
    pub dni: String,
    pub full_name: String,
}

/// Users per entity (implemented by `api-postgres`; deleted with the entity).
pub trait TenantUserRepository: Send + Sync {
    /// Upserts `users` and deletes the entity's unlisted ones, atomically; how many rows changed.
    fn replace<'a>(
        &'a self,
        tenant_id: &'a str,
        users: Vec<NewTenantUser>,
    ) -> BoxFuture<'a, Result<u64>>;
    /// The entity's users, by name.
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantUser>>>;
}
