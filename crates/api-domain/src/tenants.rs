//! Entities (tenants): each one has its own Zitadel; its systems (API keys) and server certificates belong to it.

use crate::{BoxFuture, Micros, Result};

/// An organisation where the SGD (or another system) runs, with its own identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenant {
    pub id: String,
    /// Public 18-char `[a-z0-9]` identifier (console URLs).
    pub slug: String,
    pub name: String,
    /// OIDC issuer of the entity's Zitadel (no trailing slash), e.g. `https://auth.entidad.gob.pe`.
    pub issuer: String,
    /// `aud` values accepted for its users' tokens (client ids of its systems or its project id); never empty.
    pub audiences: Vec<String>,
    /// User metadata key (or plain claim) with the DNI.
    pub dni_claim: String,
    pub is_active: bool,
    /// Its `firma` stamps show «| Firma Digital» next to the entity's logo.
    pub logo_label: bool,
    pub created_at: Micros,
    pub updated_at: Micros,
}

impl Tenant {
    /// What the signer authenticator needs to validate this entity's tokens.
    pub fn signer_issuer(&self) -> SignerIssuer {
        SignerIssuer {
            issuer: self.issuer.clone(),
            audiences: self.audiences.clone(),
            dni_claim: self.dni_claim.clone(),
        }
    }
}

/// Identity provider a signer token must come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerIssuer {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub dni_claim: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTenant {
    pub slug: String,
    pub name: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub dni_claim: String,
}

/// Partial changes: `None` leaves the field untouched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantUpdate {
    pub name: Option<String>,
    pub issuer: Option<String>,
    pub audiences: Option<Vec<String>>,
    pub dni_claim: Option<String>,
    pub is_active: Option<bool>,
    pub logo_label: Option<bool>,
}

impl TenantUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Entities (implemented by `api-postgres`); a duplicate name is reported as Conflict.
pub trait TenantRepository: Send + Sync {
    fn insert(&self, tenant: NewTenant) -> BoxFuture<'_, Result<Tenant>>;
    /// By name.
    fn list(&self) -> BoxFuture<'_, Result<Vec<Tenant>>>;
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>>;
    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>>;
    fn update<'a>(
        &'a self,
        id: &'a str,
        update: &'a TenantUpdate,
    ) -> BoxFuture<'a, Result<Option<Tenant>>>;
    /// False if it didn't exist.
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>>;
}
