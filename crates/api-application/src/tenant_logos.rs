//! Per-entity logos: same rules as the system ones; a system without a logo of a kind inherits its entity's.

use api_domain::{NewTenantLogo, Tenant, TenantLogo};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::ServerUseCases;
use super::keys::hex;
use super::logo_trim::trim_png;
use super::logos::{check_logo_kind, not_found, validate_logo_png};

impl ServerUseCases {
    pub async fn list_tenant_logos(&self, tenant_ref: &str) -> Result<Vec<TenantLogo>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.tenant_logos.list(&tenant.id).await
    }

    /// Metadata and PNG; NotFound when the entity has none of that kind.
    pub async fn get_tenant_logo(
        &self,
        tenant_ref: &str,
        kind: &str,
    ) -> Result<(TenantLogo, Vec<u8>)> {
        let kind = check_logo_kind(kind)?;
        let tenant = self.get_tenant(tenant_ref).await?;
        self.tenant_logos
            .get(&tenant.id, kind)
            .await?
            .ok_or_else(not_found)
    }

    /// The institution's logo: one PNG, without its transparent margin, for every stamp kind.
    pub async fn put_institution_logo(
        &self,
        tenant_ref: &str,
        png: Vec<u8>,
    ) -> Result<Vec<TenantLogo>> {
        let tenant = self.logo_tenant(tenant_ref).await?;
        let (mut width, mut height) = validate_logo_png(&png)?;
        let mut png = png;
        // A trimmed file that doesn't fit the limits is not worth it: the original does.
        if let Some(trimmed) = trim_png(&png)
            && let Ok(size) = validate_logo_png(&trimmed)
        {
            (width, height) = size;
            png = trimmed;
        }
        let logos = self
            .tenant_logos
            .upsert_all(NewTenantLogo {
                tenant_id: tenant.id.clone(),
                kind: String::new(),
                sha256: hex(&Sha256::digest(&png)),
                width: width as i32,
                height: height as i32,
                png,
            })
            .await?;
        info!(
            "Logo de la institución guardado para la entidad {}",
            tenant.id
        );
        Ok(logos)
    }

    pub async fn delete_institution_logo(&self, tenant_ref: &str) -> Result<()> {
        let tenant = self.get_tenant(tenant_ref).await?;
        if !self.tenant_logos.delete_all(&tenant.id).await? {
            return Err(not_found());
        }
        info!("Logos eliminados de la entidad {}", tenant.id);
        Ok(())
    }

    /// The entity, if it can be given logos.
    async fn logo_tenant(&self, tenant_ref: &str) -> Result<Tenant> {
        let tenant = self.get_tenant(tenant_ref).await?;
        if !tenant.is_active {
            return Err(DomainError::conflict(
                "No se pueden asignar logos a una entidad desactivada",
            ));
        }
        Ok(tenant)
    }

    /// Validates and stores (or replaces) the entity's logo of `kind`.
    pub async fn put_tenant_logo(
        &self,
        tenant_ref: &str,
        kind: &str,
        png: Vec<u8>,
    ) -> Result<TenantLogo> {
        let kind = check_logo_kind(kind)?;
        let tenant = self.logo_tenant(tenant_ref).await?;
        let (width, height) = validate_logo_png(&png)?;
        let logo = self
            .tenant_logos
            .upsert(NewTenantLogo {
                tenant_id: tenant.id.clone(),
                kind: kind.into(),
                sha256: hex(&Sha256::digest(&png)),
                width: width as i32,
                height: height as i32,
                png,
            })
            .await?;
        info!("Logo {kind} guardado para la entidad {}", tenant.id);
        Ok(logo)
    }

    pub async fn delete_tenant_logo(&self, tenant_ref: &str, kind: &str) -> Result<()> {
        let kind = check_logo_kind(kind)?;
        let tenant = self.get_tenant(tenant_ref).await?;
        if !self.tenant_logos.delete(&tenant.id, kind).await? {
            return Err(not_found());
        }
        info!("Logo {kind} eliminado de la entidad {}", tenant.id);
        Ok(())
    }
}
