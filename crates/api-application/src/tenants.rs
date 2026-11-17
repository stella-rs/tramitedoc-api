//! Entities: each one registers its Zitadel (issuer, accepted audiences, DNI claim); keys and server certificates belong to one.

use api_domain::{ApiKey, NewTenant, SignerIssuer, Tenant, TenantUpdate};
use td_domain::{DomainError, Result};
use tracing::info;

use super::ServerUseCases;
use super::keys::{generate_slug, is_slug, is_uuid};

fn not_found() -> DomainError {
    DomainError::not_found("Entidad no encontrada")
}

/// `https://…` (or `http://localhost…` for development) without a trailing slash.
pub fn normalize_issuer(raw: &str) -> Result<String> {
    let issuer = raw.trim().trim_end_matches('/').to_string();
    let local = ["http://localhost", "http://127.0.0.1"]
        .iter()
        .any(|p| issuer.starts_with(p));
    let host = issuer.strip_prefix("https://").unwrap_or("");
    if !(local || (!host.is_empty() && !host.starts_with('/'))) {
        return Err(DomainError::invalid(
            "issuer debe ser una URL https:// (http solo para localhost)",
        ));
    }
    Ok(issuer)
}

/// Trimmed, deduplicated and non-empty: without an audience any app of that Zitadel could sign.
fn clean_audiences(raw: Vec<String>) -> Result<Vec<String>> {
    let mut out: Vec<String> = raw
        .into_iter()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err(DomainError::invalid(
            "audiences es requerido: client_id del sistema o project id en el Zitadel de la entidad",
        ));
    }
    Ok(out)
}

fn clean_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(DomainError::invalid("name es requerido"));
    }
    Ok(name.to_string())
}

fn clean_dni_claim(raw: &str) -> Result<String> {
    let claim = raw.trim();
    if claim.is_empty() {
        return Err(DomainError::invalid("dni_claim no puede estar vacío"));
    }
    Ok(claim.to_string())
}

impl ServerUseCases {
    pub async fn create_tenant(
        &self,
        name: &str,
        issuer: &str,
        audiences: Vec<String>,
        dni_claim: Option<&str>,
    ) -> Result<Tenant> {
        let tenant = self
            .tenants
            .insert(NewTenant {
                slug: generate_slug(self.random.as_ref())?,
                name: clean_name(name)?,
                issuer: normalize_issuer(issuer)?,
                audiences: clean_audiences(audiences)?,
                dni_claim: clean_dni_claim(dni_claim.unwrap_or("dni"))?,
            })
            .await?;
        info!("Entidad creada: {:?} ({})", tenant.name, tenant.issuer);
        Ok(tenant)
    }

    pub async fn list_tenants(&self) -> Result<Vec<Tenant>> {
        self.tenants.list().await
    }

    /// Entity by UUID or slug.
    pub async fn get_tenant(&self, reference: &str) -> Result<Tenant> {
        let reference = reference.trim();
        let found = if is_uuid(reference) {
            self.tenants.get(&reference.to_ascii_lowercase()).await?
        } else if is_slug(reference) {
            self.tenants.find_by_slug(reference).await?
        } else {
            None
        };
        found.ok_or_else(not_found)
    }

    pub async fn update_tenant(&self, reference: &str, mut update: TenantUpdate) -> Result<Tenant> {
        let tenant = self.get_tenant(reference).await?;
        if update.is_empty() {
            return Err(DomainError::invalid("No hay campos para actualizar"));
        }
        update.name = update.name.as_deref().map(clean_name).transpose()?;
        update.issuer = update.issuer.as_deref().map(normalize_issuer).transpose()?;
        update.audiences = update.audiences.map(clean_audiences).transpose()?;
        update.dni_claim = update
            .dni_claim
            .as_deref()
            .map(clean_dni_claim)
            .transpose()?;
        let updated = self
            .tenants
            .update(&tenant.id, &update)
            .await?
            .ok_or_else(not_found)?;
        info!("Entidad actualizada: {} — {update:?}", tenant.id);
        Ok(updated)
    }

    /// Only an entity without systems or certificates can be deleted (deactivate it otherwise).
    pub async fn delete_tenant(&self, reference: &str) -> Result<()> {
        let tenant = self.get_tenant(reference).await?;
        let id = Some(tenant.id.clone());
        let keys = self
            .keys
            .list()
            .await?
            .into_iter()
            .filter(|k| k.tenant_id == id)
            .count();
        let certs = self
            .certificates
            .list()
            .await?
            .into_iter()
            .filter(|c| c.tenant_id == id)
            .count();
        if keys + certs > 0 {
            return Err(DomainError::conflict(format!(
                "La entidad tiene {keys} sistema(s) y {certs} certificado(s); muévelos o desactiva la entidad"
            )));
        }
        if !self.tenants.delete(&tenant.id).await? {
            return Err(not_found());
        }
        info!("Entidad eliminada: {}", tenant.id);
        Ok(())
    }

    /// Resolves an optional entity reference (UUID or slug) to its id; the entity must exist.
    pub(crate) async fn tenant_id_of(&self, reference: Option<&str>) -> Result<Option<String>> {
        match reference.map(str::trim).filter(|r| !r.is_empty()) {
            Some(r) => Ok(Some(self.get_tenant(r).await?.id)),
            None => Ok(None),
        }
    }

    /// Identity provider for `key`'s users: its entity's Zitadel, or `None` (global) for a legacy key.
    pub(crate) async fn signer_issuer_for(&self, key: &ApiKey) -> Result<Option<SignerIssuer>> {
        let Some(id) = &key.tenant_id else {
            return Ok(None);
        };
        let tenant = self.tenants.get(id).await?.ok_or_else(|| {
            DomainError::internal(format!(
                "la key {} apunta a una entidad inexistente",
                key.id
            ))
        })?;
        if !tenant.is_active {
            return Err(DomainError::forbidden(format!(
                "La entidad {:?} está desactivada",
                tenant.name
            )));
        }
        Ok(Some(tenant.signer_issuer()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_rules() {
        assert_eq!(
            normalize_issuer(" https://auth.gra.gob.pe/ ").unwrap(),
            "https://auth.gra.gob.pe"
        );
        assert_eq!(
            normalize_issuer("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        for bad in [
            "",
            "auth.gra.gob.pe",
            "http://auth.gra.gob.pe",
            "https://",
            "ftp://x",
        ] {
            assert!(normalize_issuer(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn audiences_required() {
        assert_eq!(
            clean_audiences(vec![" b ".into(), "a".into(), "b".into(), "".into()]).unwrap(),
            ["a", "b"]
        );
        assert!(clean_audiences(vec![" ".into()]).is_err());
    }
}
