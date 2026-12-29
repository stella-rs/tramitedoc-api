//! Administration: admin token check, API key lifecycle, allowed domains and the audit log.

use api_domain::{
    Admin, AllowedDomain, ApiKey, ApiKeyUpdate, AuditEntry, AuditFilter, Micros, NewApiKey,
    NewAuditEvent,
};
use td_domain::{DomainError, Result};
use tracing::{info, warn};

use super::ServerUseCases;
use super::keys::{check_key_id, generate_key, generate_slug, hash_key, is_slug};

impl ServerUseCases {
    /// Verifies the administrator token (Zitadel JWT).
    pub async fn admin(&self, token: &str) -> Result<Admin> {
        self.admins.authenticate(token).await
    }

    /// Returns the plaintext key (shown only once) and its record.
    pub async fn create_key(
        &self,
        name: &str,
        check_domains: bool,
        require_signer: bool,
        expires_at: Option<Micros>,
        tenant: Option<&str>,
    ) -> Result<(String, ApiKey)> {
        let tenant_id = self.tenant_id_of(tenant).await?;
        let raw = generate_key(self.random.as_ref())?;
        let key = self
            .keys
            .insert(NewApiKey {
                name: name.to_string(),
                slug: generate_slug(self.random.as_ref())?,
                key_hash: hash_key(&raw),
                check_domains,
                require_signer,
                tenant_id,
                expires_at,
            })
            .await?;
        info!("API key creada: {name:?}");
        Ok((raw, key))
    }

    pub async fn list_keys(&self) -> Result<Vec<ApiKey>> {
        self.keys.list().await
    }

    async fn key_or_404(&self, id: &str) -> Result<ApiKey> {
        check_key_id(id)?;
        self.keys
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Key no encontrada"))
    }

    /// Key by UUID or by slug (console URLs `/system/<slug>`), with its domains.
    pub async fn get_key_by_ref(&self, reference: &str) -> Result<(ApiKey, Vec<AllowedDomain>)> {
        let reference = reference.trim();
        if !is_slug(reference) {
            return self.get_key(reference).await;
        }
        let key = self
            .keys
            .find_by_slug(reference)
            .await?
            .ok_or_else(|| DomainError::not_found("Key no encontrada"))?;
        let domains = self.keys.domains(&key.id).await?;
        Ok((key, domains))
    }

    pub async fn get_key(&self, id: &str) -> Result<(ApiKey, Vec<AllowedDomain>)> {
        let key = self.key_or_404(id).await?;
        let domains = self.keys.domains(id).await?;
        Ok((key, domains))
    }

    /// `update.tenant_id` may hold an entity UUID or slug; it is resolved to the id.
    pub async fn update_key(&self, id: &str, update: &ApiKeyUpdate) -> Result<ApiKey> {
        let key = self.key_or_404(id).await?;
        let mut resolved = update.clone();
        if let Some(Some(reference)) = &update.tenant_id {
            resolved.tenant_id = Some(self.tenant_id_of(Some(reference)).await?);
        }
        let update = &resolved;
        if !key.is_active {
            return Err(DomainError::conflict(
                "No se puede modificar una key revocada",
            ));
        }
        if update.is_empty() {
            return Err(DomainError::invalid("No hay campos para actualizar"));
        }
        self.keys.update(id, update).await?;
        info!("API key actualizada: {id} — {update:?}");
        self.key_or_404(id).await
    }

    pub async fn revoke_key(&self, id: &str) -> Result<()> {
        check_key_id(id)?;
        if !self.keys.revoke(id).await? {
            return Err(DomainError::not_found("Key no encontrada o ya revocada"));
        }
        info!("API key revocada: {id}");
        Ok(())
    }

    pub async fn add_domain(&self, id: &str, domain: &str) -> Result<String> {
        let key = self.key_or_404(id).await?;
        if !key.is_active {
            return Err(DomainError::conflict(
                "No se pueden agregar dominios a una key revocada",
            ));
        }
        if !key.check_domains {
            return Err(DomainError::conflict(
                "La key no tiene check_domains habilitado; actívalo antes de agregar dominios",
            ));
        }
        // Compared against the URL host, which is always lowercase.
        let domain = domain.trim().to_lowercase();
        if domain.is_empty() {
            return Err(DomainError::invalid("domain es requerido"));
        }
        if !self.keys.add_domain(id, &domain).await? {
            return Err(DomainError::conflict("Dominio ya registrado para esta key"));
        }
        Ok(domain)
    }

    pub async fn remove_domain(&self, id: &str, domain: &str) -> Result<()> {
        check_key_id(id)?;
        self.keys.remove_domain(id, &domain.to_lowercase()).await
    }

    /// One page of the audit.
    pub async fn audit_entries(
        &self,
        filter: &AuditFilter,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditEntry>> {
        if limit < 0 || offset < 0 {
            return Err(DomainError::invalid(
                "limit y offset no pueden ser negativos",
            ));
        }
        self.audit.list(filter, limit, offset).await
    }

    pub async fn audit_count(&self, filter: &AuditFilter) -> Result<i64> {
        self.audit.count(filter).await
    }

    /// Records something that isn't a signature; a failure to do so is only logged, like the signatures'.
    pub async fn audit_event(&self, event: NewAuditEvent) {
        if let Err(e) = self.audit.record_event(event).await {
            warn!("Error en audit log: {e}");
        }
    }
}
