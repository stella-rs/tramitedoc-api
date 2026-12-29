//! Per-entity sample PDFs (its SGD's templates) for console test runs, each linked to a profile or stamp style.

use api_domain::{NewTenantSample, Tenant, TenantSample, TenantSampleUpdate};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::{info, warn};

use super::ServerUseCases;
use super::keys::{hex, is_uuid};
use super::profiles::{check_profile_id, check_stamp_style};
use super::test_sign::LinkedGuide;

/// Largest sample PDF accepted (bytes).
pub const MAX_SAMPLE_BYTES: usize = 10 * 1024 * 1024;

pub(crate) fn sample_not_found() -> DomainError {
    DomainError::not_found("Plantilla de prueba no encontrada")
}

/// A sample PDF an admin uploads.
#[derive(Debug, Clone, Default)]
pub struct NewSample {
    pub name: String,
    pub description: String,
    pub pdf: Vec<u8>,
    /// Absent: `<name>.pdf`.
    pub filename: Option<String>,
    pub profile_id: Option<String>,
    pub stamp_style: Option<String>,
    /// SGD document type this PDF previews (must be in the catalog, one sample per type).
    pub doc_type_code: Option<String>,
}

/// A parseable PDF within [`MAX_SAMPLE_BYTES`]; returns its page count.
pub fn validate_sample_pdf(pdf: &[u8]) -> Result<usize> {
    check_pdf(pdf, MAX_SAMPLE_BYTES, "La plantilla")
}

/// A parseable PDF of at least one page within `max` bytes; `noun` starts the messages.
pub(crate) fn check_pdf(pdf: &[u8], max: usize, noun: &str) -> Result<usize> {
    if !pdf.starts_with(b"%PDF") {
        return Err(DomainError::invalid(format!("{noun} debe ser un PDF")));
    }
    if pdf.len() > max {
        return Err(DomainError::invalid(format!(
            "{noun} pesa {} MB; el máximo es {} MB",
            pdf.len().div_ceil(1024 * 1024),
            max / (1024 * 1024)
        )));
    }
    let doc = td_pades::PdfDocument::parse(pdf)
        .map_err(|e| DomainError::invalid(format!("PDF ilegible: {e}")))?;
    match doc.page_count() {
        0 => Err(DomainError::invalid("El PDF no tiene páginas")),
        n => Ok(n),
    }
}

fn clean_name(raw: &str) -> Result<String> {
    match raw.trim() {
        "" => Err(DomainError::invalid("name es requerido")),
        name => Ok(name.to_string()),
    }
}

/// Trimmed, non-empty and ending in `.pdf`.
pub(crate) fn clean_filename(raw: Option<&str>, name: &str) -> String {
    let base = raw.map(str::trim).filter(|f| !f.is_empty()).unwrap_or(name);
    if base.to_ascii_lowercase().ends_with(".pdf") {
        base.to_string()
    } else {
        format!("{base}.pdf")
    }
}

/// `None`/empty clears it; otherwise one of the stamp styles.
pub(crate) fn clean_style(raw: Option<&str>) -> Result<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => check_stamp_style(s).map(Some),
        None => Ok(None),
    }
}

impl ServerUseCases {
    /// Profile an entity's sample may reference: global, or owned by one of the entity's systems (else 422).
    pub(crate) async fn tenant_profile(&self, tenant_id: &str, raw: &str) -> Result<String> {
        let id = raw.trim().to_ascii_lowercase();
        check_profile_id(&id)?;
        let profile = self
            .profiles
            .get(&id)
            .await?
            .ok_or_else(|| DomainError::invalid("El perfil de firma no existe"))?;
        let Some(owner) = &profile.api_key_id else {
            return Ok(id);
        };
        let owner_tenant = self.keys.get(owner).await?.and_then(|k| k.tenant_id);
        if owner_tenant.as_deref() != Some(tenant_id) {
            return Err(DomainError::invalid(
                "El perfil de firma no es global ni de un sistema de la entidad",
            ));
        }
        Ok(id)
    }

    pub(crate) async fn clean_profile(
        &self,
        tenant: &Tenant,
        raw: Option<&str>,
    ) -> Result<Option<String>> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => self.tenant_profile(&tenant.id, p).await.map(Some),
            None => Ok(None),
        }
    }

    /// The entity's samples, by name.
    pub async fn list_samples(&self, tenant_ref: &str) -> Result<Vec<TenantSample>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.samples.list(&tenant.id).await
    }

    /// Metadata and PDF of one of the entity's samples.
    pub async fn get_sample(&self, tenant_ref: &str, id: &str) -> Result<(TenantSample, Vec<u8>)> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.sample_of(&tenant.id, id).await
    }

    pub(crate) async fn sample_of(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<(TenantSample, Vec<u8>)> {
        let id = id.trim().to_ascii_lowercase();
        if !is_uuid(&id) {
            return Err(sample_not_found());
        }
        self.samples
            .get(tenant_id, &id)
            .await?
            .ok_or_else(sample_not_found)
    }

    pub async fn create_sample(&self, tenant_ref: &str, new: NewSample) -> Result<TenantSample> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let name = clean_name(&new.name)?;
        let pages = validate_sample_pdf(&new.pdf)?;
        let sample = self
            .samples
            .insert(NewTenantSample {
                tenant_id: tenant.id.clone(),
                filename: clean_filename(new.filename.as_deref(), &name),
                name,
                description: new.description.trim().to_string(),
                sha256: hex(&Sha256::digest(&new.pdf)),
                pages: pages as i32,
                pdf: new.pdf,
                profile_id: self
                    .clean_profile(&tenant, new.profile_id.as_deref())
                    .await?,
                stamp_style: clean_style(new.stamp_style.as_deref())?,
                doc_type_code: self
                    .clean_doc_type(&tenant.id, new.doc_type_code.as_deref(), "")
                    .await?,
            })
            .await?;
        info!(
            "Plantilla de prueba {:?} creada en la entidad {}",
            sample.name, tenant.id
        );
        Ok(sample)
    }

    /// `profile_id`/`stamp_style`/`doc_type_code` = `Some(None)` clears them.
    pub async fn update_sample(
        &self,
        tenant_ref: &str,
        id: &str,
        mut update: TenantSampleUpdate,
    ) -> Result<TenantSample> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let (current, _) = self.sample_of(&tenant.id, id).await?;
        if update.is_empty() {
            return Err(DomainError::invalid("No hay campos para actualizar"));
        }
        update.name = update.name.as_deref().map(clean_name).transpose()?;
        update.description = update.description.map(|d| d.trim().to_string());
        if let Some(p) = &update.profile_id {
            update.profile_id = Some(self.clean_profile(&tenant, p.as_deref()).await?);
        }
        if let Some(s) = &update.stamp_style {
            update.stamp_style = Some(clean_style(s.as_deref())?);
        }
        if let Some(c) = &update.doc_type_code {
            update.doc_type_code = Some(
                self.clean_doc_type(&tenant.id, c.as_deref(), &current.id)
                    .await?,
            );
        }
        let sample = self
            .samples
            .update(&tenant.id, &current.id, &update)
            .await?
            .ok_or_else(sample_not_found)?;
        info!("Plantilla de prueba actualizada: {}", sample.id);
        Ok(sample)
    }

    pub async fn delete_sample(&self, tenant_ref: &str, id: &str) -> Result<()> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let (current, _) = self.sample_of(&tenant.id, id).await?;
        if !self.samples.delete(&tenant.id, &current.id).await? {
            return Err(sample_not_found());
        }
        info!("Plantilla de prueba eliminada: {}", current.id);
        Ok(())
    }

    /// A linked guide's profile, if it is still usable by its entity (a deleted or moved one is skipped).
    pub(crate) async fn linked_profile(
        &self,
        guide: &LinkedGuide,
    ) -> Result<Option<api_domain::SigningProfile>> {
        let Some(pid) = &guide.profile_id else {
            return Ok(None);
        };
        match self.tenant_profile(&guide.tenant_id, pid).await {
            Ok(id) => Ok(self.profiles.get(&id).await?),
            Err(DomainError::InvalidParams(e)) => {
                warn!(
                    "Perfil {pid} de la guía omitido (entidad {}): {e}",
                    guide.tenant_id
                );
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}
