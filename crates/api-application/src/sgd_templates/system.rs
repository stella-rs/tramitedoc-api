//! SGD-facing template use cases (system key): catalog push, pull, bootstrap import and preview.

use api_domain::{ApiKey, NewTenantTemplate, StoredTemplate, TenantTemplate};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::validation::{clean_catalog, clean_docx_filename, validate_docx};
use super::{
    CatalogSync, SgdTemplateInfo, SgdTypeInput, TEMPLATE_CHANGED, TEMPLATE_EXISTS,
    TYPE_NOT_IN_CATALOG, sample_of_type, template_not_found,
};
use crate::ServerUseCases;
use crate::console_sign::ConsoleRun;
use crate::keys::hex;
use crate::test_sign::{LogoOwner, TestInput};

impl ServerUseCases {
    /// Replaces the key's entity catalog (upsert listed, delete unlisted).
    pub async fn sgd_replace_catalog(
        &self,
        key: &ApiKey,
        types: Vec<SgdTypeInput>,
    ) -> Result<CatalogSync> {
        let tenant = self.sgd_tenant(key).await?;
        let types = clean_catalog(types)?;
        let saved = self
            .sgd_templates
            .replace_catalog(&tenant.id, types)
            .await?;
        let templates: Vec<TenantTemplate> = self
            .sgd_templates
            .list_templates(&tenant.id)
            .await?
            .into_iter()
            .filter(|t| saved.iter().any(|d| d.code == t.doc_type_code))
            .collect();
        let import = saved
            .iter()
            .filter(|d| {
                d.sgd_template_sha256.is_some()
                    && !templates.iter().any(|t| t.doc_type_code == d.code)
            })
            .map(|d| d.code.clone())
            .collect();
        info!(
            "Catálogo del SGD reemplazado por el sistema {} (entidad {}, {} tipos)",
            key.id,
            tenant.id,
            saved.len()
        );
        Ok(CatalogSync { templates, import })
    }

    /// Templates of the entity's catalog types, with their guide.
    pub async fn sgd_template_list(&self, key: &ApiKey) -> Result<Vec<SgdTemplateInfo>> {
        let tenant = self.sgd_tenant(key).await?;
        let catalog = self.sgd_templates.catalog(&tenant.id).await?;
        let guides = self.type_guides(&tenant.id).await?;
        let samples = self.samples.list(&tenant.id).await?;
        let mut out = Vec::new();
        for t in self.sgd_templates.list_templates(&tenant.id).await? {
            let Some(doc) = catalog.iter().find(|d| d.code == t.doc_type_code) else {
                continue;
            };
            out.push(SgdTemplateInfo {
                name: doc.name.clone(),
                guide: guides.of(&doc.code),
                has_sample: self.converter.enabled()
                    || sample_of_type(&samples, &t.doc_type_code).is_some(),
                template: t,
            });
        }
        Ok(out)
    }

    /// One template of the key's entity (metadata and DOCX).
    pub async fn sgd_template(&self, key: &ApiKey, code: &str) -> Result<StoredTemplate> {
        let tenant = self.sgd_tenant(key).await?;
        self.sgd_templates
            .get_template(&tenant.id, code.trim())
            .await?
            .ok_or_else(template_not_found)
    }

    /// Bootstrap (`base_sha256` absent): the SGD's own template, only for a catalog type tramitedoc has
    /// none for yet. Update (`base_sha256` = the SHA-256 the SGD downloaded): replaces tramitedoc's
    /// template only if it is still that version. Returns the template and whether it was created.
    pub async fn sgd_import_template(
        &self,
        key: &ApiKey,
        code: &str,
        docx: Vec<u8>,
        filename: Option<String>,
        base_sha256: Option<String>,
    ) -> Result<(TenantTemplate, bool)> {
        let tenant = self.sgd_tenant(key).await?;
        let doc = self
            .catalog_type(&tenant.id, code)
            .await?
            .ok_or_else(|| DomainError::not_found(TYPE_NOT_IN_CATALOG))?;
        validate_docx(&docx)?;
        let base = base_sha256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(b) = &base
            && !(b.len() == 64 && b.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(DomainError::invalid(
                "base_sha256 debe ser el SHA-256 (64 caracteres hex) de la plantilla descargada",
            ));
        }
        let new = NewTenantTemplate {
            tenant_id: tenant.id.clone(),
            filename: clean_docx_filename(filename.as_deref(), &doc.code)?,
            doc_type_code: doc.code,
            sha256: hex(&Sha256::digest(&docx)),
            docx,
            source: "sgd".into(),
        };
        let (template, created) = match base {
            None => (
                self.sgd_templates
                    .insert_template(new)
                    .await?
                    .ok_or_else(|| DomainError::conflict(TEMPLATE_EXISTS))?,
                true,
            ),
            Some(b) => (
                self.sgd_templates
                    .replace_template(new, b)
                    .await?
                    .ok_or_else(|| DomainError::conflict(TEMPLATE_CHANGED))?,
                false,
            ),
        };
        info!(
            "Plantilla {:?} {} del SGD por el sistema {} (entidad {})",
            template.doc_type_code,
            if created { "importada" } else { "actualizada" },
            key.id,
            tenant.id
        );
        Ok((template, created))
    }

    /// Test-signs the type's PDF with the entity's newest test certificate without a key (nobody is there to
    /// type it; else `builtin`) and the system/entity logos; no audit.
    pub async fn sgd_preview(
        &self,
        key: &ApiKey,
        code: &str,
        builtin: (&[u8], &str),
    ) -> Result<ConsoleRun> {
        let tenant = self.sgd_tenant(key).await?;
        let (doc, guide) = self.preview_input(key, code).await?;
        let open = self
            .tenant_test_certificates(&tenant.id)
            .await?
            .into_iter()
            .find(|c| !c.has_key);
        let certificate = match &open {
            Some(c) => {
                self.test_certificate_in(Some(&tenant.id), Some(&c.id), None, builtin)
                    .await?
            }
            None => self.test_certificate_in(None, None, None, builtin).await?,
        };
        let run = self
            .test_sign(
                guide.profile.as_ref(),
                TestInput {
                    pdf: &doc.pdf,
                    filename: &doc.filename,
                    pfx: &certificate.pfx,
                    pfx_password: &certificate.password,
                    logos: LogoOwner::Key(key),
                    logo_png: None,
                    stamp_style: &guide.stamp_style,
                    layout: guide.layout,
                },
            )
            .await;
        Ok(ConsoleRun {
            filename: doc.filename,
            run,
            certificate,
        })
    }
}
