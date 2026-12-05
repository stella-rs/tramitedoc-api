//! SGD-facing template use cases (system key): catalog push, pull, bootstrap import and preview.

use api_domain::{ApiKey, NewTenantTemplate, StoredTemplate, TenantTemplate};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::validation::{clean_catalog, clean_docx_filename, validate_docx};
use super::{
    CatalogSync, SgdTemplateInfo, SgdTypeInput, TEMPLATE_EXISTS, TYPE_NOT_IN_CATALOG,
    sample_of_type, template_not_found,
};
use crate::ServerUseCases;
use crate::console_sign::ConsoleRun;
use crate::keys::hex;
use crate::test_sign::{LogoOwner, TestInput, TestLayout};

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
        let samples = self.samples.list(&tenant.id).await?;
        let mut out = Vec::new();
        for t in self.sgd_templates.list_templates(&tenant.id).await? {
            let Some(doc) = catalog.iter().find(|d| d.code == t.doc_type_code) else {
                continue;
            };
            let sample = sample_of_type(&samples, &t.doc_type_code);
            out.push(SgdTemplateInfo {
                name: doc.name.clone(),
                guide: self.type_guide(sample).await?,
                has_sample: sample.is_some(),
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

    /// Bootstrap: the SGD's own template, only for a catalog type tramitedoc has none for yet.
    pub async fn sgd_import_template(
        &self,
        key: &ApiKey,
        code: &str,
        docx: Vec<u8>,
        filename: Option<String>,
    ) -> Result<TenantTemplate> {
        let tenant = self.sgd_tenant(key).await?;
        let doc = self
            .catalog_type(&tenant.id, code)
            .await?
            .ok_or_else(|| DomainError::not_found(TYPE_NOT_IN_CATALOG))?;
        validate_docx(&docx)?;
        let template = self
            .sgd_templates
            .insert_template(NewTenantTemplate {
                tenant_id: tenant.id.clone(),
                filename: clean_docx_filename(filename.as_deref(), &doc.code)?,
                doc_type_code: doc.code,
                sha256: hex(&Sha256::digest(&docx)),
                docx,
                source: "sgd".into(),
            })
            .await?
            .ok_or_else(|| DomainError::conflict(TEMPLATE_EXISTS))?;
        info!(
            "Plantilla {:?} importada del SGD por el sistema {} (entidad {})",
            template.doc_type_code, key.id, tenant.id
        );
        Ok(template)
    }

    /// Test-signs the type's sample with the entity's newest test certificate (else `builtin`) and the
    /// system/entity logos; no audit.
    pub async fn sgd_preview(
        &self,
        key: &ApiKey,
        code: &str,
        builtin: (&[u8], &str),
    ) -> Result<ConsoleRun> {
        let tenant = self.sgd_tenant(key).await?;
        let (sample, pdf, guide) = self.preview_input(&tenant.id, code).await?;
        let certificate = self
            .test_certificate_in(Some(&tenant.id), None, builtin)
            .await?;
        let run = self
            .test_sign(
                guide.profile.as_ref(),
                TestInput {
                    pdf: &pdf,
                    filename: &sample.filename,
                    pfx: &certificate.pfx,
                    pfx_password: &certificate.password,
                    logos: LogoOwner::Key(key),
                    logo_png: None,
                    stamp_style: &guide.stamp_style,
                    layout: TestLayout::default(),
                },
            )
            .await;
        Ok(ConsoleRun {
            filename: sample.filename,
            run,
            certificate,
        })
    }
}
