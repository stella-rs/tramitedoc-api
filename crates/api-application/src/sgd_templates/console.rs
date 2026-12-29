//! Console (admin) template use cases: the entity's document types, template upload, download and delete.

use api_domain::{NewTenantTemplate, StoredTemplate, TenantTemplate};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::validation::{clean_docx_filename, validate_docx};
use super::{
    DocumentTypeView, DocumentTypes, TYPE_NOT_IN_CATALOG, in_sync, sample_of_type,
    template_not_found,
};
use crate::ServerUseCases;
use crate::keys::hex;

impl ServerUseCases {
    /// The entity's catalog with each type's template and guide, plus orphan templates.
    pub async fn tenant_document_types(&self, tenant_ref: &str) -> Result<DocumentTypes> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let catalog = self.sgd_templates.catalog(&tenant.id).await?;
        let mut templates = self.sgd_templates.list_templates(&tenant.id).await?;
        let guides = self.type_guides(&tenant.id).await?;
        let samples = self.samples.list(&tenant.id).await?;
        let catalog_updated_at = catalog.iter().map(|d| d.updated_at).max();
        let mut types = Vec::with_capacity(catalog.len());
        for doc in catalog {
            let template = templates
                .iter()
                .position(|t| t.doc_type_code == doc.code)
                .map(|i| templates.remove(i));
            types.push(DocumentTypeView {
                in_sync: in_sync(&doc, template.as_ref()),
                guide: guides.of(&doc.code),
                pdf: sample_of_type(&samples, &doc.code).cloned(),
                doc_type: doc,
                template,
            });
        }
        Ok(DocumentTypes {
            types,
            orphans: templates,
            catalog_updated_at,
        })
    }

    /// Admin upload (replaces any template of that type, including an SGD import).
    pub async fn put_tenant_template(
        &self,
        tenant_ref: &str,
        code: &str,
        docx: Vec<u8>,
        filename: Option<String>,
    ) -> Result<TenantTemplate> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let doc = self
            .catalog_type(&tenant.id, code)
            .await?
            .ok_or_else(|| DomainError::not_found(TYPE_NOT_IN_CATALOG))?;
        validate_docx(&docx)?;
        let template = self
            .sgd_templates
            .upsert_template(NewTenantTemplate {
                tenant_id: tenant.id.clone(),
                filename: clean_docx_filename(filename.as_deref(), &doc.code)?,
                doc_type_code: doc.code,
                sha256: hex(&Sha256::digest(&docx)),
                docx,
                source: "console".into(),
            })
            .await?;
        info!(
            "Plantilla {:?} guardada desde la consola (entidad {})",
            template.doc_type_code, tenant.id
        );
        Ok(template)
    }

    pub async fn tenant_template(&self, tenant_ref: &str, code: &str) -> Result<StoredTemplate> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.sgd_templates
            .get_template(&tenant.id, code.trim())
            .await?
            .ok_or_else(template_not_found)
    }

    /// Also for orphans (types the SGD no longer has).
    pub async fn delete_tenant_template(&self, tenant_ref: &str, code: &str) -> Result<()> {
        let tenant = self.get_tenant(tenant_ref).await?;
        if !self
            .sgd_templates
            .delete_template(&tenant.id, code.trim())
            .await?
        {
            return Err(template_not_found());
        }
        info!(
            "Plantilla {:?} eliminada (entidad {})",
            code.trim(),
            tenant.id
        );
        Ok(())
    }
}
