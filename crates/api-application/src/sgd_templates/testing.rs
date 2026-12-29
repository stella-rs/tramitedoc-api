//! Test signatures of a document type: the PDF an admin uploaded for it, else the one generated from its DOCX.

use api_domain::{ApiKey, NewTenantSample, TenantSample};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::{TYPE_NOT_IN_CATALOG, sample_of_type, template_not_found};
use crate::ServerUseCases;
use crate::console_sign::MAX_CONSOLE_PDF_BYTES;
use crate::keys::hex;
use crate::samples::{check_pdf, clean_filename, validate_sample_pdf};
use crate::test_sign::{LinkedGuide, TestGuide};

/// A type's PDF, ready to be test-signed.
#[derive(Debug, Clone)]
pub struct TypePdf {
    pub doc_type_code: String,
    /// The DOCX version it was generated from; `None`: uploaded by an admin.
    pub docx_sha256: Option<String>,
    pub filename: String,
    pub pages: usize,
    pub pdf: Vec<u8>,
}

/// "Oficio.docx" → "Oficio.pdf"
fn pdf_filename(docx: &str) -> String {
    let base = match docx.len().checked_sub(5) {
        Some(n) if docx.is_char_boundary(n) && docx[n..].eq_ignore_ascii_case(".docx") => {
            &docx[..n]
        }
        _ => docx,
    };
    format!("{base}.pdf")
}

impl ServerUseCases {
    /// The type's uploaded PDF; without one, that of its current template (converted once and stored).
    pub async fn template_pdf(&self, tenant_ref: &str, code: &str) -> Result<TypePdf> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.type_pdf(&tenant.id, code).await
    }

    pub(super) async fn type_pdf(&self, tenant_id: &str, code: &str) -> Result<TypePdf> {
        let code = code.trim();
        let samples = self.samples.list(tenant_id).await?;
        if let Some(s) = sample_of_type(&samples, code)
            && let Some((sample, pdf)) = self.samples.get(tenant_id, &s.id).await?
        {
            return Ok(TypePdf {
                doc_type_code: code.to_string(),
                docx_sha256: None,
                filename: sample.filename,
                pages: sample.pages as usize,
                pdf,
            });
        }
        let (template, docx) = self
            .sgd_templates
            .get_template(tenant_id, code)
            .await?
            .ok_or_else(template_not_found)?;
        let (code, sha) = (&template.doc_type_code, &template.sha256);
        let stored = self.type_tests.template_pdf(tenant_id, code, sha).await?;
        let fresh = stored.is_none();
        let pdf = match stored {
            Some(pdf) => pdf,
            None => self.converter.docx_to_pdf(docx).await?,
        };
        let pages = check_pdf(&pdf, MAX_CONSOLE_PDF_BYTES, "El PDF de la plantilla")
            .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?;
        if fresh {
            self.type_tests
                .save_template_pdf(tenant_id, code, sha, &pdf)
                .await?;
            info!("PDF de la plantilla {code:?} generado (entidad {tenant_id}, {pages} páginas)");
        }
        Ok(TypePdf {
            filename: pdf_filename(&template.filename),
            doc_type_code: template.doc_type_code,
            docx_sha256: Some(template.sha256),
            pages,
            pdf,
        })
    }

    /// The type's PDF and guide for a system of the entity (NotFound for a key without entity).
    pub async fn type_test_for_key(
        &self,
        key: &ApiKey,
        code: &str,
    ) -> Result<(TypePdf, LinkedGuide)> {
        let tenant = key.tenant_id.as_deref().ok_or_else(template_not_found)?;
        let pdf = self.type_pdf(tenant, code).await?;
        let guide = self.type_guides(tenant).await?.of(&pdf.doc_type_code);
        let linked = LinkedGuide {
            tenant_id: tenant.to_string(),
            profile_id: None,
            stamp_style: guide.map(|g| g.stamp_style),
            doc_type_code: Some(pdf.doc_type_code.clone()),
        };
        Ok((pdf, linked))
    }

    /// What the SGD previews: the type's PDF, its stamp and where that stamp goes.
    pub(crate) async fn preview_input(
        &self,
        key: &ApiKey,
        code: &str,
    ) -> Result<(TypePdf, TestGuide)> {
        let (pdf, linked) = self.type_test_for_key(key, code).await?;
        let guide = self.test_guide(key, None, None, Some(&linked)).await?;
        Ok((pdf, guide))
    }

    /// Uploads or replaces the PDF the type is test-signed with (its template with the guides drawn, usually).
    pub async fn put_type_pdf(
        &self,
        tenant_ref: &str,
        code: &str,
        pdf: Vec<u8>,
        filename: Option<&str>,
    ) -> Result<TenantSample> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let doc = self
            .catalog_type(&tenant.id, code)
            .await?
            .ok_or_else(|| DomainError::not_found(TYPE_NOT_IN_CATALOG))?;
        let pages = validate_sample_pdf(&pdf)?;
        let sample = self
            .samples
            .replace_for_type(NewTenantSample {
                name: format!("{} ({})", doc.name, doc.code),
                description: String::new(),
                filename: clean_filename(filename, &doc.name),
                pages: pages as i32,
                sha256: hex(&Sha256::digest(&pdf)),
                pdf,
                profile_id: None,
                stamp_style: None,
                tenant_id: tenant.id,
                doc_type_code: Some(doc.code),
            })
            .await?;
        info!("PDF del tipo guardado: {}", sample.name);
        Ok(sample)
    }

    /// Back to the generated PDF.
    pub async fn delete_type_pdf(&self, tenant_ref: &str, code: &str) -> Result<()> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let samples = self.samples.list(&tenant.id).await?;
        let sample = sample_of_type(&samples, code.trim())
            .ok_or_else(|| DomainError::not_found("Ese tipo no tiene un PDF subido"))?;
        self.samples.delete(&tenant.id, &sample.id).await?;
        info!("PDF del tipo {:?} eliminado", code.trim());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::pdf_filename;

    #[test]
    fn pdf_name_from_docx() {
        assert_eq!(pdf_filename("Oficio.docx"), "Oficio.pdf");
        assert_eq!(pdf_filename("INFORME.DOCX"), "INFORME.pdf");
        assert_eq!(pdf_filename("ñ"), "ñ.pdf");
        assert_eq!(pdf_filename("Memorándum"), "Memorándum.pdf");
    }
}
