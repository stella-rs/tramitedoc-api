//! What test signatures of a document type need: its guide, and the PDF made from its DOCX template.

use crate::{BoxFuture, Result};

/// The guide a document type is test-signed with: a profile, else a stamp style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocTypeGuide {
    pub tenant_id: String,
    pub doc_type_code: String,
    pub profile_id: Option<String>,
    pub stamp_style: Option<String>,
}

/// Guides and generated PDFs per entity and type (implemented by `api-postgres`; deleted with the entity).
pub trait TypeTestRepository: Send + Sync {
    /// The entity's guides, by type code (also of types no longer in the catalog).
    fn guides<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeGuide>>>;
    /// Inserts or replaces; without profile and style it deletes the row.
    fn set_guide(&self, guide: DocTypeGuide) -> BoxFuture<'_, Result<()>>;
    /// The PDF made from the type's template, only if it was made from the version `docx_sha256`.
    fn template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
    /// Keeps the PDF of the type's template; does nothing if the template is no longer `docx_sha256`.
    fn save_template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
        pdf: &'a [u8],
    ) -> BoxFuture<'a, Result<()>>;
}

/// DOCX → PDF (implemented by `api-gotenberg`).
pub trait PdfConverter: Send + Sync {
    /// False when the server has no converter configured.
    fn enabled(&self) -> bool;
    /// `Unavailable`: the converter can't answer now; `UnsupportedDocument`: it can't read the DOCX.
    fn docx_to_pdf(&self, docx: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>>>;
}
