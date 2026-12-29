//! Type guides, generated PDFs and converters in memory (tests and servers without a converter).

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::ready;

/// (entity, type code, DOCX SHA-256, PDF)
type PdfRow = (String, String, String, Vec<u8>);

#[derive(Default)]
pub struct MemoryTypeTests {
    guides: Mutex<Vec<DocTypeGuide>>,
    pdfs: Mutex<Vec<PdfRow>>,
}

impl TypeTestRepository for MemoryTypeTests {
    fn guides<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeGuide>>> {
        let rows = self.guides.lock().unwrap();
        let mut out: Vec<DocTypeGuide> = rows
            .iter()
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.doc_type_code.cmp(&b.doc_type_code));
        ready(Ok(out))
    }
    fn set_guide(&self, g: DocTypeGuide) -> BoxFuture<'_, Result<()>> {
        let mut rows = self.guides.lock().unwrap();
        rows.retain(|r| !(r.tenant_id == g.tenant_id && r.doc_type_code == g.doc_type_code));
        if g.profile_id.is_some() || g.stamp_style.is_some() {
            rows.push(g);
        }
        ready(Ok(()))
    }
    fn template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let rows = self.pdfs.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(t, c, s, _)| t == tenant_id && c == code && s == docx_sha256)
            .map(|(_, _, _, pdf)| pdf.clone())))
    }
    fn save_template_pdf<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        docx_sha256: &'a str,
        pdf: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        let mut rows = self.pdfs.lock().unwrap();
        rows.retain(|(t, c, _, _)| !(t == tenant_id && c == code));
        rows.push((
            tenant_id.into(),
            code.into(),
            docx_sha256.into(),
            pdf.to_vec(),
        ));
        ready(Ok(()))
    }
}

/// No converter configured (`converter.url` empty).
pub struct DisabledConverter;

impl PdfConverter for DisabledConverter {
    fn enabled(&self) -> bool {
        false
    }
    fn docx_to_pdf(&self, _: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>>> {
        ready(Err(DomainError::unavailable(
            "Falta configurar el conversor de plantillas a PDF (APP__CONVERTER__URL)",
        )))
    }
}

/// Always answers the same PDF and counts the conversions.
#[derive(Default)]
pub struct StaticConverter {
    pub pdf: Vec<u8>,
    pub calls: AtomicUsize,
}

impl PdfConverter for StaticConverter {
    fn enabled(&self) -> bool {
        true
    }
    fn docx_to_pdf(&self, _: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ready(Ok(self.pdf.clone()))
    }
}
