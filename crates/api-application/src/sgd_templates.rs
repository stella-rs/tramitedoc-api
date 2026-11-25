//! SGD document templates: tramitedoc is the source of truth. The SGD pushes its catalog and pulls (or bootstraps)
//! the DOCX templates with its system key; admins manage them per entity and link a sample PDF to each type.

use api_domain::{
    ApiKey, DOC_TYPE_TAKEN, Micros, NewSgdDocumentType, NewTenantTemplate, SgdDocumentType,
    StoredTemplate, TenantSample, TenantTemplate,
};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::info;

use super::ServerUseCases;
use super::console_sign::ConsoleRun;
use super::keys::hex;
use super::test_sign::{LogoOwner, TestGuide, TestInput, TestLayout};

/// Largest DOCX template accepted (bytes).
pub const MAX_TEMPLATE_BYTES: usize = 10 * 1024 * 1024;
/// Largest catalog an SGD may push.
pub const MAX_SGD_TYPES: usize = 500;
const MAX_CODE_CHARS: usize = 20;
const MAX_TYPE_TEXT_CHARS: usize = 200;
const MAX_FILENAME_CHARS: usize = 200;
const ZIP_LOCAL: &[u8] = b"PK\x03\x04";
const ZIP_CENTRAL: &[u8] = b"PK\x01\x02";
const ZIP_END: &[u8] = b"PK\x05\x06";
const DOCX_MAIN: &[u8] = b"word/document.xml";

/// The code is not in the entity's SGD catalog.
pub const TYPE_NOT_IN_CATALOG: &str = "El SGD no tiene ese tipo de documento";
/// Bootstrap import refused: the console owns the template.
pub const TEMPLATE_EXISTS: &str =
    "tramitedoc ya tiene una plantilla para este tipo: se gestiona desde la consola";

fn template_not_found() -> DomainError {
    DomainError::not_found("Plantilla no encontrada")
}

/// A ZIP within [`MAX_TEMPLATE_BYTES`] whose central directory has `word/document.xml`.
pub fn validate_docx(docx: &[u8]) -> Result<()> {
    if !docx.starts_with(ZIP_LOCAL) {
        return Err(DomainError::invalid(
            "La plantilla debe ser un documento Word (.docx)",
        ));
    }
    if docx.len() > MAX_TEMPLATE_BYTES {
        return Err(DomainError::invalid(format!(
            "La plantilla pesa {} MB; el máximo es {} MB",
            docx.len().div_ceil(1024 * 1024),
            MAX_TEMPLATE_BYTES / (1024 * 1024)
        )));
    }
    let names = zip_entry_names(docx)
        .ok_or_else(|| DomainError::invalid("DOCX ilegible: el archivo ZIP está dañado"))?;
    if !names.contains(&DOCX_MAIN) {
        return Err(DomainError::invalid(
            "La plantilla no es un DOCX: falta word/document.xml",
        ));
    }
    Ok(())
}

/// Entry names listed in the central directory; `None` if it is missing, truncated or ZIP64.
fn zip_entry_names(zip: &[u8]) -> Option<Vec<&[u8]>> {
    let u16_at = |i: usize| {
        zip.get(i..i + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |i: usize| {
        zip.get(i..i + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    // End record: 22 bytes plus a comment of up to 64 KB, at the very end.
    let last = zip.len().checked_sub(22)?;
    let first = last.saturating_sub(0xFFFF);
    let end = (first..=last).rev().find(|&i| &zip[i..i + 4] == ZIP_END)?;
    let entries = u16_at(end + 10)?;
    let (size, offset) = (u32_at(end + 12)?, u32_at(end + 16)?);
    if offset.checked_add(size)? > end {
        return None;
    }
    let mut names = Vec::with_capacity(entries);
    let mut i = offset;
    for _ in 0..entries {
        if zip.get(i..i + 4)? != ZIP_CENTRAL {
            return None;
        }
        let (name, extra, comment) = (u16_at(i + 28)?, u16_at(i + 30)?, u16_at(i + 32)?);
        names.push(zip.get(i + 46..i + 46 + name)?);
        i += 46 + name + extra + comment;
    }
    Some(names)
}

/// Trimmed, 1–20 characters, no `/` or control characters.
pub fn check_doc_type_code(raw: &str) -> Result<String> {
    let code = raw.trim();
    if code.is_empty() {
        return Err(DomainError::invalid("code es requerido"));
    }
    if code.chars().count() > MAX_CODE_CHARS {
        return Err(DomainError::invalid(format!(
            "code no puede superar {MAX_CODE_CHARS} caracteres (valor recibido: {code:?})"
        )));
    }
    if code.chars().any(|c| c == '/' || c.is_control()) {
        return Err(DomainError::invalid(format!(
            "code no puede contener «/» ni caracteres de control (valor recibido: {code:?})"
        )));
    }
    Ok(code.to_string())
}

fn clean_text(raw: &str, field: &str, code: &str) -> Result<String> {
    let v = raw.trim();
    if v.chars().count() > MAX_TYPE_TEXT_CHARS {
        return Err(DomainError::invalid(format!(
            "{field} del tipo {code:?} no puede superar {MAX_TYPE_TEXT_CHARS} caracteres"
        )));
    }
    Ok(v.to_string())
}

/// Absent/empty = no template; otherwise 64 hex characters (lowercased).
fn clean_sha(raw: Option<&str>, code: &str) -> Result<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(Some(s.to_ascii_lowercase()))
        }
        Some(_) => Err(DomainError::invalid(format!(
            "template_sha256 del tipo {code:?} debe ser un SHA-256 en hexadecimal (64 caracteres)"
        ))),
    }
}

/// Base name only, ending in `.docx`; absent: `<code>.docx`.
fn clean_docx_filename(raw: Option<&str>, code: &str) -> Result<String> {
    let base = raw
        .map(|f| f.trim().rsplit(['/', '\\']).next().unwrap_or("").trim())
        .filter(|f| !f.is_empty())
        .unwrap_or(code);
    if base.chars().count() > MAX_FILENAME_CHARS {
        return Err(DomainError::invalid(format!(
            "filename no puede superar {MAX_FILENAME_CHARS} caracteres"
        )));
    }
    Ok(if base.to_ascii_lowercase().ends_with(".docx") {
        base.to_string()
    } else {
        format!("{base}.docx")
    })
}

/// A catalog entry as the SGD sends it (`PUT /api/sgd/document-types`).
#[derive(Debug, Clone)]
pub struct SgdTypeInput {
    pub code: String,
    /// Empty: the code.
    pub name: String,
    pub group: String,
    pub active: bool,
    /// SHA-256 of the SGD's own template (`None`: it has none).
    pub template_sha256: Option<String>,
}

/// Validates a whole catalog: ≤ [`MAX_SGD_TYPES`], unique codes.
fn clean_catalog(types: Vec<SgdTypeInput>) -> Result<Vec<NewSgdDocumentType>> {
    if types.len() > MAX_SGD_TYPES {
        return Err(DomainError::invalid(format!(
            "types no puede superar {MAX_SGD_TYPES} tipos (recibidos: {})",
            types.len()
        )));
    }
    let mut out: Vec<NewSgdDocumentType> = Vec::with_capacity(types.len());
    for t in types {
        let code = check_doc_type_code(&t.code)?;
        if out.iter().any(|o| o.code == code) {
            return Err(DomainError::invalid(format!("code duplicado: {code:?}")));
        }
        let name = clean_text(&t.name, "name", &code)?;
        out.push(NewSgdDocumentType {
            name: if name.is_empty() { code.clone() } else { name },
            group_code: clean_text(&t.group, "group", &code)?,
            active: t.active,
            sgd_template_sha256: clean_sha(t.template_sha256.as_deref(), &code)?,
            code,
        });
    }
    Ok(out)
}

/// Template present and equal to what the SGD reported having.
pub fn in_sync(doc: &SgdDocumentType, template: Option<&TenantTemplate>) -> bool {
    template.is_some_and(|t| doc.sgd_template_sha256.as_deref() == Some(t.sha256.as_str()))
}

/// Answer to a catalog push: tramitedoc's templates for the listed codes and what it lacks.
#[derive(Debug, Clone)]
pub struct CatalogSync {
    pub templates: Vec<TenantTemplate>,
    /// Codes the SGD has a template for and tramitedoc doesn't (bootstrap candidates).
    pub import: Vec<String>,
}

/// The guide a type's sample PDF is signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeGuide {
    pub profile_id: Option<String>,
    /// `None` if the profile no longer exists.
    pub profile_name: Option<String>,
    pub stamp_style: Option<String>,
}

/// A template the SGD may pull (`GET /api/sgd/templates`).
#[derive(Debug, Clone)]
pub struct SgdTemplateInfo {
    /// The type's name in the catalog.
    pub name: String,
    pub template: TenantTemplate,
    pub guide: Option<TypeGuide>,
    pub has_sample: bool,
}

/// One catalog type as the console shows it.
#[derive(Debug, Clone)]
pub struct DocumentTypeView {
    pub doc_type: SgdDocumentType,
    pub template: Option<TenantTemplate>,
    pub in_sync: bool,
    pub sample: Option<TenantSample>,
    pub guide: Option<TypeGuide>,
}

/// `GET /api/admin/tenants/{ref}/document-types`.
#[derive(Debug, Clone)]
pub struct DocumentTypes {
    pub types: Vec<DocumentTypeView>,
    /// Templates whose code is no longer in the catalog.
    pub orphans: Vec<TenantTemplate>,
    /// Last catalog push (`None`: never, or empty catalog).
    pub catalog_updated_at: Option<Micros>,
}

fn sample_of_type<'a>(samples: &'a [TenantSample], code: &str) -> Option<&'a TenantSample> {
    samples
        .iter()
        .find(|s| s.doc_type_code.as_deref() == Some(code))
}

impl ServerUseCases {
    /// The sample's profile/style as shown to the console and the SGD; `None` without either.
    async fn type_guide(&self, sample: Option<&TenantSample>) -> Result<Option<TypeGuide>> {
        let Some(s) = sample else { return Ok(None) };
        if s.profile_id.is_none() && s.stamp_style.is_none() {
            return Ok(None);
        }
        let profile_name = match &s.profile_id {
            Some(id) => self.profiles.get(id).await?.map(|p| p.name),
            None => None,
        };
        Ok(Some(TypeGuide {
            profile_id: s.profile_id.clone(),
            profile_name,
            stamp_style: s.stamp_style.clone(),
        }))
    }

    async fn catalog_type(&self, tenant_id: &str, code: &str) -> Result<Option<SgdDocumentType>> {
        self.sgd_templates.get_type(tenant_id, code.trim()).await
    }

    /// Sample `doc_type_code`: `None`/empty unlinks; else in the catalog (422) and free in the entity (409).
    pub(crate) async fn clean_doc_type(
        &self,
        tenant_id: &str,
        raw: Option<&str>,
        sample_id: &str,
    ) -> Result<Option<String>> {
        let Some(code) = raw.map(str::trim).filter(|c| !c.is_empty()) else {
            return Ok(None);
        };
        if self.catalog_type(tenant_id, code).await?.is_none() {
            return Err(DomainError::invalid(TYPE_NOT_IN_CATALOG));
        }
        let samples = self.samples.list(tenant_id).await?;
        if sample_of_type(&samples, code).is_some_and(|s| s.id != sample_id) {
            return Err(DomainError::conflict(DOC_TYPE_TAKEN));
        }
        Ok(Some(code.to_string()))
    }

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

    /// The type's sample PDF and the guide it is signed with (its profile if still usable, else its style).
    pub(crate) async fn preview_input(
        &self,
        tenant_id: &str,
        code: &str,
    ) -> Result<(TenantSample, Vec<u8>, TestGuide)> {
        let samples = self.samples.list(tenant_id).await?;
        let sample = sample_of_type(&samples, code.trim())
            .ok_or_else(|| DomainError::not_found("Sin PDF de prueba para este tipo"))?;
        let (sample, pdf) = self.sample_of(tenant_id, &sample.id).await?;
        let profile = self.sample_profile(&sample).await?;
        let stamp_style = match &profile {
            Some(_) => String::new(),
            None => sample.stamp_style.clone().unwrap_or_default(),
        };
        Ok((
            sample,
            pdf,
            TestGuide {
                profile,
                stamp_style,
            },
        ))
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

    /// The entity's catalog with each type's template, sample and guide, plus orphan templates.
    pub async fn tenant_document_types(&self, tenant_ref: &str) -> Result<DocumentTypes> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let catalog = self.sgd_templates.catalog(&tenant.id).await?;
        let mut templates = self.sgd_templates.list_templates(&tenant.id).await?;
        let samples = self.samples.list(&tenant.id).await?;
        let catalog_updated_at = catalog.iter().map(|d| d.updated_at).max();
        let mut types = Vec::with_capacity(catalog.len());
        for doc in catalog {
            let template = templates
                .iter()
                .position(|t| t.doc_type_code == doc.code)
                .map(|i| templates.remove(i));
            let sample = sample_of_type(&samples, &doc.code).cloned();
            types.push(DocumentTypeView {
                in_sync: in_sync(&doc, template.as_ref()),
                guide: self.type_guide(sample.as_ref()).await?,
                doc_type: doc,
                template,
                sample,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_rules() {
        assert_eq!(clean_docx_filename(None, "OFI").unwrap(), "OFI.docx");
        assert_eq!(
            clean_docx_filename(Some(" C:\\x\\Oficio.DOCX "), "OFI").unwrap(),
            "Oficio.DOCX"
        );
        assert_eq!(
            clean_docx_filename(Some("a/b/memo"), "MEM").unwrap(),
            "memo.docx"
        );
        assert!(clean_docx_filename(Some(&"x".repeat(201)), "X").is_err());
    }

    #[test]
    fn code_and_sha_rules() {
        assert_eq!(check_doc_type_code(" OFI ").unwrap(), "OFI");
        for bad in ["", "  ", &"x".repeat(21), "A/B", "A\tB"] {
            assert!(check_doc_type_code(bad).is_err(), "{bad:?}");
        }
        let sha = "AB".repeat(32);
        assert_eq!(clean_sha(Some(&sha), "X").unwrap(), Some("ab".repeat(32)));
        assert_eq!(clean_sha(Some(" "), "X").unwrap(), None);
        assert!(clean_sha(Some("abc"), "X").is_err());
    }
}
