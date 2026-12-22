//! SGD document templates: tramitedoc is the source of truth. The SGD pushes its catalog and pulls (or bootstraps)
//! the DOCX templates with its system key; admins manage them per entity and link a sample PDF to each type.

mod console;
mod system;
mod validation;

use api_domain::{DOC_TYPE_TAKEN, Micros, SgdDocumentType, TenantSample, TenantTemplate};
use td_domain::{DomainError, Result};

use super::ServerUseCases;
use super::test_sign::TestGuide;

pub use validation::{
    MAX_SGD_TYPES, MAX_TEMPLATE_BYTES, SgdTypeInput, check_doc_type_code, validate_docx,
};

/// The code is not in the entity's SGD catalog.
pub const TYPE_NOT_IN_CATALOG: &str = "El SGD no tiene ese tipo de documento";
/// Bootstrap import refused: tramitedoc already has one (update it with `base_sha256`).
pub const TEMPLATE_EXISTS: &str = "tramitedoc ya tiene una plantilla para este tipo: para \
     reemplazarla envía base_sha256 (el de la plantilla que descargaste)";
/// Update refused: tramitedoc's template is no longer the version the SGD downloaded.
pub const TEMPLATE_CHANGED: &str = "La plantilla cambió en tramitedoc desde que el SGD la \
     descargó: descarga la versión actual y vuelve a aplicar el cambio";

fn template_not_found() -> DomainError {
    DomainError::not_found("Plantilla no encontrada")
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
}
