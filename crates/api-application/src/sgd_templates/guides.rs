//! The guide of each document type: which stamp its tests draw. Where it goes is the type's position (`doc_type_stamps`).

use api_domain::DocTypeGuide;
use td_domain::{DomainError, Result};
use tracing::info;

use super::{TYPE_NOT_IN_CATALOG, TypeGuide};
use crate::samples::clean_style;
use crate::{ServerUseCases, check_doc_type_code};

/// `profile_id` in a type's guide: types stopped using profiles.
pub const GUIDE_WITHOUT_PROFILE: &str = "Los tipos de documento ya no usan perfiles de firma: \
     elige el sello (stamp_style) y fija su posición en Sellos";

/// An entity's stored guides.
pub(super) struct TypeGuides(Vec<DocTypeGuide>);

impl TypeGuides {
    /// `None`: nobody chose a stamp (firma). A guide that only had a profile says nothing now.
    pub(super) fn of(&self, code: &str) -> Option<TypeGuide> {
        let g = self.0.iter().find(|g| g.doc_type_code == code)?;
        g.stamp_style
            .clone()
            .map(|stamp_style| TypeGuide { stamp_style })
    }
}

impl ServerUseCases {
    pub(super) async fn type_guides(&self, tenant_id: &str) -> Result<TypeGuides> {
        Ok(TypeGuides(self.type_tests.guides(tenant_id).await?))
    }

    /// Sets the stamp a catalog type is test-signed with; without one it goes back to firma.
    pub async fn set_type_guide(
        &self,
        tenant_ref: &str,
        code: &str,
        profile_id: Option<&str>,
        stamp_style: Option<&str>,
    ) -> Result<Option<TypeGuide>> {
        if profile_id.is_some_and(|p| !p.trim().is_empty()) {
            return Err(DomainError::invalid(GUIDE_WITHOUT_PROFILE));
        }
        let tenant = self.get_tenant(tenant_ref).await?;
        let code = check_doc_type_code(code)?;
        let doc = self
            .catalog_type(&tenant.id, &code)
            .await?
            .ok_or_else(|| DomainError::not_found(TYPE_NOT_IN_CATALOG))?;
        self.type_tests
            .set_guide(DocTypeGuide {
                profile_id: None,
                stamp_style: clean_style(stamp_style)?,
                tenant_id: tenant.id.clone(),
                doc_type_code: doc.code.clone(),
            })
            .await?;
        info!(
            "Guía del tipo {:?} actualizada (entidad {})",
            doc.code, tenant.id
        );
        Ok(self.type_guides(&tenant.id).await?.of(&doc.code))
    }
}
