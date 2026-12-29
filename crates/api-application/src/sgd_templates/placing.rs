//! What the SGD needs to place a type's stamps: its unsigned PDF and how the stamps look.

use api_domain::ApiKey;
use td_application::{SignKind, SignOptions};
use td_domain::Result;

use super::TypePdf;
use crate::logos::{stored_logo, validate_logo_png};
use crate::{STAMP_STYLES, ServerUseCases};

/// The logo a stamp style is drawn with.
#[derive(Debug, Clone)]
pub struct StampLogo {
    pub style: &'static str,
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Default)]
pub struct StampLooks {
    /// Styles without a stored logo are missing (the engine draws its default).
    pub logos: Vec<StampLogo>,
    /// `firma` shows «| Firma Digital» next to the logo, which widens it.
    pub logo_label: bool,
}

impl ServerUseCases {
    /// The type's PDF, unsigned, and its stamps' looks: the logos and label a signature of this key gets.
    pub async fn sgd_type_pdf(&self, key: &ApiKey, code: &str) -> Result<(TypePdf, StampLooks)> {
        let tenant = self.sgd_tenant(key).await?;
        let pdf = self.type_pdf(&tenant.id, code).await?;
        Ok((pdf, self.stamp_looks(key).await?))
    }

    /// The logos and label the stamps of this key's signatures are drawn with.
    pub async fn stamp_looks(&self, key: &ApiKey) -> Result<StampLooks> {
        let tenant = self.sgd_tenant(key).await?;
        let mut looks = StampLooks::default();
        for style in STAMP_STYLES {
            let opts = SignOptions {
                stamp_style: style.into(),
                ..Default::default()
            };
            let found = stored_logo(
                self.logos.as_ref(),
                self.tenant_logos.as_ref(),
                (Some(&key.id), Some(&tenant.id)),
                SignKind::Document,
                &opts,
            )
            .await;
            let Some((png, source)) = found else { continue };
            let (width, height) = validate_logo_png(&png)?;
            if style == "firma" {
                looks.logo_label = source == "tenant" && tenant.logo_label;
            }
            looks.logos.push(StampLogo {
                style,
                png,
                width,
                height,
            });
        }
        Ok(looks)
    }
}
