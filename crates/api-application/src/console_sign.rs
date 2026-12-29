//! Console "Firmar" module: an uploaded PDF signed with a test certificate (no audit) and server-side validation.

use api_domain::{SigningProfile, Tenant};
use td_application::ValidatedSignature;
use td_domain::{DomainError, Result};

use super::client::SignError;
use super::logos::validate_logo_png;
use super::profiles::{PAGE_MODES, check_profile_id, check_stamp_style};
use super::samples::{check_pdf, clean_filename};
use super::test_sign::{LogoOwner, TestCertificate, TestInput, TestLayout, TestRun};
use super::{Document, ServerUseCases};

/// Largest PDF the console signs or validates (bytes).
pub const MAX_CONSOLE_PDF_BYTES: usize = 20 * 1024 * 1024;

/// A parseable PDF within [`MAX_CONSOLE_PDF_BYTES`]; returns its page count.
pub fn validate_console_pdf(pdf: &[u8]) -> Result<usize> {
    check_pdf(pdf, MAX_CONSOLE_PDF_BYTES, "El documento")
}

/// An uploaded PDF to sign with a test certificate.
#[derive(Debug, Clone, Default)]
pub struct ConsoleSign {
    pub pdf: Vec<u8>,
    /// Absent: `documento.pdf`.
    pub filename: Option<String>,
    /// Entity (UUID or slug) whose logos and test certificates apply.
    pub tenant: Option<String>,
    /// An active test certificate of `tenant`; absent: its newest, else the built-in one.
    pub certificate_id: Option<String>,
    /// Key of that certificate, if it has one.
    pub certificate_key: Option<String>,
    /// One-off PNG for this signature only (validated, never stored).
    pub logo_png: Option<Vec<u8>>,
    /// Global, or owned by a system of `tenant`.
    pub profile_id: Option<String>,
    /// Only without a profile; absent = "firma".
    pub stamp_style: Option<String>,
    pub layout: TestLayout,
}

/// The run plus the certificate it used.
pub struct ConsoleRun {
    pub filename: String,
    pub run: TestRun,
    pub certificate: TestCertificate,
}

fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl ServerUseCases {
    /// Profile usable for an entity's console run: global, or owned by one of its systems (else Forbidden).
    pub async fn console_profile(&self, tenant: Option<&str>, id: &str) -> Result<SigningProfile> {
        let id = id.trim().to_ascii_lowercase();
        check_profile_id(&id)?;
        let p = self.get_profile(&id).await?;
        let Some(owner) = &p.api_key_id else {
            return Ok(p);
        };
        let owner_tenant = self.keys.get(owner).await?.and_then(|k| k.tenant_id);
        match tenant {
            Some(t) if owner_tenant.as_deref() == Some(t) => Ok(p),
            _ => Err(DomainError::forbidden(
                "El perfil de firma no es global ni de un sistema de la entidad",
            )),
        }
    }

    /// Checks the request, picks certificate, profile and logos, then signs and validates like `test_sign`.
    pub async fn console_test_sign(
        &self,
        req: ConsoleSign,
        builtin: (&[u8], &str),
    ) -> std::result::Result<ConsoleRun, SignError> {
        validate_console_pdf(&req.pdf)?;
        if let Some(png) = &req.logo_png {
            validate_logo_png(png)?;
        }
        let tenant: Option<Tenant> = match given(&req.tenant) {
            Some(t) => Some(self.get_tenant(t).await?),
            None => None,
        };
        let tenant_id = tenant.as_ref().map(|t| t.id.as_str());
        let certificate_id = given(&req.certificate_id);
        if certificate_id.is_some() && tenant_id.is_none() {
            return Err(DomainError::invalid(
                "certificate_id requiere tenant (la entidad del certificado de prueba)",
            )
            .into());
        }
        let profile = match given(&req.profile_id) {
            Some(id) => Some(self.console_profile(tenant_id, id).await?),
            None => None,
        };
        let stamp_style = match (&profile, given(&req.stamp_style)) {
            (None, Some(s)) => check_stamp_style(s)?,
            _ => String::new(),
        };
        let mut layout = req.layout;
        if let Some(mode) = given(&layout.page_mode) {
            let mode = mode.to_ascii_lowercase();
            if !PAGE_MODES.contains(&mode.as_str()) {
                return Err(DomainError::invalid(format!(
                    "page_mode debe ser first, last, all o list (valor recibido: {mode:?})"
                ))
                .into());
            }
            layout.page_mode = Some(mode);
        }
        let certificate = self
            .test_certificate_in(
                tenant_id,
                certificate_id,
                req.certificate_key.as_deref(),
                builtin,
            )
            .await?;
        let filename = clean_filename(req.filename.as_deref(), "documento");
        let run = self
            .test_sign(
                profile.as_ref(),
                TestInput {
                    pdf: &req.pdf,
                    filename: &filename,
                    pfx: &certificate.pfx,
                    pfx_password: &certificate.password,
                    logos: tenant_id.map_or(LogoOwner::Default, LogoOwner::Tenant),
                    logo_png: req.logo_png.as_deref(),
                    stamp_style: &stamp_style,
                    layout,
                },
            )
            .await;
        Ok(ConsoleRun {
            filename,
            run,
            certificate,
        })
    }

    /// Validates an uploaded PDF with the server's trust anchors and TSL (no audit).
    pub async fn console_validate(&self, pdf: Vec<u8>) -> Result<Vec<ValidatedSignature>> {
        validate_console_pdf(&pdf)?;
        self.validate(&Document::Content(pdf)).await
    }
}
