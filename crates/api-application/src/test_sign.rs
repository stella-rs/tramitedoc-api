//! Console test runs: a profile applied to a bundled or entity template, signed with a test cert, validated; no audit.

use api_domain::{ApiKey, SigningProfile, TenantSample};
use td_application::{SignKind, SignOptions, SignedDocument, ValidatedSignature};
use td_domain::{DomainError, Result};

use super::ServerUseCases;
use super::client::SignError;
use super::keys::is_uuid;
use super::logos::{logo_kind_for, stored_logo};
use super::profiles::{apply_profile, check_stamp_style, signing_for_level};
use super::samples::sample_not_found;

/// Reason used when the run has no profile.
pub const TEST_REASON: &str = "Prueba de firma";

/// Outcome of one test run: the signing result and, when it signed, the validation of the output.
pub struct TestRun {
    /// Style the stamp was drawn with ("firma", "visto_bueno", "solo_logo" or "recibido").
    pub stamp_style: String,
    pub signed: Result<SignedDocument>,
    pub validation: Option<Result<Vec<ValidatedSignature>>>,
    /// Where the logo came from: "upload", "profile", "system", "tenant" or "default".
    pub logo_source: &'static str,
}

/// Whose stored logos a test run falls back to.
#[derive(Debug, Clone, Copy)]
pub enum LogoOwner<'a> {
    /// A system: its own logos, then its entity's.
    Key(&'a ApiKey),
    /// An entity id: only its logos.
    Tenant(&'a str),
    /// Only the server default.
    Default,
}

/// Request fields of a test run; empty/zero/absent = the profile's or `/api/sign`'s defaults.
#[derive(Debug, Clone, Default)]
pub struct TestLayout {
    pub motivo: Option<String>,
    pub cargo: String,
    pub lugar: String,
    pub stamp_x: f64,
    pub stamp_y: f64,
    pub page_mode: Option<String>,
    pub pages: Vec<i64>,
}

/// Template and certificate to sign with, both in memory.
pub struct TestInput<'a> {
    pub pdf: &'a [u8],
    pub filename: &'a str,
    pub pfx: &'a [u8],
    pub pfx_password: &'a str,
    /// Stored logos that apply when neither `logo_png` nor the profile gives one.
    pub logos: LogoOwner<'a>,
    /// One-off PNG (already validated) that beats every other logo; never stored.
    pub logo_png: Option<&'a [u8]>,
    /// Used only without a profile (the profile's style applies otherwise); empty = "firma".
    pub stamp_style: &'a str,
    pub layout: TestLayout,
}

/// Profile and stamp style a test run uses.
#[derive(Debug, Clone, Default)]
pub struct TestGuide {
    pub profile: Option<SigningProfile>,
    /// Only without a profile; empty = "firma".
    pub stamp_style: String,
    /// The document type's position for that stamp, if it has one.
    pub layout: TestLayout,
}

/// The guide linked to what is signed (an entity's sample or a document type).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedGuide {
    pub tenant_id: String,
    pub profile_id: Option<String>,
    pub stamp_style: Option<String>,
    /// The type whose stamp positions apply.
    pub doc_type_code: Option<String>,
}

impl From<&TenantSample> for LinkedGuide {
    fn from(s: &TenantSample) -> Self {
        Self {
            tenant_id: s.tenant_id.clone(),
            profile_id: s.profile_id.clone(),
            stamp_style: s.stamp_style.clone(),
            doc_type_code: s.doc_type_code.clone(),
        }
    }
}

/// Certificate a test run signs with: an entity's test certificate or the built-in one (`id: None`).
#[derive(Debug, Clone)]
pub struct TestCertificate {
    pub id: Option<String>,
    pub subject: String,
    pub pfx: Vec<u8>,
    pub password: String,
}

impl ServerUseCases {
    /// One of the key's entity samples (NotFound for another entity's or a key without entity).
    pub async fn sample_for_key(
        &self,
        key: &ApiKey,
        sample_id: &str,
    ) -> Result<(TenantSample, Vec<u8>)> {
        let tenant = key.tenant_id.as_deref().ok_or_else(sample_not_found)?;
        self.sample_of(tenant, sample_id).await
    }

    /// The request's profile (global or the key's) > the linked guide's; without either, the request's
    /// or the guide's style, where the linked type has that stamp.
    pub async fn test_guide(
        &self,
        key: &ApiKey,
        profile_id: Option<&str>,
        stamp_style: Option<&str>,
        linked: Option<&LinkedGuide>,
    ) -> Result<TestGuide> {
        let profile = match profile_id.map(str::trim).filter(|p| !p.is_empty()) {
            Some(id) => Some(self.profile_for(key, id).await?),
            None => match linked {
                Some(g) => self.linked_profile(g).await?,
                None => None,
            },
        };
        if profile.is_some() {
            return Ok(TestGuide {
                profile,
                ..TestGuide::default()
            });
        }
        let style = stamp_style
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| linked.and_then(|g| g.stamp_style.as_deref()));
        let stamp_style = style
            .map(check_stamp_style)
            .transpose()?
            .unwrap_or_default();
        Ok(TestGuide {
            profile: None,
            layout: self.linked_layout(linked, &stamp_style).await?,
            stamp_style,
        })
    }

    /// The position of the linked type's stamp, as a real signature of that type would get it.
    async fn linked_layout(&self, linked: Option<&LinkedGuide>, style: &str) -> Result<TestLayout> {
        let Some(g) = linked else {
            return Ok(TestLayout::default());
        };
        let Some(code) = g.doc_type_code.as_deref() else {
            return Ok(TestLayout::default());
        };
        let style = if style.is_empty() { "firma" } else { style };
        let stamp = self.stamps.get(&g.tenant_id, code, style).await?;
        Ok(stamp.map_or_else(TestLayout::default, |s| TestLayout {
            stamp_x: s.stamp_x,
            stamp_y: s.stamp_y,
            page_mode: Some(s.page_mode),
            pages: s.pages,
            ..TestLayout::default()
        }))
    }

    /// `certificate_id` (an active test certificate of the key's entity) > the entity's newest > `builtin`.
    pub async fn test_certificate(
        &self,
        key: &ApiKey,
        certificate_id: Option<&str>,
        certificate_key: Option<&str>,
        builtin: (&[u8], &str),
    ) -> std::result::Result<TestCertificate, SignError> {
        self.test_certificate_in(
            key.tenant_id.as_deref(),
            certificate_id,
            certificate_key,
            builtin,
        )
        .await
    }

    /// Like [`Self::test_certificate`] for an entity id (`None`: only `builtin`; a `certificate_id` is then Forbidden).
    pub async fn test_certificate_in(
        &self,
        tenant: Option<&str>,
        certificate_id: Option<&str>,
        certificate_key: Option<&str>,
        builtin: (&[u8], &str),
    ) -> std::result::Result<TestCertificate, SignError> {
        let chosen = match certificate_id.map(str::trim).filter(|c| !c.is_empty()) {
            Some(raw) => {
                let id = raw.to_ascii_lowercase();
                if !is_uuid(&id) {
                    return Err(
                        DomainError::invalid(format!("certificate_id inválido: {raw:?}")).into(),
                    );
                }
                let cert = self.get_certificate(&id).await?;
                if !cert.is_test {
                    return Err(DomainError::forbidden(
                        "Las pruebas solo usan certificados de prueba (is_test)",
                    )
                    .into());
                }
                if tenant.is_none() || cert.tenant_id.as_deref() != tenant {
                    return Err(DomainError::forbidden(
                        "El certificado de prueba no pertenece a la entidad",
                    )
                    .into());
                }
                if !cert.is_active {
                    return Err(DomainError::forbidden("El certificado está desactivado").into());
                }
                Some(cert)
            }
            None => match tenant {
                Some(t) => self.tenant_test_certificates(t).await?.into_iter().next(),
                None => None,
            },
        };
        match chosen {
            Some(cert) => {
                self.check_certificate_key(&cert, certificate_key).await?;
                let (password, pfx) = self.unseal(&cert.id).await?;
                Ok(TestCertificate {
                    id: Some(cert.id),
                    subject: cert.subject,
                    pfx,
                    password,
                })
            }
            None => {
                let (pfx, password) = builtin;
                Ok(TestCertificate {
                    id: None,
                    subject: self.pfx_bytes_details(pfx, password)?.subject,
                    pfx: pfx.to_vec(),
                    password: password.to_string(),
                })
            }
        }
    }

    /// Signs like `/api/sign` with `profile`, but from memory and without touching the key or the audit log.
    pub async fn test_sign(
        &self,
        profile: Option<&SigningProfile>,
        input: TestInput<'_>,
    ) -> TestRun {
        let profiled = profile.is_some();
        let or = |v: Option<String>, default: &str| {
            v.map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| if profiled { "" } else { default }.into())
        };
        let layout = input.layout;
        let mut opts = SignOptions {
            filename: input.filename.to_string(),
            content: Some(input.pdf.to_vec()),
            pfx_content: Some(input.pfx.to_vec()),
            pfx_password: input.pfx_password.to_string(),
            // Same defaults as `/api/sign`: empty when a profile fills them.
            motivo: or(layout.motivo, TEST_REASON),
            cargo: layout.cargo.trim().to_string(),
            lugar: layout.lugar.trim().to_string(),
            stamp_x: layout.stamp_x,
            stamp_y: layout.stamp_y,
            page_mode: or(layout.page_mode, "all").to_ascii_lowercase(),
            pages: layout.pages,
            stamp_style: if profiled {
                String::new()
            } else {
                input.stamp_style.trim().to_ascii_lowercase()
            },
            ..Default::default()
        };
        let signing = profile.map(|p| {
            apply_profile(&mut opts, SignKind::Document, p);
            signing_for_level(&self.signing, &p.signature_level)
        });
        let logo_source = self.test_logo(&mut opts, input.logos, input.logo_png).await;
        let stamp_style = logo_kind_for(SignKind::Document, &opts.stamp_style, opts.visto_bueno)
            .unwrap_or_default()
            .to_string();
        let signed = signing
            .as_ref()
            .unwrap_or(&self.signing)
            .sign(SignKind::Document, &opts)
            .await;
        let validation = match &signed {
            Ok(doc) => Some(self.validation.validate_bytes(&doc.bytes).await),
            Err(_) => None,
        };
        TestRun {
            stamp_style,
            signed,
            validation,
            logo_source,
        }
    }

    /// Logo precedence of a test run: `upload` > the profile's URL > stored (system, entity) > server default.
    pub(crate) async fn test_logo(
        &self,
        opts: &mut SignOptions,
        owner: LogoOwner<'_>,
        upload: Option<&[u8]>,
    ) -> &'static str {
        if let Some(png) = upload {
            opts.logo_content = Some(png.to_vec());
            return "upload";
        }
        if !opts.logo_url.trim().is_empty() {
            return "profile";
        }
        let ids = match owner {
            LogoOwner::Key(k) => (Some(k.id.as_str()), k.tenant_id.as_deref()),
            LogoOwner::Tenant(t) => (None, Some(t)),
            LogoOwner::Default => return "default",
        };
        let found = stored_logo(
            self.logos.as_ref(),
            self.tenant_logos.as_ref(),
            ids,
            SignKind::Document,
            opts,
        )
        .await;
        match found {
            Some((png, source)) => {
                opts.logo_content = Some(png);
                opts.logo_label = source == "tenant" && self.label_of(ids.1).await;
                source
            }
            None => "default",
        }
    }
}
