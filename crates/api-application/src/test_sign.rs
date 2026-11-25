//! Console test runs: a profile applied to a bundled or entity template, signed with a test cert, validated; no audit.

use api_domain::{ApiKey, SigningProfile, TenantSample};
use td_application::{SignKind, SignOptions, SignedDocument, ValidatedSignature};
use td_domain::{DomainError, Result};

use super::ServerUseCases;
use super::keys::is_uuid;
use super::logos::logo_kind_for;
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
}

/// Template and certificate to sign with, both in memory.
pub struct TestInput<'a> {
    pub pdf: &'a [u8],
    pub filename: &'a str,
    pub pfx: &'a [u8],
    pub pfx_password: &'a str,
    /// System whose stored logos (or its entity's) apply.
    pub key: &'a ApiKey,
    /// Used only without a profile (the profile's style applies otherwise); empty = "firma".
    pub stamp_style: &'a str,
}

/// Profile and stamp style a test run uses.
#[derive(Debug, Clone, Default)]
pub struct TestGuide {
    pub profile: Option<SigningProfile>,
    /// Only without a profile; empty = "firma".
    pub stamp_style: String,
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

    /// The request's profile (global or the key's) > the sample's; without either, the request's or the sample's style.
    pub async fn test_guide(
        &self,
        key: &ApiKey,
        profile_id: Option<&str>,
        stamp_style: Option<&str>,
        sample: Option<&TenantSample>,
    ) -> Result<TestGuide> {
        let profile = match profile_id.map(str::trim).filter(|p| !p.is_empty()) {
            Some(id) => Some(self.profile_for(key, id).await?),
            None => match sample {
                Some(s) => self.sample_profile(s).await?,
                None => None,
            },
        };
        if profile.is_some() {
            return Ok(TestGuide {
                profile,
                stamp_style: String::new(),
            });
        }
        let style = stamp_style
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| sample.and_then(|s| s.stamp_style.as_deref()));
        Ok(TestGuide {
            profile: None,
            stamp_style: style
                .map(check_stamp_style)
                .transpose()?
                .unwrap_or_default(),
        })
    }

    /// `certificate_id` (an active test certificate of the key's entity) > the entity's newest > `builtin`.
    pub async fn test_certificate(
        &self,
        key: &ApiKey,
        certificate_id: Option<&str>,
        builtin: (&[u8], &str),
    ) -> Result<TestCertificate> {
        let chosen = match certificate_id.map(str::trim).filter(|c| !c.is_empty()) {
            Some(raw) => {
                let id = raw.to_ascii_lowercase();
                if !is_uuid(&id) {
                    return Err(DomainError::invalid(format!(
                        "certificate_id inválido: {raw:?}"
                    )));
                }
                let cert = self.get_certificate(&id).await?;
                if !cert.is_test {
                    return Err(DomainError::forbidden(
                        "Las pruebas solo usan certificados de prueba (is_test)",
                    ));
                }
                if key.tenant_id.is_none() || cert.tenant_id != key.tenant_id {
                    return Err(DomainError::forbidden(
                        "El certificado de prueba no pertenece a la entidad del sistema",
                    ));
                }
                if !cert.is_active {
                    return Err(DomainError::forbidden("El certificado está desactivado"));
                }
                Some(cert)
            }
            None => match &key.tenant_id {
                Some(t) => self.tenant_test_certificates(t).await?.into_iter().next(),
                None => None,
            },
        };
        match chosen {
            Some(cert) => {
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
        let mut opts = SignOptions {
            filename: input.filename.to_string(),
            content: Some(input.pdf.to_vec()),
            pfx_content: Some(input.pfx.to_vec()),
            pfx_password: input.pfx_password.to_string(),
            // Same defaults as `/api/sign`: empty when a profile fills them.
            motivo: if profile.is_some() {
                String::new()
            } else {
                TEST_REASON.into()
            },
            page_mode: if profile.is_some() {
                String::new()
            } else {
                "all".into()
            },
            stamp_style: if profile.is_some() {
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
        if let Some(png) = self
            .resolve_logo(input.key, SignKind::Document, &opts)
            .await
        {
            opts.logo_content = Some(png);
        }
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
        }
    }
}
