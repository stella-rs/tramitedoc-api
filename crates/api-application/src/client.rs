//! Client-facing server operations: API key authentication, domain checks, signing and reading documents.

use api_domain::{
    ApiKey, AuditAction, AuditActor, AuditDetails, AuditEvent, KeyRefusal, NewAuditEntry,
    NewAuditEvent, ServerCertificate, SignerIdentity, SigningProfile, StepUpRequired,
};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use td_x509::ParsedCert;
use tracing::{info, warn};

use super::keys::{INVALID_KEY, hash_key, hex, url_host};
use super::profiles::{apply_profile, signing_for_level};
use super::{CertificateStatus, Document, PfxDetails, ServerUseCases};
use td_application::signatures::{self, SignatureListing};
use td_application::{SignKind, SignOptions, SignedDocument, Storage, ValidatedSignature};

/// Who asks for a signature, beyond the API key.
#[derive(Debug, Clone, Default)]
pub struct SignContext {
    /// Verified `X-Signer-Token` user.
    pub signer: Option<SignerIdentity>,
    pub client_ip: Option<String>,
    /// Key of the server certificate it signs with.
    pub certificate_key: Option<String>,
}

/// Why a signature failed: a domain error, a login that must be renewed first (step-up) or the certificate's key.
#[derive(Debug, Clone)]
pub enum SignError {
    Domain(DomainError),
    StepUp(StepUpRequired),
    Key(KeyRefusal),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(e) => e.fmt(f),
            Self::StepUp(s) => s.fmt(f),
            Self::Key(k) => k.fmt(f),
        }
    }
}

impl std::error::Error for SignError {}

impl From<DomainError> for SignError {
    fn from(e: DomainError) -> Self {
        Self::Domain(e)
    }
}

impl From<StepUpRequired> for SignError {
    fn from(s: StepUpRequired) -> Self {
        Self::StepUp(s)
    }
}

impl From<KeyRefusal> for SignError {
    fn from(k: KeyRefusal) -> Self {
        Self::Key(k)
    }
}

impl From<SignError> for DomainError {
    fn from(e: SignError) -> Self {
        match e {
            SignError::Domain(e) => e,
            SignError::StepUp(s) => s.into(),
            SignError::Key(k) => k.into(),
        }
    }
}

/// Subject and serial of the newest signature in `signed` (for the audit).
pub(crate) fn last_signer_cert(signed: &[u8]) -> (Option<String>, Option<String>) {
    match signatures::list(signed)
        .ok()
        .and_then(|l| l.into_iter().last())
    {
        Some(s) => (Some(s.subject), Some(s.serial)),
        None => (None, None),
    }
}

impl ServerUseCases {
    /// Verifies the optional signer token; required when the key has `require_signer`.
    pub async fn authenticate_signer(
        &self,
        key: &ApiKey,
        token: Option<&str>,
    ) -> Result<Option<SignerIdentity>> {
        match token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => {
                // Only the Zitadel of the key's entity: another entity's tokens never reach its certificates.
                let issuer = self.signer_issuer_for(key).await?;
                let mut signer = self.signers.authenticate(t, issuer.as_ref()).await?;
                signer.tenant_id = key.tenant_id.clone();
                Ok(Some(signer))
            }
            None if key.require_signer => Err(DomainError::unauthenticated(
                "Este sistema requiere el usuario firmante (X-Signer-Token de Zitadel)",
            )),
            None => Ok(None),
        }
    }

    /// Validates the plaintext key and records its use; same error for missing, revoked and expired keys.
    pub async fn authenticate(&self, raw: &str) -> Result<ApiKey> {
        let key = self
            .keys
            .find_by_hash(&hash_key(raw))
            .await?
            .filter(|k| k.usable(self.now_micros()))
            .ok_or_else(|| DomainError::unauthenticated(INVALID_KEY))?;
        self.keys.touch(&key.id).await?;
        Ok(key)
    }

    /// With `check_domains`, the PFX must come from an allowed domain.
    pub async fn authorize_pfx(&self, key: &ApiKey, pfx_url: &str) -> Result<()> {
        if !key.check_domains {
            return Ok(());
        }
        let Some(domain) = url_host(pfx_url) else {
            return Err(DomainError::forbidden(
                "La key requiere validación de dominio pero pfx_url no tiene dominio válido",
            ));
        };
        if self.keys.is_domain_allowed(&key.id, &domain).await? {
            Ok(())
        } else {
            Err(DomainError::forbidden(format!(
                "Dominio '{domain}' no permitido para esta API key"
            )))
        }
    }

    /// Signs and writes an audit entry (also on failure).
    pub async fn sign(
        &self,
        key: &ApiKey,
        kind: SignKind,
        opts: &SignOptions,
    ) -> Result<SignedDocument> {
        self.sign_with_profile(key, kind, opts, None, &SignContext::default())
            .await
            .map_err(Into::into)
    }

    /// Like [`sign`](Self::sign), with a profile supplying defaults and the signature level.
    pub async fn sign_with_profile(
        &self,
        key: &ApiKey,
        kind: SignKind,
        opts: &SignOptions,
        profile: Option<&SigningProfile>,
        ctx: &SignContext,
    ) -> std::result::Result<SignedDocument, SignError> {
        debug_assert_eq!(self.signing.config.storage, Storage::Memory);
        let mut o = opts.clone();
        let signing = profile.map(|p| {
            apply_profile(&mut o, kind, p);
            signing_for_level(&self.signing, &p.signature_level)
        });
        self.apply_logo(key, kind, &mut o).await;
        let server_cert = match self.authorize_signing(key, ctx, &mut o).await {
            Ok(cert) => cert,
            Err(e) => {
                // Not an attempt yet: the system is about to ask the user for the key.
                if !matches!(e, SignError::Key(KeyRefusal::Required)) {
                    self.audit_rejected(key, kind, ctx, &e).await;
                }
                return Err(e);
            }
        };
        let opts = &o;
        let result = signing
            .as_ref()
            .unwrap_or(&self.signing)
            .sign(kind, opts)
            .await;
        let (action, pages) = match kind {
            SignKind::Document => (
                AuditAction::SignDocument,
                result.as_ref().map_or(0, |s| s.pages_stamped as i32),
            ),
            // 1.x always records 1 page for the letterhead.
            SignKind::Membrete => (AuditAction::SignMembreteDocument, 1),
        };
        let (cert_subject, cert_serial) = match &result {
            Ok(s) => last_signer_cert(&s.bytes),
            Err(_) => (None, None),
        };
        let entry = NewAuditEntry {
            api_key_id: Some(key.id.clone()),
            action,
            pfx_domain: url_host(&opts.pfx_url),
            pdf_hash: result.as_ref().ok().map(|s| hex(&Sha256::digest(&s.bytes))),
            pages_stamped: pages,
            success: result.is_ok(),
            error: result.as_ref().err().map(ToString::to_string),
            details: AuditDetails {
                signer: ctx.signer.clone(),
                cert_subject,
                cert_serial,
                client_ip: ctx.client_ip.clone(),
                session_id: None,
            },
        };
        if let Err(e) = self.audit.record(entry).await {
            warn!("Error en audit log: {e}");
        }
        if let (Some(c), Ok(_)) = (&server_cert, &result) {
            let _ = self.certificates.touch(&c.id).await;
        }
        Ok(result?)
    }

    /// Everything that may refuse a signature before it starts; the server certificate it will use, if any.
    async fn authorize_signing(
        &self,
        key: &ApiKey,
        ctx: &SignContext,
        o: &mut SignOptions,
    ) -> std::result::Result<Option<ServerCertificate>, SignError> {
        if key.require_signer && ctx.signer.is_none() {
            return Err(DomainError::unauthenticated(
                "Este sistema requiere el usuario firmante (X-Signer-Token de Zitadel)",
            )
            .into());
        }
        // A UUID `certificate_id` is a server certificate (the server has no DNIe or OS store).
        if super::keys::is_uuid(o.certificate_id.trim()) {
            o.certificate_id = o.certificate_id.trim().to_ascii_lowercase();
            return self.use_server_certificate(ctx, o).await.map(Some);
        }
        self.authorize_pfx(key, &o.pfx_url).await?;
        Ok(None)
    }

    /// A refused signature is an event: the signature log (1.x) only has the ones that started.
    async fn audit_rejected(&self, key: &ApiKey, kind: SignKind, ctx: &SignContext, e: &SignError) {
        let action = match kind {
            SignKind::Document => AuditAction::SignDocument,
            SignKind::Membrete => AuditAction::SignMembreteDocument,
        };
        let actor = match ctx.signer {
            Some(_) => AuditActor::Signer,
            None => AuditActor::System,
        };
        self.audit_event(NewAuditEvent {
            action: action.as_str().into(),
            event: AuditEvent {
                actor: Some(actor),
                ..Default::default()
            },
            who: ctx.signer.clone(),
            api_key_id: Some(key.id.clone()),
            tenant_id: key.tenant_id.clone(),
            success: false,
            error: Some(e.to_string()),
            client_ip: ctx.client_ip.clone(),
        })
        .await;
    }

    pub(crate) async fn load(&self, doc: &Document) -> Result<Vec<u8>> {
        match doc {
            Document::Content(b) => Ok(b.clone()),
            Document::Url(url) => {
                info!("Descargando archivo desde: {url}");
                self.downloader.download(url).await
            }
        }
    }

    pub async fn list_signatures(&self, doc: &Document) -> Result<Vec<SignatureListing>> {
        signatures::list(&self.load(doc).await?)
    }

    pub async fn validate(&self, doc: &Document) -> Result<Vec<ValidatedSignature>> {
        self.validation.validate_bytes(&self.load(doc).await?).await
    }

    /// Certificate details of a remote `.pfx` (signs nothing).
    pub async fn pfx_details(&self, key: &ApiKey, url: &str, password: &str) -> Result<PfxDetails> {
        self.authorize_pfx(key, url).await?;
        if url.is_empty() {
            return Err(DomainError::invalid("pfx_url es requerido"));
        }
        let scheme = url
            .split_once(':')
            .map(|(s, _)| s.to_ascii_lowercase())
            .unwrap_or_default();
        if scheme != "http" && scheme != "https" {
            return Err(DomainError::invalid(format!(
                "Esquema de URL no permitido para PFX: '{scheme}'"
            )));
        }
        info!("Descargando PFX desde: {url}");
        let bytes = self.downloader.download(url).await?;
        self.pfx_bytes_details(&bytes, password)
    }

    /// Certificate details of a `.pfx` already in memory.
    pub fn pfx_bytes_details(&self, bytes: &[u8], password: &str) -> Result<PfxDetails> {
        // Like 1.x: an unreadable PFX is a resource error (500), not a parameter error.
        let signer = self
            .pkcs12
            .open(bytes, password)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let cert = ParsedCert::from_der(&signer.certificate_chain()[0].0)?;
        let now = self.clock.now_unix();
        let status = if now < cert.not_before() {
            CertificateStatus::NotYetValid
        } else if now > cert.not_after() {
            CertificateStatus::Expired
        } else {
            CertificateStatus::Valid
        };
        Ok(PfxDetails {
            subject: cert.subject_rfc4514(),
            issuer: cert.issuer_rfc4514(),
            serial_number: cert.serial_decimal(),
            not_before: cert.not_before(),
            not_after: cert.not_after(),
            is_ca: cert.is_ca(),
            status,
            checked_at: now,
        })
    }
}
