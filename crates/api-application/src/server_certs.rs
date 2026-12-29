//! Server certificates: admins upload a `.pfx` (sealed with the master key); their owners sign with them.

use api_domain::{
    NewServerCertificate, ServerCertificate, ServerCertificateUpdate, SignerIdentity, StepUpReason,
    StepUpRequired,
};
use td_application::SignOptions;
use td_domain::model::CertificateDer;
use td_domain::{DomainError, Result};
use td_pades::validate::{Dss, build_chain, revocation};
use td_x509::ParsedCert;
use td_x509::ocsp::Status;
use td_x509::path::PathOutcome;
use tracing::warn;

use super::ServerUseCases;
use super::client::{SignContext, SignError};
use super::keys::is_uuid;

/// A `.pfx` an admin registers.
#[derive(Debug, Clone)]
pub struct UploadCertificate {
    pub name: String,
    pub pfx: Vec<u8>,
    pub password: String,
    pub allowed_subjects: Vec<String>,
    /// Entity (UUID or slug) whose users may use it; `None` = users of the global issuer.
    pub tenant: Option<String>,
    /// Console test runs only (chain trust not required); needs `tenant`.
    pub is_test: bool,
    /// Asked on every signature (only its hash is stored); `None` = signs without one.
    pub key: Option<String>,
}

fn not_found() -> DomainError {
    DomainError::not_found("Certificado no encontrado")
}

fn test_needs_tenant() -> DomainError {
    DomainError::invalid("Un certificado de prueba debe pertenecer a una entidad")
}

/// Message when a test certificate reaches a real signing path.
pub(crate) const TEST_CERT_FORBIDDEN: &str = "Es un certificado de prueba: solo sirve para las pruebas de la consola, no para firmar documentos";

/// `[password length u32 BE][password][pfx]`, the plaintext that gets sealed.
pub(crate) fn pack(password: &str, pfx: &[u8]) -> Vec<u8> {
    let mut out = (password.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(password.as_bytes());
    out.extend_from_slice(pfx);
    out
}

fn unpack(plain: &[u8]) -> Result<(String, Vec<u8>)> {
    let bad = || DomainError::internal("certificado cifrado ilegible");
    let len = u32::from_be_bytes(
        plain
            .get(..4)
            .ok_or_else(bad)?
            .try_into()
            .map_err(|_| bad())?,
    ) as usize;
    let pw = plain.get(4..4 + len).ok_or_else(bad)?;
    let password = String::from_utf8(pw.to_vec()).map_err(|_| bad())?;
    Ok((password, plain[4 + len..].to_vec()))
}

impl ServerUseCases {
    /// Current, trusted and not revoked (revocation unknown is allowed with a warning).
    async fn check_certificate(&self, chain: &[CertificateDer]) -> Result<ParsedCert> {
        let leaf_der = chain
            .first()
            .ok_or_else(|| DomainError::invalid("el .pfx no trae certificado"))?;
        let leaf = ParsedCert::from_der(&leaf_der.0)?;
        let now = self.clock.now_unix();
        if !leaf.is_valid_at(now) {
            return Err(DomainError::forbidden(
                "El certificado está vencido o todavía no es válido",
            ));
        }
        let ctx = self.validation.context().await;
        let mut pool: Vec<ParsedCert> = chain[1..]
            .iter()
            .filter_map(|c| ParsedCert::from_der(&c.0).ok())
            .collect();
        let PathOutcome::Trusted(path) = build_chain(&leaf, &mut pool, &ctx, now).await else {
            return Err(DomainError::forbidden(
                "El certificado no es de una entidad de confianza",
            ));
        };
        if let Some(issuer) = path.get(1) {
            match revocation(&leaf, issuer, &Dss::default(), &ctx).await.0 {
                Status::Revoked(_) => {
                    return Err(DomainError::forbidden("El certificado está revocado"));
                }
                Status::Unknown => warn!(
                    "Revocación desconocida para {}; se permite",
                    leaf.subject_rfc4514()
                ),
                Status::Good => {}
            }
        }
        Ok(leaf)
    }

    pub async fn upload_certificate(&self, req: UploadCertificate) -> Result<ServerCertificate> {
        if req.name.trim().is_empty() {
            return Err(DomainError::invalid("name es requerido"));
        }
        let tenant_id = self.tenant_id_of(req.tenant.as_deref()).await?;
        if req.is_test && tenant_id.is_none() {
            return Err(test_needs_tenant());
        }
        let signer = self
            .pkcs12
            .open(&req.pfx, &req.password)
            .map_err(|e| DomainError::invalid(format!("No se pudo abrir el .pfx: {e}")))?;
        let chain = signer.certificate_chain();
        // A test certificate usually comes from a test CA: never trusted, never used for real signatures.
        let leaf = if req.is_test {
            let der = chain
                .first()
                .ok_or_else(|| DomainError::invalid("el .pfx no trae certificado"))?;
            ParsedCert::from_der(&der.0)?
        } else {
            self.check_certificate(chain).await?
        };
        let key_hash = self.hash_certificate_key(req.key.as_deref()).await?;
        let sealed = self.vault.seal(&pack(&req.password, &req.pfx))?;
        self.certificates
            .insert(NewServerCertificate {
                name: req.name.trim().to_string(),
                subject: leaf.subject_human(),
                issuer: leaf.issuer_human(),
                serial: leaf.serial_decimal(),
                dni: td_x509::dni::of_cert(&leaf),
                not_before: leaf.not_before() * 1_000_000,
                not_after: leaf.not_after() * 1_000_000,
                allowed_subjects: clean(req.allowed_subjects),
                tenant_id,
                is_test: req.is_test,
                key_hash,
                sealed,
            })
            .await
    }

    /// Every certificate, or only those of an entity (UUID or slug) and/or of one kind (test or real).
    pub async fn list_certificates(
        &self,
        tenant: Option<&str>,
        is_test: Option<bool>,
    ) -> Result<Vec<ServerCertificate>> {
        let tenant_id = self.tenant_id_of(tenant).await?;
        Ok(self
            .certificates
            .list()
            .await?
            .into_iter()
            .filter(|c| tenant_id.is_none() || c.tenant_id == tenant_id)
            .filter(|c| is_test.is_none_or(|t| c.is_test == t))
            .collect())
    }

    /// Active test certificates of an entity (by id), most recent first.
    pub(crate) async fn tenant_test_certificates(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ServerCertificate>> {
        Ok(self
            .certificates
            .list()
            .await?
            .into_iter()
            .filter(|c| c.is_test && c.is_active && c.tenant_id.as_deref() == Some(tenant_id))
            .collect())
    }

    /// Active test certificates of an entity (UUID or slug), for the console.
    pub async fn test_certificates_of(&self, tenant_ref: &str) -> Result<Vec<ServerCertificate>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.tenant_test_certificates(&tenant.id).await
    }

    /// The decrypted (password, `.pfx`) of a stored certificate.
    pub(crate) async fn unseal(&self, id: &str) -> Result<(String, Vec<u8>)> {
        let sealed = self.certificates.sealed(id).await?.ok_or_else(not_found)?;
        unpack(&self.vault.open(&sealed)?)
    }

    pub async fn get_certificate(&self, id: &str) -> Result<ServerCertificate> {
        if !is_uuid(id) {
            return Err(not_found());
        }
        self.certificates.get(id).await?.ok_or_else(not_found)
    }

    pub async fn update_certificate(
        &self,
        id: &str,
        mut update: ServerCertificateUpdate,
    ) -> Result<ServerCertificate> {
        let current = self.get_certificate(id).await?;
        update.allowed_subjects = update.allowed_subjects.map(clean);
        if let Some(Some(reference)) = &update.tenant_id {
            update.tenant_id = Some(self.tenant_id_of(Some(reference)).await?);
        }
        if update.name.as_deref().is_some_and(|n| n.trim().is_empty()) {
            return Err(DomainError::invalid("name no puede estar vacío"));
        }
        let is_test = update.is_test.unwrap_or(current.is_test);
        let tenant_id = update.tenant_id.clone().unwrap_or(current.tenant_id);
        if is_test && tenant_id.is_none() {
            return Err(test_needs_tenant());
        }
        // Turning a test certificate into a real one: it must pass the checks a real upload does.
        if current.is_test && !is_test {
            let (password, pfx) = self.unseal(id).await?;
            let opened = self.pkcs12.open(&pfx, &password)?;
            self.check_certificate(opened.certificate_chain()).await?;
        }
        self.certificates
            .update(id, &update)
            .await?
            .ok_or_else(not_found)
    }

    pub async fn delete_certificate(&self, id: &str) -> Result<()> {
        self.get_certificate(id).await?;
        self.certificates.delete(id).await.map(|_| ())
    }

    /// Active certificates the user may sign with (their DNI or allowed explicitly).
    pub async fn certificates_for(
        &self,
        signer: &SignerIdentity,
    ) -> Result<Vec<ServerCertificate>> {
        Ok(self
            .certificates
            .list()
            .await?
            .into_iter()
            .filter(|c| c.is_active && !c.is_test && c.usable_by(signer))
            .collect())
    }

    /// Step-up required for a server certificate: second factor, logged in within `max_auth_age_secs`.
    pub(crate) fn step_up_for(&self, signer: &SignerIdentity) -> Option<StepUpRequired> {
        let max_age = self.max_auth_age_secs as i64 * 1_000_000;
        let reason = if !signer.mfa {
            StepUpReason::MfaRequired
        } else if signer
            .auth_time
            .is_none_or(|t| self.now_micros() - t > max_age)
        {
            StepUpReason::ReauthRequired
        } else {
            return None;
        };
        Some(StepUpRequired {
            reason,
            max_age_secs: self.max_auth_age_secs,
        })
    }

    /// Recent second factor, the user's certificate, its key, still valid: fills `opts` with the `.pfx`.
    pub(crate) async fn use_server_certificate(
        &self,
        ctx: &SignContext,
        opts: &mut SignOptions,
    ) -> std::result::Result<ServerCertificate, SignError> {
        let signer = ctx.signer.as_ref().ok_or_else(|| {
            DomainError::unauthenticated(
                "Firmar con un certificado del servidor requiere el usuario (X-Signer-Token)",
            )
        })?;
        if let Some(step_up) = self.step_up_for(signer) {
            return Err(step_up.into());
        }
        let cert = self.get_certificate(&opts.certificate_id).await?;
        if cert.is_test {
            return Err(DomainError::forbidden(TEST_CERT_FORBIDDEN).into());
        }
        if !cert.is_active {
            return Err(DomainError::forbidden("El certificado está desactivado").into());
        }
        if !cert.usable_by(signer) {
            return Err(DomainError::forbidden("El certificado no pertenece al usuario").into());
        }
        self.check_certificate_key(&cert, ctx.certificate_key.as_deref())
            .await?;
        let (password, pfx) = self.unseal(&cert.id).await?;
        let opened = self.pkcs12.open(&pfx, &password)?;
        self.check_certificate(opened.certificate_chain()).await?;
        opts.pfx_content = Some(pfx);
        opts.pfx_password = password;
        opts.pfx_url.clear();
        opts.certificate_id.clear();
        Ok(cert)
    }
}

fn clean(subjects: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = subjects
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_round_trip() {
        let (pw, pfx) = unpack(&pack("clave ñ", b"\x30\x82pfx")).unwrap();
        assert_eq!(
            (pw.as_str(), pfx.as_slice()),
            ("clave ñ", &b"\x30\x82pfx"[..])
        );
        assert!(unpack(b"\x00\x00\x00\x09ab").is_err());
    }
}
