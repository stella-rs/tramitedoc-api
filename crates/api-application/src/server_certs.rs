//! Server certificates: admins upload a `.pfx` (sealed with the master key); Zitadel users sign with the ones that belong to them.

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
}

fn not_found() -> DomainError {
    DomainError::not_found("Certificado no encontrado")
}

/// `[password length u32 BE][password][pfx]`, the plaintext that gets sealed.
fn pack(password: &str, pfx: &[u8]) -> Vec<u8> {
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
        let signer = self
            .pkcs12
            .open(&req.pfx, &req.password)
            .map_err(|e| DomainError::invalid(format!("No se pudo abrir el .pfx: {e}")))?;
        let leaf = self.check_certificate(signer.certificate_chain()).await?;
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
                sealed,
            })
            .await
    }

    /// Every certificate, or only those of an entity (UUID or slug).
    pub async fn list_certificates(&self, tenant: Option<&str>) -> Result<Vec<ServerCertificate>> {
        let all = self.certificates.list().await?;
        match self.tenant_id_of(tenant).await? {
            Some(id) => Ok(all
                .into_iter()
                .filter(|c| c.tenant_id.as_deref() == Some(id.as_str()))
                .collect()),
            None => Ok(all),
        }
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
        self.get_certificate(id).await?;
        update.allowed_subjects = update.allowed_subjects.map(clean);
        if let Some(Some(reference)) = &update.tenant_id {
            update.tenant_id = Some(self.tenant_id_of(Some(reference)).await?);
        }
        if update.name.as_deref().is_some_and(|n| n.trim().is_empty()) {
            return Err(DomainError::invalid("name no puede estar vacío"));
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
            .filter(|c| c.is_active && c.usable_by(signer))
            .collect())
    }

    /// Step-up a signer needs before using a server certificate: a second factor, logged in within `max_auth_age_secs`.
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

    /// Recent second factor, the user's certificate, still valid: fills `opts` with the `.pfx`.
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
        if !cert.is_active {
            return Err(DomainError::forbidden("El certificado está desactivado").into());
        }
        if !cert.usable_by(signer) {
            return Err(DomainError::forbidden("El certificado no pertenece al usuario").into());
        }
        let sealed = self
            .certificates
            .sealed(&cert.id)
            .await?
            .ok_or_else(not_found)?;
        let (password, pfx) = unpack(&self.vault.open(&sealed)?)?;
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
