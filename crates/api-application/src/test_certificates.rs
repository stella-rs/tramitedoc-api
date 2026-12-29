//! Generates test certificates for the entity's SGD users (`is_test`: console tests only).

use api_domain::{ServerCertificate, TEST_CA_NAME, TestCertificateRequest};
use td_domain::{DomainError, Result};
use tracing::info;

use crate::keys::hex;
use crate::{ServerUseCases, UploadCertificate};

const VALID_SECS: i64 = 365 * 24 * 3600;
/// Tolerance for clocks behind this server's.
const BACKDATE_SECS: i64 = 3600;
/// Goes before the holder's name, so the stamp of a test never passes for a real signature of that person.
const TEST_PREFIX: &str = "PRUEBA";

impl ServerUseCases {
    /// One for the SGD user with that DNI, protected with `key`; `Conflict` if they already have one in force,
    /// unless `replace`: then the ones generated before are deleted (never an uploaded one).
    pub async fn generate_test_certificate(
        &self,
        tenant_ref: &str,
        dni: &str,
        key: &str,
        replace: bool,
    ) -> Result<ServerCertificate> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let dni = dni.trim();
        let user = self
            .tenant_users
            .list(&tenant.id)
            .await?
            .into_iter()
            .find(|u| u.dni == dni)
            .ok_or_else(|| DomainError::not_found("La entidad no tiene un usuario con ese DNI"))?;
        if dni.len() != 8 || !dni.bytes().all(|c| c.is_ascii_digit()) {
            return Err(DomainError::invalid(
                "Solo se generan certificados de prueba para DNI de 8 dígitos",
            ));
        }
        let now = self.clock.now_unix();
        let current = self.tenant_test_certificates(&tenant.id).await?;
        if !replace
            && current
                .iter()
                .any(|c| c.dni == dni && c.not_after > now * 1_000_000)
        {
            return Err(DomainError::conflict(
                "El usuario ya tiene un certificado de prueba vigente",
            ));
        }
        let mut secret = [0u8; 24];
        self.random.fill(&mut secret)?;
        let password = hex(&secret);
        let pfx = self.test_ca.issue(&TestCertificateRequest {
            full_name: format!("{TEST_PREFIX} {}", user.full_name),
            dni: user.dni,
            not_before: now - BACKDATE_SECS,
            not_after: now + VALID_SECS,
            password: password.clone(),
        })?;
        let cert = self
            .upload_certificate(UploadCertificate {
                name: user.full_name,
                pfx,
                password,
                allowed_subjects: Vec::new(),
                tenant: Some(tenant.id.clone()),
                is_test: true,
                key: Some(key.to_string()),
            })
            .await?;
        // Only once the new one is stored: a failure never leaves the user without any.
        if replace {
            for old in self.certificates.list().await?.iter().filter(|c| {
                c.id != cert.id
                    && c.is_test
                    && c.dni == cert.dni
                    && c.tenant_id.as_deref() == Some(tenant.id.as_str())
                    && c.issuer.contains(TEST_CA_NAME)
            }) {
                self.certificates.delete(&old.id).await?;
            }
        }
        info!(
            "Certificado de prueba generado: {} (entidad {})",
            cert.id, tenant.id
        );
        Ok(cert)
    }
}
