//! The entity's test certificates managed from its SGD: the console's, apart from the real ones so that no
//! system takes one for the other.

use api_domain::{ApiKey, ServerCertificate, ServerCertificateUpdate};
use td_domain::{DomainError, Result};
use tracing::info;

use crate::ServerUseCases;

impl ServerUseCases {
    /// Active or not, most recent first.
    pub async fn sgd_test_certificates(&self, key: &ApiKey) -> Result<Vec<ServerCertificate>> {
        let tenant = self.sgd_tenant(key).await?;
        self.list_certificates(Some(&tenant.id), Some(true)).await
    }

    /// See [`Self::generate_test_certificate`]; always for the key's entity.
    pub async fn sgd_generate_test_certificate(
        &self,
        key: &ApiKey,
        dni: &str,
        certificate_key: &str,
        replace: bool,
    ) -> Result<ServerCertificate> {
        let tenant = self.sgd_tenant(key).await?;
        self.generate_test_certificate(&tenant.id, dni, certificate_key, replace)
            .await
    }

    /// A test certificate of the key's entity; anything else is NotFound (doesn't reveal others).
    async fn sgd_test_certificate(&self, key: &ApiKey, id: &str) -> Result<ServerCertificate> {
        let tenant = self.sgd_tenant(key).await?;
        let cert = self.get_certificate(id).await?;
        if !cert.is_test || cert.tenant_id.as_deref() != Some(tenant.id.as_str()) {
            return Err(DomainError::not_found("Certificado no encontrado"));
        }
        Ok(cert)
    }

    /// Only name, `is_active` and the key: it stays a test certificate of its entity.
    pub async fn sgd_update_test_certificate(
        &self,
        key: &ApiKey,
        id: &str,
        update: ServerCertificateUpdate,
    ) -> Result<ServerCertificate> {
        let cert = self.sgd_test_certificate(key, id).await?;
        let update = ServerCertificateUpdate {
            name: update.name,
            is_active: update.is_active,
            key_hash: update.key_hash,
            ..Default::default()
        };
        self.update_certificate(&cert.id, update).await
    }

    pub async fn sgd_delete_test_certificate(&self, key: &ApiKey, id: &str) -> Result<()> {
        let cert = self.sgd_test_certificate(key, id).await?;
        self.delete_certificate(&cert.id).await?;
        info!(
            "Certificado de prueba {} eliminado por el sistema {}",
            cert.id, key.id
        );
        Ok(())
    }
}
