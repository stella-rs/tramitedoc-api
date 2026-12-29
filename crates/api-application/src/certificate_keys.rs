//! The key that protects a server certificate: hashed when set, checked on every signature.

use api_domain::{KeyRefusal, MAX_CERTIFICATE_KEY, MIN_CERTIFICATE_KEY, ServerCertificate};
use td_domain::{DomainError, Result};
use tracing::warn;

use crate::ServerUseCases;
use crate::client::SignError;

impl ServerUseCases {
    /// Hash of a new key (`None`: none was given). It is taken as typed, spaces included.
    pub async fn hash_certificate_key(&self, key: Option<&str>) -> Result<Option<String>> {
        let Some(key) = key else {
            return Ok(None);
        };
        let length = key.chars().count();
        if !(MIN_CERTIFICATE_KEY..=MAX_CERTIFICATE_KEY).contains(&length) || key.trim().is_empty() {
            return Err(DomainError::invalid(format!(
                "La clave del certificado debe tener entre {MIN_CERTIFICATE_KEY} y {MAX_CERTIFICATE_KEY} caracteres"
            )));
        }
        self.key_hasher.hash(key).await.map(Some)
    }

    /// Call it only once the caller may use the certificate: failures lock it for everyone.
    pub(crate) async fn check_certificate_key(
        &self,
        cert: &ServerCertificate,
        key: Option<&str>,
    ) -> std::result::Result<(), SignError> {
        let Some(state) = self.certificates.key_state(&cert.id).await? else {
            return Ok(());
        };
        if let Some(locked) = state.locked(self.now_micros()) {
            return Err(locked.into());
        }
        let key = key.filter(|k| !k.is_empty()).ok_or(KeyRefusal::Required)?;
        // Longer than any valid one: a failure like the others, without hashing it.
        let matches = key.chars().count() <= MAX_CERTIFICATE_KEY
            && self.key_hasher.verify(key, &state.hash).await?;
        let settled = self
            .certificates
            .settle_key(&cert.id, matches, self.now_micros())
            .await?;
        if let Err(refusal) = settled {
            warn!("Clave incorrecta en el certificado {}", cert.id);
            return Err(refusal.into());
        }
        Ok(())
    }
}
