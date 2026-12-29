//! SGD ↔ tramitedoc sync: each entity's SGD (internal-only) pushes its status and manages its certificates with its system key.

use api_domain::{
    ApiKey, LOGO_KINDS, NewSgdStatus, ServerCertificate, ServerCertificateUpdate, SgdStatus, Tenant,
};
use td_domain::{DomainError, Result};
use tracing::info;

use super::keys::url_host;
use super::{ServerUseCases, UploadCertificate};

/// Largest `checks` object accepted (serialized JSON, bytes).
pub const MAX_SGD_CHECKS_BYTES: usize = 16 * 1024;
const MAX_SGD_VERSION_CHARS: usize = 200;
const MAX_SGD_URL_CHARS: usize = 2048;
/// Days ahead counted as "expiring soon".
const EXPIRING_DAYS: i64 = 30;

/// A key without an entity can't sync (the SGD always belongs to one).
pub const SGD_NO_TENANT: &str = "La credencial no pertenece a una entidad";

/// What an SGD reports (`PUT /api/sgd/status`).
#[derive(Debug, Clone, Default)]
pub struct SgdReport {
    pub version: String,
    /// `http(s)://` URL or empty.
    pub app_url: String,
    /// Serialized JSON object (empty = `{}`).
    pub checks: String,
    pub remote_ip: Option<String>,
}

/// Who provides the logo a system uses for a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoSource {
    /// The system's own logo.
    System,
    /// Inherited from its entity.
    Tenant,
}

impl LogoSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Tenant => "tenant",
        }
    }
}

/// Real (non-test) certificates of an entity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertificateCounts {
    pub total: usize,
    pub active: usize,
    /// Active, not expired yet, expiring within 30 days.
    pub expiring_30d: usize,
}

/// Answer to a status report: what tramitedoc knows about the system.
#[derive(Debug, Clone)]
pub struct SgdSync {
    pub tenant: Tenant,
    pub key: ApiKey,
    pub status: SgdStatus,
    /// Effective logo per kind present, in [`LOGO_KINDS`] order.
    pub logos: Vec<(&'static str, LogoSource)>,
    pub certificates: CertificateCounts,
    pub server_time: i64,
}

/// A system of an entity that reported, for the admin console.
#[derive(Debug, Clone)]
pub struct SgdSystem {
    pub key_name: String,
    pub status: SgdStatus,
}

/// A `.pfx` an SGD uploads for its entity.
#[derive(Debug, Clone)]
pub struct SgdCertificate {
    pub name: String,
    pub pfx: Vec<u8>,
    pub password: String,
    pub allowed_subjects: Vec<String>,
    pub key: Option<String>,
}

fn cert_not_found() -> DomainError {
    DomainError::not_found("Certificado no encontrado")
}

fn clean_version(raw: &str) -> Result<String> {
    let v = raw.trim();
    if v.chars().count() > MAX_SGD_VERSION_CHARS {
        return Err(DomainError::invalid(format!(
            "version no puede superar {MAX_SGD_VERSION_CHARS} caracteres"
        )));
    }
    Ok(v.to_string())
}

/// Empty, or an `http(s)://` URL with a host.
fn clean_app_url(raw: &str) -> Result<String> {
    let url = raw.trim();
    if url.is_empty() {
        return Ok(String::new());
    }
    let lower = url.to_ascii_lowercase();
    let ok = (lower.starts_with("http://") || lower.starts_with("https://"))
        && url.chars().count() <= MAX_SGD_URL_CHARS
        && !url.chars().any(char::is_whitespace)
        && url_host(url).is_some();
    if !ok {
        return Err(DomainError::invalid(
            "app_url debe ser una URL http:// o https:// (o vacía)",
        ));
    }
    Ok(url.to_string())
}

fn clean_checks(raw: &str) -> Result<String> {
    let checks = raw.trim();
    if checks.len() > MAX_SGD_CHECKS_BYTES {
        return Err(DomainError::invalid(format!(
            "checks no puede superar {} KB",
            MAX_SGD_CHECKS_BYTES / 1024
        )));
    }
    Ok(if checks.is_empty() { "{}" } else { checks }.to_string())
}

impl ServerUseCases {
    /// The key's entity, which must exist and be active.
    pub async fn sgd_tenant(&self, key: &ApiKey) -> Result<Tenant> {
        let id = key
            .tenant_id
            .as_deref()
            .ok_or_else(|| DomainError::forbidden(SGD_NO_TENANT))?;
        let tenant = self
            .tenants
            .get(id)
            .await?
            .ok_or_else(|| DomainError::forbidden(SGD_NO_TENANT))?;
        if !tenant.is_active {
            return Err(DomainError::forbidden(format!(
                "La entidad {:?} está desactivada",
                tenant.name
            )));
        }
        Ok(tenant)
    }

    /// Stores the system's status and returns what tramitedoc has for it (logos, certificates).
    pub async fn report_sgd_status(&self, key: &ApiKey, report: SgdReport) -> Result<SgdSync> {
        let tenant = self.sgd_tenant(key).await?;
        let status = self
            .sgd
            .upsert(NewSgdStatus {
                api_key_id: key.id.clone(),
                version: clean_version(&report.version)?,
                app_url: clean_app_url(&report.app_url)?,
                checks: clean_checks(&report.checks)?,
                remote_ip: report.remote_ip.filter(|ip| !ip.trim().is_empty()),
            })
            .await?;
        let own = self.logos.list(&key.id).await?;
        let inherited = self.tenant_logos.list(&tenant.id).await?;
        let logos = LOGO_KINDS
            .iter()
            .filter_map(|kind| {
                if own.iter().any(|l| l.kind == *kind) {
                    Some((*kind, LogoSource::System))
                } else if inherited.iter().any(|l| l.kind == *kind) {
                    Some((*kind, LogoSource::Tenant))
                } else {
                    None
                }
            })
            .collect();
        let now = self.now_micros();
        let soon = now + EXPIRING_DAYS * 86_400 * 1_000_000;
        let certs = self.tenant_real_certificates(&tenant.id).await?;
        let certificates = CertificateCounts {
            total: certs.len(),
            active: certs.iter().filter(|c| c.is_active).count(),
            expiring_30d: certs
                .iter()
                .filter(|c| c.is_active && c.not_after >= now && c.not_after <= soon)
                .count(),
        };
        Ok(SgdSync {
            tenant,
            key: key.clone(),
            status,
            logos,
            certificates,
            server_time: now,
        })
    }

    async fn tenant_real_certificates(&self, tenant_id: &str) -> Result<Vec<ServerCertificate>> {
        Ok(self
            .certificates
            .list()
            .await?
            .into_iter()
            .filter(|c| !c.is_test && c.tenant_id.as_deref() == Some(tenant_id))
            .collect())
    }

    /// The entity's real certificates, most recent first.
    pub async fn sgd_certificates(&self, key: &ApiKey) -> Result<Vec<ServerCertificate>> {
        let tenant = self.sgd_tenant(key).await?;
        self.tenant_real_certificates(&tenant.id).await
    }

    /// Same checks and sealing as an admin upload; always the key's entity, never a test certificate.
    pub async fn sgd_upload_certificate(
        &self,
        key: &ApiKey,
        req: SgdCertificate,
    ) -> Result<ServerCertificate> {
        let tenant = self.sgd_tenant(key).await?;
        let cert = self
            .upload_certificate(UploadCertificate {
                name: req.name,
                pfx: req.pfx,
                password: req.password,
                allowed_subjects: req.allowed_subjects,
                tenant: Some(tenant.id.clone()),
                is_test: false,
                key: req.key,
            })
            .await?;
        info!(
            "Certificado {} registrado por el sistema {} (entidad {})",
            cert.id, key.id, tenant.id
        );
        Ok(cert)
    }

    /// A real certificate of the key's entity; anything else is NotFound (doesn't reveal others).
    async fn sgd_certificate(&self, key: &ApiKey, id: &str) -> Result<ServerCertificate> {
        let tenant = self.sgd_tenant(key).await?;
        let cert = self.get_certificate(id).await?;
        if cert.is_test || cert.tenant_id.as_deref() != Some(tenant.id.as_str()) {
            return Err(cert_not_found());
        }
        Ok(cert)
    }

    /// Only name, `is_active`, `allowed_subjects` and the key: the entity and kind stay as they are.
    pub async fn sgd_update_certificate(
        &self,
        key: &ApiKey,
        id: &str,
        update: ServerCertificateUpdate,
    ) -> Result<ServerCertificate> {
        let cert = self.sgd_certificate(key, id).await?;
        let update = ServerCertificateUpdate {
            tenant_id: None,
            is_test: None,
            ..update
        };
        let updated = self.update_certificate(&cert.id, update).await?;
        info!(
            "Certificado {} actualizado por el sistema {}",
            cert.id, key.id
        );
        Ok(updated)
    }

    pub async fn sgd_delete_certificate(&self, key: &ApiKey, id: &str) -> Result<()> {
        let cert = self.sgd_certificate(key, id).await?;
        self.delete_certificate(&cert.id).await?;
        info!(
            "Certificado {} eliminado por el sistema {}",
            cert.id, key.id
        );
        Ok(())
    }

    /// Systems of an entity (UUID or slug) that reported, newest first.
    pub async fn sgd_systems(&self, tenant_ref: &str) -> Result<Vec<SgdSystem>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        let keys: Vec<ApiKey> = self
            .keys
            .list()
            .await?
            .into_iter()
            .filter(|k| k.tenant_id.as_deref() == Some(tenant.id.as_str()))
            .collect();
        let ids: Vec<String> = keys.iter().map(|k| k.id.clone()).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .sgd
            .list_for_keys(&ids)
            .await?
            .into_iter()
            .map(|status| SgdSystem {
                key_name: keys
                    .iter()
                    .find(|k| k.id == status.api_key_id)
                    .map(|k| k.name.clone())
                    .unwrap_or_default(),
                status,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_url_rules() {
        assert_eq!(clean_app_url("  ").unwrap(), "");
        assert_eq!(
            clean_app_url(" https://sgd.gore.gob.pe/app ").unwrap(),
            "https://sgd.gore.gob.pe/app"
        );
        assert!(clean_app_url("HTTP://10.0.0.5:8080").is_ok());
        for bad in [
            "sgd.gore.gob.pe",
            "ftp://x",
            "https://",
            "https://a b",
            "javascript:x",
        ] {
            assert!(clean_app_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_limit() {
        assert_eq!(clean_checks("").unwrap(), "{}");
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_SGD_CHECKS_BYTES));
        assert!(clean_checks(&big).is_err());
    }
}
