//! Receipts from systems without Zitadel: the signed PDF is checked here and recorded with the user the system declares.

use api_domain::{ApiKey, AuditAction, AuditDetails, NewAuditEntry, SignerIdentity};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::warn;

use super::ServerUseCases;
use super::client::SignContext;
use super::keys::hex;

/// User as the system knows it (its own login); not verified by the API.
#[derive(Debug, Clone, Default)]
pub struct DeclaredUser {
    pub id: String,
    pub name: String,
    pub dni: String,
}

/// What the API found in the newest signature of the reported PDF.
#[derive(Debug, Clone)]
pub struct ReceiptCheck {
    pub valid: bool,
    pub trusted: bool,
    pub signer_name: String,
    pub dni: String,
    pub subject: String,
    pub serial: String,
    /// `None` when the system declared no DNI.
    pub dni_matches: Option<bool>,
    pub problems: Vec<String>,
}

impl ServerUseCases {
    /// Verifies the newest signature and records it; a verified Zitadel user takes precedence over the declared one.
    pub async fn record_receipt(
        &self,
        key: &ApiKey,
        signed: &[u8],
        declared: DeclaredUser,
        ctx: &SignContext,
    ) -> Result<ReceiptCheck> {
        let results = self.validation.validate_bytes(signed).await?;
        let last = results
            .last()
            .ok_or_else(|| DomainError::invalid("El PDF no tiene firmas"))?;
        let l = &last.listing;
        let declared_dni = declared.dni.trim().to_string();
        let user_dni = ctx
            .signer
            .as_ref()
            .map_or(declared_dni.clone(), |s| s.dni.clone());
        let check = ReceiptCheck {
            valid: last.check.valid(),
            trusted: last.check.trusted,
            signer_name: l.name.clone(),
            dni: l.dni.clone(),
            subject: l.subject.clone(),
            serial: l.serial.clone(),
            dni_matches: (!user_dni.is_empty()).then(|| user_dni == l.dni),
            problems: last.check.problems.clone(),
        };
        let signer = ctx.signer.clone().or_else(|| {
            (!declared.id.trim().is_empty() || !declared_dni.is_empty()).then(|| SignerIdentity {
                subject: format!("declarado:{}", declared.id.trim()),
                name: declared.name.trim().to_string(),
                dni: declared_dni,
                ..Default::default()
            })
        });
        let ok = check.valid && check.trusted && check.dni_matches != Some(false);
        let error = (!ok).then(|| {
            let mut why = check.problems.clone();
            if !check.trusted {
                why.push("certificado no confiable".into());
            }
            if check.dni_matches == Some(false) {
                why.push(format!(
                    "el DNI del certificado ({}) no es el del usuario",
                    check.dni
                ));
            }
            why.join("; ")
        });
        let entry = NewAuditEntry {
            api_key_id: Some(key.id.clone()),
            action: AuditAction::AgentReceipt,
            pfx_domain: None,
            pdf_hash: Some(hex(&Sha256::digest(signed))),
            pages_stamped: 0,
            success: ok,
            error,
            details: AuditDetails {
                signer,
                cert_subject: Some(check.subject.clone()),
                cert_serial: Some(check.serial.clone()),
                client_ip: ctx.client_ip.clone(),
                session_id: None,
            },
        };
        if let Err(e) = self.audit.record(entry).await {
            warn!("Error en audit log: {e}");
        }
        Ok(check)
    }
}
