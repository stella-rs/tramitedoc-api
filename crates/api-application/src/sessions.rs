//! DNIe sign sessions: created by a system, completed by the agent with a one-time ticket, polled by the system.

use api_domain::{
    ApiKey, AuditAction, AuditDetails, NewAuditEntry, SessionOptions, SessionStatus, SignSession,
    SignerIdentity,
};
use sha2::{Digest, Sha256};
use td_domain::{DomainError, Result};
use tracing::warn;

use super::client::SignContext;
use super::keys::{hex, is_uuid};
use super::session_layout::{check_layout, expected_signatures};
use super::{Document, ServerUseCases};

pub const SESSION_TICKET_PREFIX: &str = "tds_";
/// How long the signed result (or the failure) stays available to the system.
const RESULT_TTL_SECS: u64 = 600;
/// Guard against two agents completing the same session at once.
const COMPLETION_TTL_SECS: u64 = 120;

/// What a system asks to have signed with the user's DNIe.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub document: Document,
    pub filename: String,
    pub options: SessionOptions,
}

/// A created session and the ticket the user's agent presents (returned once, never stored).
#[derive(Debug, Clone)]
pub struct SessionTicket {
    pub session: SignSession,
    pub ticket: String,
}

fn not_found() -> DomainError {
    DomainError::not_found("Sesión de firma no encontrada o vencida")
}

fn uuid_from(bytes: [u8; 16]) -> String {
    let h = hex(&bytes);
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

impl ServerUseCases {
    /// Prepares a session for the Zitadel user, who must have a DNI to sign with their DNIe.
    pub async fn create_session(
        &self,
        key: &ApiKey,
        signer: Option<SignerIdentity>,
        req: NewSession,
    ) -> Result<SessionTicket> {
        let signer = signer.ok_or_else(|| {
            DomainError::unauthenticated("La firma con DNIe requiere el usuario (X-Signer-Token)")
        })?;
        if signer.dni.trim().is_empty() {
            return Err(DomainError::forbidden(
                "El usuario no tiene DNI registrado en Zitadel: no puede firmar con DNIe",
            ));
        }
        if req.filename.trim().is_empty() {
            return Err(DomainError::invalid("filename es requerido"));
        }
        let mut options = req.options;
        check_layout(&mut options)?;
        let original = self.load(&req.document).await?;
        let pages = td_pades::PdfDocument::parse(&original)?.page_count();
        let expected = expected_signatures(&options, pages)?;

        if !options.stamp_style.trim().is_empty() {
            options.stamp_style = super::profiles::check_stamp_style(&options.stamp_style)?;
        }
        // Resolved now: the agent gets the system's logo inline (`logo_png_base64`).
        if options.logo_png.is_none() {
            let kind = if options.membrete {
                td_application::SignKind::Membrete
            } else {
                td_application::SignKind::Document
            };
            let mut probe = td_application::SignOptions {
                stamp_style: options.stamp_style.clone(),
                visto_bueno: options.visto_bueno,
                logo_url: options.logo_url.clone(),
                ..Default::default()
            };
            self.apply_logo(key, kind, &mut probe).await;
            options.logo_png = probe.logo_content;
            options.logo_label = probe.logo_label;
        }

        let mut id = [0u8; 16];
        let mut secret = [0u8; 32];
        self.random.fill(&mut id)?;
        self.random.fill(&mut secret)?;
        let ticket = format!("{SESSION_TICKET_PREFIX}{}", hex(&secret));
        let now = self.now_micros();
        let session = SignSession {
            id: uuid_from(id),
            api_key_id: key.id.clone(),
            ticket_hash: hex(&Sha256::digest(ticket.as_bytes())),
            signer,
            filename: req.filename,
            options,
            original_hash: hex(&Sha256::digest(&original)),
            expected_signatures: expected,
            status: SessionStatus::Pending,
            error: None,
            created_at: now,
            expires_at: now + self.session_ttl_secs as i64 * 1_000_000,
        };
        self.sessions
            .create(&session, &original, self.session_ttl_secs)
            .await?;
        Ok(SessionTicket { session, ticket })
    }

    /// Pending session the ticket opens (agent side).
    async fn ticket_session(&self, id: &str, ticket: &str) -> Result<SignSession> {
        if !is_uuid(id) {
            return Err(not_found());
        }
        let session = self.sessions.get(id).await?.ok_or_else(not_found)?;
        let hash = hex(&Sha256::digest(ticket.as_bytes()));
        if !constant_eq(hash.as_bytes(), session.ticket_hash.as_bytes()) {
            return Err(DomainError::unauthenticated("Ticket de firma inválido"));
        }
        if session.status != SessionStatus::Pending || session.expires_at < self.now_micros() {
            return Err(DomainError::conflict(
                "La sesión de firma ya no está pendiente",
            ));
        }
        Ok(session)
    }

    /// Session and original PDF for the agent.
    /// The pending session for the agent; `agent_protocol` is what the agent declares
    /// (`X-Tramitedoc-Session-Protocol`, 1 when absent).
    pub async fn session_document(
        &self,
        id: &str,
        ticket: &str,
        agent_protocol: u32,
    ) -> Result<(SignSession, Vec<u8>)> {
        let session = self.ticket_session(id, ticket).await?;
        if agent_protocol < session.options.required_protocol() {
            return Err(DomainError::conflict(
                "Esta firma (membrete o varias posiciones) necesita una versión más reciente de \
                 tramitedoc-agent: actualiza el agente y vuelve a firmar",
            ));
        }
        let original = self.sessions.original(id).await?.ok_or_else(not_found)?;
        Ok((session, original))
    }

    /// Verifies the agent's signed PDF; the session ends signed or failed either way.
    pub async fn complete_session(
        &self,
        id: &str,
        ticket: &str,
        signed: Vec<u8>,
        ctx: &SignContext,
    ) -> Result<SignSession> {
        let mut session = self.ticket_session(id, ticket).await?;
        if !self
            .sessions
            .claim_completion(id, COMPLETION_TTL_SECS)
            .await?
        {
            return Err(DomainError::conflict(
                "La sesión de firma ya se está completando",
            ));
        }
        let original = self.sessions.original(id).await?.ok_or_else(not_found)?;
        let verdict = self.verify_session_pdf(&session, &original, &signed).await;
        let (cert_subject, cert_serial) = super::client::last_signer_cert(&signed);
        let (stored, error) = match &verdict {
            Ok(()) => (Some(signed.as_slice()), None),
            Err(e) => (None, Some(e.to_string())),
        };
        session.status = if verdict.is_ok() {
            SessionStatus::Signed
        } else {
            SessionStatus::Failed
        };
        session.error = error.clone();
        self.sessions
            .finish(&session, stored, RESULT_TTL_SECS)
            .await?;
        let entry = NewAuditEntry {
            api_key_id: Some(session.api_key_id.clone()),
            action: AuditAction::SignSession,
            pfx_domain: None,
            pdf_hash: verdict.is_ok().then(|| hex(&Sha256::digest(&signed))),
            pages_stamped: if verdict.is_ok() {
                session.expected_signatures as i32
            } else {
                0
            },
            success: verdict.is_ok(),
            error,
            details: AuditDetails {
                signer: Some(session.signer.clone()),
                cert_subject,
                cert_serial,
                client_ip: ctx.client_ip.clone(),
                session_id: Some(session.id.clone()),
            },
        };
        if let Err(e) = self.audit.record(entry).await {
            warn!("Error en audit log: {e}");
        }
        verdict.map(|()| session)
    }

    /// The original untouched, exactly the expected new signatures, valid, trusted and from the user's DNI.
    async fn verify_session_pdf(
        &self,
        s: &SignSession,
        original: &[u8],
        signed: &[u8],
    ) -> Result<()> {
        if signed.len() <= original.len() || !signed.starts_with(original) {
            return Err(DomainError::forbidden(
                "El PDF firmado no conserva el documento original (se esperaba una actualización incremental)",
            ));
        }
        let before: Vec<String> = td_application::signatures::list(original)?
            .into_iter()
            .map(|l| l.field_name)
            .collect();
        let results = self.validation.validate_bytes(signed).await?;
        let added: Vec<_> = results
            .iter()
            .filter(|r| !before.contains(&r.listing.field_name))
            .collect();
        if added.len() != s.expected_signatures {
            return Err(DomainError::forbidden(format!(
                "Se esperaban {} firmas nuevas y el PDF trae {}",
                s.expected_signatures,
                added.len()
            )));
        }
        for r in added {
            if !r.check.valid() {
                return Err(DomainError::forbidden(format!(
                    "La firma {} no es válida: {}",
                    r.listing.field_name,
                    r.check.problems.join("; ")
                )));
            }
            if !r.check.trusted {
                return Err(DomainError::forbidden(format!(
                    "El certificado de {} no es de una entidad de confianza",
                    r.listing.name
                )));
            }
            if r.listing.dni != s.signer.dni {
                return Err(DomainError::forbidden(format!(
                    "El certificado pertenece al DNI {}, no al usuario ({})",
                    if r.listing.dni.is_empty() {
                        "desconocido"
                    } else {
                        &r.listing.dni
                    },
                    s.signer.dni
                )));
            }
        }
        Ok(())
    }

    /// The system's own session (another key's id answers not found).
    pub async fn session_status(&self, key: &ApiKey, id: &str) -> Result<SignSession> {
        if !is_uuid(id) {
            return Err(not_found());
        }
        self.sessions
            .get(id)
            .await?
            .filter(|s| s.api_key_id == key.id)
            .ok_or_else(not_found)
    }

    /// Signed PDF of a completed session.
    pub async fn session_result(&self, key: &ApiKey, id: &str) -> Result<(SignSession, Vec<u8>)> {
        let session = self.session_status(key, id).await?;
        if session.status != SessionStatus::Signed {
            return Err(DomainError::conflict(format!(
                "La sesión está {}: todavía no hay documento firmado",
                session.status.as_str()
            )));
        }
        let signed = self.sessions.signed(id).await?.ok_or_else(not_found)?;
        Ok((session, signed))
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
