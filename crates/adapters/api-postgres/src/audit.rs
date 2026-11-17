//! `sign_audit`: 1.x columns plus the 2.x signer, certificate and session ones.

use api_domain::BoxFuture;
use api_domain::*;
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{Postgres, db, micros};

/// 2.x columns; a row without `sub` has no signer (1.x or a system without users).
fn details_row(r: &PgRow) -> std::result::Result<AuditDetails, sqlx::Error> {
    let sub: Option<String> = r.try_get("sub")?;
    let text = |c: &str| -> std::result::Result<String, sqlx::Error> {
        Ok(r.try_get::<Option<String>, _>(c)?.unwrap_or_default())
    };
    let signer = match sub {
        Some(subject) => Some(SignerIdentity {
            subject,
            name: text("signer_name")?,
            email: text("signer_email")?,
            dni: text("signer_dni")?,
            mfa: r.try_get::<Option<bool>, _>("signer_mfa")?.unwrap_or(false),
            auth_time: None,
            tenant_id: None,
        }),
        None => None,
    };
    Ok(AuditDetails {
        signer,
        cert_subject: r.try_get("cert_subject")?,
        cert_serial: r.try_get("cert_serial")?,
        client_ip: r.try_get("client_ip")?,
        session_id: r.try_get("session_id")?,
    })
}

impl AuditLog for Postgres {
    fn record(&self, e: NewAuditEntry) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let d = &e.details;
            let signer = d.signer.as_ref();
            sqlx::query(
                "INSERT INTO sign_audit \
                   (api_key_id, action, pfx_domain, pdf_hash, pages_stamped, success, error, \
                    sub, signer_name, signer_email, signer_dni, signer_mfa, \
                    cert_subject, cert_serial, client_ip, session_id) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::uuid)",
            )
            .bind(e.api_key_id.as_deref())
            .bind(e.action.as_str())
            .bind(e.pfx_domain.as_deref())
            .bind(e.pdf_hash.as_deref())
            .bind(e.pages_stamped)
            .bind(e.success)
            .bind(e.error.as_deref())
            .bind(signer.map(|u| u.subject.as_str()))
            .bind(signer.map(|u| u.name.as_str()))
            .bind(signer.map(|u| u.email.as_str()))
            .bind(signer.map(|u| u.dni.as_str()))
            .bind(signer.map(|u| u.mfa))
            .bind(d.cert_subject.as_deref())
            .bind(d.cert_serial.as_deref())
            .bind(d.client_ip.as_deref())
            .bind(d.session_id.as_deref())
            .execute(&self.pool)
            .await
            .map_err(db)?;
            Ok(())
        })
    }

    fn list(&self, limit: i64, offset: i64) -> BoxFuture<'_, Result<Vec<AuditEntry>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT s.id, s.api_key_id::text AS api_key_id, k.name AS key_name, \
                        s.action, s.pfx_domain, s.pdf_hash, s.pages_stamped, s.success, \
                        s.error, s.ts, s.sub, s.signer_name, s.signer_email, s.signer_dni, \
                        s.signer_mfa, s.cert_subject, s.cert_serial, s.client_ip, \
                        s.session_id::text AS session_id \
                 FROM sign_audit s LEFT JOIN api_keys k ON k.id = s.api_key_id \
                 ORDER BY s.ts DESC, s.id DESC LIMIT $1 OFFSET $2",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
            rows.iter()
                .map(|r| {
                    Ok(AuditEntry {
                        id: r.try_get("id")?,
                        api_key_id: r.try_get("api_key_id")?,
                        key_name: r.try_get("key_name")?,
                        action: r.try_get("action")?,
                        pfx_domain: r.try_get("pfx_domain")?,
                        pdf_hash: r.try_get("pdf_hash")?,
                        pages_stamped: r.try_get("pages_stamped")?,
                        success: r.try_get("success")?,
                        error: r.try_get("error")?,
                        details: details_row(r)?,
                        time: micros(r.try_get("ts")?),
                    })
                })
                .collect::<std::result::Result<_, sqlx::Error>>()
                .map_err(db)
        })
    }
}
