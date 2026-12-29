//! `sign_audit`: 1.x columns, the 2.x signer, certificate and session ones, and the events (`kind = 'event'`).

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

/// Rows an [`AuditFilter`] selects; `$1`–`$5` are bound by `bind_filter!`.
const FROM_FILTERED: &str = "FROM sign_audit s \
     LEFT JOIN api_keys k ON k.id = s.api_key_id \
     LEFT JOIN tenants t ON t.id = s.tenant_id \
     WHERE ($1::text IS NULL OR s.kind = $1) \
       AND ($2::uuid IS NULL OR s.tenant_id = $2::uuid) \
       AND ($3::text IS NULL OR s.action = $3) \
       AND ($4::boolean IS NULL OR s.success = $4) \
       AND ($5::text IS NULL OR position(lower($5) IN lower(concat_ws(' ', \
            s.action, k.name, t.name, s.error, s.pdf_hash, s.pfx_domain, s.cert_subject, s.sub, \
            s.signer_name, s.signer_email, s.signer_dni, s.target_id, s.target_name, s.detail))) > 0)";

macro_rules! bind_filter {
    ($query:expr, $f:expr) => {
        $query
            .bind(match $f.kind {
                AuditKind::Signatures => Some("signature"),
                AuditKind::Events => Some("event"),
                AuditKind::All => None,
            })
            .bind($f.tenant_id.as_deref())
            .bind($f.action.as_deref())
            .bind($f.success)
            .bind($f.text.as_deref())
    };
}

fn event_row(r: &PgRow) -> std::result::Result<Option<AuditEvent>, sqlx::Error> {
    if r.try_get::<String, _>("kind")? != "event" {
        return Ok(None);
    }
    let kind: Option<String> = r.try_get("target_type")?;
    let target = match kind {
        Some(kind) => Some(AuditTarget {
            kind,
            id: r.try_get("target_id")?,
            name: r.try_get("target_name")?,
        }),
        None => None,
    };
    Ok(Some(AuditEvent {
        actor: r
            .try_get::<Option<String>, _>("actor_kind")?
            .and_then(|a| AuditActor::parse(&a)),
        target,
        detail: r.try_get("detail")?,
        fields: r.try_get("fields")?,
    }))
}

fn entry_row(r: &PgRow) -> std::result::Result<AuditEntry, sqlx::Error> {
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
        tenant_id: r.try_get("tenant_id")?,
        tenant_name: r.try_get("tenant_name")?,
        event: event_row(r)?,
        time: micros(r.try_get("ts")?),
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
                    cert_subject, cert_serial, client_ip, session_id, tenant_id) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::uuid, \
                         (SELECT tenant_id FROM api_keys WHERE id = $1::uuid))",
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

    fn record_event(&self, e: NewAuditEvent) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let who = e.who.as_ref();
            let target = e.event.target.as_ref();
            sqlx::query(
                "INSERT INTO sign_audit \
                   (kind, api_key_id, action, success, error, client_ip, \
                    sub, signer_name, signer_email, signer_dni, signer_mfa, \
                    actor_kind, tenant_id, target_type, target_id, target_name, detail, fields) \
                 VALUES ('event', $1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                         COALESCE($12::uuid, (SELECT tenant_id FROM api_keys WHERE id = $1::uuid)), \
                         $13, $14, $15, $16, $17)",
            )
            .bind(e.api_key_id.as_deref())
            .bind(&e.action)
            .bind(e.success)
            .bind(e.error.as_deref())
            .bind(e.client_ip.as_deref())
            .bind(who.map(|u| u.subject.as_str()))
            .bind(who.map(|u| u.name.as_str()))
            .bind(who.map(|u| u.email.as_str()))
            .bind(who.map(|u| u.dni.as_str()))
            .bind(who.map(|u| u.mfa))
            .bind(e.event.actor.map(AuditActor::as_str))
            .bind(e.tenant_id.as_deref())
            .bind(target.map(|t| t.kind.as_str()))
            .bind(target.and_then(|t| t.id.as_deref()))
            .bind(target.and_then(|t| t.name.as_deref()))
            .bind(e.event.detail.as_deref())
            .bind(e.event.fields.as_deref())
            .execute(&self.pool)
            .await
            .map_err(db)?;
            Ok(())
        })
    }

    fn list<'a>(
        &'a self,
        filter: &'a AuditFilter,
        limit: i64,
        offset: i64,
    ) -> BoxFuture<'a, Result<Vec<AuditEntry>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT s.id, s.api_key_id::text AS api_key_id, k.name AS key_name, \
                        s.action, s.pfx_domain, s.pdf_hash, s.pages_stamped, s.success, \
                        s.error, s.ts, s.sub, s.signer_name, s.signer_email, s.signer_dni, \
                        s.signer_mfa, s.cert_subject, s.cert_serial, s.client_ip, \
                        s.session_id::text AS session_id, s.kind, s.actor_kind, \
                        s.tenant_id::text AS tenant_id, t.name AS tenant_name, \
                        s.target_type, s.target_id, s.target_name, s.detail, s.fields \
                 {FROM_FILTERED} ORDER BY s.ts DESC, s.id DESC LIMIT $6 OFFSET $7"
            );
            let rows = bind_filter!(sqlx::query(&sql), filter)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await
                .map_err(db)?;
            rows.iter()
                .map(entry_row)
                .collect::<std::result::Result<_, sqlx::Error>>()
                .map_err(db)
        })
    }

    fn count<'a>(&'a self, filter: &'a AuditFilter) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let sql = format!("SELECT count(*) {FROM_FILTERED}");
            bind_filter!(sqlx::query_scalar(&sql), filter)
                .fetch_one(&self.pool)
                .await
                .map_err(db)
        })
    }
}
