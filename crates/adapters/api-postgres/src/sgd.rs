//! `sgd_status` table: [`SgdStatusRepository`] for [`Postgres`].

use api_domain::{BoxFuture, DomainError, NewSgdStatus, Result, SgdStatus, SgdStatusRepository};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::{Postgres, db, micros};

const COLUMNS: &str = "api_key_id::text AS api_key_id, version, app_url, checks::text AS checks, remote_ip, reported_at";

fn row(r: &PgRow) -> std::result::Result<SgdStatus, sqlx::Error> {
    Ok(SgdStatus {
        api_key_id: r.try_get("api_key_id")?,
        version: r.try_get("version")?,
        app_url: r.try_get("app_url")?,
        checks: r.try_get("checks")?,
        remote_ip: r.try_get("remote_ip")?,
        reported_at: micros(r.try_get("reported_at")?),
    })
}

/// Missing key → NotFound; invalid JSON → InvalidParams; the rest like [`db`].
fn write_error(e: sqlx::Error) -> DomainError {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23503") => DomainError::not_found("Key no encontrada"),
        Some("22P02") => DomainError::invalid("checks debe ser un objeto JSON"),
        _ => db(e),
    }
}

impl SgdStatusRepository for Postgres {
    fn upsert(&self, s: NewSgdStatus) -> BoxFuture<'_, Result<SgdStatus>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO sgd_status (api_key_id, version, app_url, checks, remote_ip, reported_at) \
                 VALUES ($1::uuid, $2, $3, $4::jsonb, $5, NOW()) \
                 ON CONFLICT (api_key_id) DO UPDATE SET version = EXCLUDED.version, \
                   app_url = EXCLUDED.app_url, checks = EXCLUDED.checks, \
                   remote_ip = EXCLUDED.remote_ip, reported_at = NOW() \
                 RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&s.api_key_id)
                .bind(&s.version)
                .bind(&s.app_url)
                .bind(&s.checks)
                .bind(s.remote_ip.as_deref())
                .fetch_one(self.pool())
                .await
                .map_err(write_error)?;
            row(&r).map_err(db)
        })
    }

    fn list_for_keys<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, Result<Vec<SgdStatus>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {COLUMNS} FROM sgd_status WHERE api_key_id = ANY($1::text[]::uuid[]) \
                 ORDER BY reported_at DESC, api_key_id"
            );
            let rows = sqlx::query(&sql)
                .bind(ids)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows.iter()
                .map(row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }
}
