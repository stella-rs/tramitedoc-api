//! `system_logos` table: [`SystemLogoRepository`] for [`Postgres`].

use api_domain::{
    BoxFuture, DomainError, NewSystemLogo, Result, StoredLogo, SystemLogo, SystemLogoRepository,
};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::{Postgres, db, micros};

const COLUMNS: &str =
    "api_key_id::text AS api_key_id, kind, sha256, width, height, size_bytes, updated_at";
/// `LOGO_KINDS` order.
const ORDER: &str =
    "array_position(ARRAY['firma','visto_bueno','solo_logo','recibido','membrete'], kind)";

fn row(r: &PgRow) -> std::result::Result<SystemLogo, sqlx::Error> {
    Ok(SystemLogo {
        api_key_id: r.try_get("api_key_id")?,
        kind: r.try_get("kind")?,
        sha256: r.try_get("sha256")?,
        width: r.try_get("width")?,
        height: r.try_get("height")?,
        size_bytes: r.try_get("size_bytes")?,
        updated_at: micros(r.try_get("updated_at")?),
    })
}

/// Missing key → NotFound; the rest like [`db`].
fn write_error(e: sqlx::Error) -> DomainError {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23503") => DomainError::not_found("Key no encontrada"),
        _ => db(e),
    }
}

impl SystemLogoRepository for Postgres {
    fn list<'a>(&'a self, api_key_id: &'a str) -> BoxFuture<'a, Result<Vec<SystemLogo>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {COLUMNS} FROM system_logos WHERE api_key_id = $1::uuid ORDER BY {ORDER}"
            );
            let rows = sqlx::query(&sql)
                .bind(api_key_id)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows.iter()
                .map(row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(
        &'a self,
        api_key_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredLogo>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {COLUMNS}, png FROM system_logos WHERE api_key_id = $1::uuid AND kind = $2"
            );
            let r = sqlx::query(&sql)
                .bind(api_key_id)
                .bind(kind)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.map(|r| Ok((row(&r)?, r.try_get("png")?)))
                .transpose()
                .map_err(db)
        })
    }

    fn upsert(&self, l: NewSystemLogo) -> BoxFuture<'_, Result<SystemLogo>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO system_logos (api_key_id, kind, png, sha256, width, height, size_bytes) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (api_key_id, kind) DO UPDATE SET png = EXCLUDED.png, \
                   sha256 = EXCLUDED.sha256, width = EXCLUDED.width, height = EXCLUDED.height, \
                   size_bytes = EXCLUDED.size_bytes, updated_at = NOW() \
                 RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&l.api_key_id)
                .bind(&l.kind)
                .bind(&l.png)
                .bind(&l.sha256)
                .bind(l.width)
                .bind(l.height)
                .bind(l.png.len() as i32)
                .fetch_one(self.pool())
                .await
                .map_err(write_error)?;
            row(&r).map_err(db)
        })
    }

    fn delete<'a>(&'a self, api_key_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r =
                sqlx::query("DELETE FROM system_logos WHERE api_key_id = $1::uuid AND kind = $2")
                    .bind(api_key_id)
                    .bind(kind)
                    .execute(self.pool())
                    .await
                    .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }
}
