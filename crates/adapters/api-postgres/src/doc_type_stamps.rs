//! `doc_type_stamps`: [`DocTypeStampRepository`] for [`Postgres`].

use api_domain::{BoxFuture, DocTypeStamp, DocTypeStampRepository, NewDocTypeStamp, Result};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::{Postgres, db, micros};

const COLUMNS: &str = "tenant_id::text AS tenant_id, doc_type_code, stamp_style, page_mode, pages, \
     stamp_x, stamp_y, locked, version, updated_by, updated_at";

fn row(r: &PgRow) -> std::result::Result<DocTypeStamp, sqlx::Error> {
    Ok(DocTypeStamp {
        tenant_id: r.try_get("tenant_id")?,
        doc_type_code: r.try_get("doc_type_code")?,
        stamp_style: r.try_get("stamp_style")?,
        page_mode: r.try_get("page_mode")?,
        pages: r.try_get("pages")?,
        stamp_x: r.try_get("stamp_x")?,
        stamp_y: r.try_get("stamp_y")?,
        locked: r.try_get("locked")?,
        version: r.try_get("version")?,
        updated_by: r.try_get("updated_by")?,
        updated_at: micros(r.try_get("updated_at")?),
    })
}

fn missing_tenant(e: sqlx::Error) -> api_domain::DomainError {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23503") => api_domain::DomainError::not_found("Entidad no encontrada"),
        _ => db(e),
    }
}

impl DocTypeStampRepository for Postgres {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeStamp>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {COLUMNS} FROM doc_type_stamps WHERE tenant_id = $1::uuid \
                 ORDER BY doc_type_code, stamp_style"
            );
            let rows = sqlx::query(&sql)
                .bind(tenant_id)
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
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<Option<DocTypeStamp>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {COLUMNS} FROM doc_type_stamps \
                 WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND stamp_style = $3"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(code)
                .bind(style)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn save(
        &self,
        s: NewDocTypeStamp,
        expected_version: Option<i32>,
    ) -> BoxFuture<'_, Result<Option<DocTypeStamp>>> {
        Box::pin(async move {
            // Expected version: update that version only. None: insert or replace.
            let sql = match expected_version {
                Some(_) => format!(
                    "UPDATE doc_type_stamps SET page_mode = $4, pages = $5, stamp_x = $6, \
                       stamp_y = $7, locked = $8, updated_by = $9, version = version + 1, \
                       updated_at = NOW() \
                     WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND stamp_style = $3 \
                       AND version = $10 \
                     RETURNING {COLUMNS}"
                ),
                None => format!(
                    "INSERT INTO doc_type_stamps (tenant_id, doc_type_code, stamp_style, page_mode, \
                       pages, stamp_x, stamp_y, locked, updated_by) \
                     VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9) \
                     ON CONFLICT (tenant_id, doc_type_code, stamp_style) DO UPDATE SET \
                       page_mode = EXCLUDED.page_mode, pages = EXCLUDED.pages, \
                       stamp_x = EXCLUDED.stamp_x, stamp_y = EXCLUDED.stamp_y, \
                       locked = EXCLUDED.locked, updated_by = EXCLUDED.updated_by, \
                       version = doc_type_stamps.version + 1, updated_at = NOW() \
                     RETURNING {COLUMNS}"
                ),
            };
            let mut q = sqlx::query(&sql)
                .bind(&s.tenant_id)
                .bind(&s.doc_type_code)
                .bind(&s.stamp_style)
                .bind(&s.page_mode)
                .bind(&s.pages)
                .bind(s.stamp_x)
                .bind(s.stamp_y)
                .bind(s.locked)
                .bind(&s.updated_by);
            if let Some(v) = expected_version {
                q = q.bind(v);
            }
            let r = q
                .fetch_optional(self.pool())
                .await
                .map_err(missing_tenant)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn delete<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let done = sqlx::query(
                "DELETE FROM doc_type_stamps \
                 WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND stamp_style = $3",
            )
            .bind(tenant_id)
            .bind(code)
            .bind(style)
            .execute(self.pool())
            .await
            .map_err(db)?;
            Ok(done.rows_affected() > 0)
        })
    }
}
