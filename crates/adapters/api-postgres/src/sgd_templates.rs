//! `sgd_document_types` and `tenant_templates`: [`SgdTemplateRepository`] for [`Postgres`].

use api_domain::{
    BoxFuture, DomainError, NewSgdDocumentType, NewTenantTemplate, Result, SgdDocumentType,
    SgdTemplateRepository, StoredTemplate, TenantTemplate,
};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::{Postgres, db, micros};

const TYPE_COLUMNS: &str = "tenant_id::text AS tenant_id, code, name, group_code, active, \
     sgd_template_sha256, updated_at";
const TEMPLATE_COLUMNS: &str = "tenant_id::text AS tenant_id, doc_type_code, filename, sha256, \
     size_bytes, source, updated_at";

fn type_row(r: &PgRow) -> std::result::Result<SgdDocumentType, sqlx::Error> {
    Ok(SgdDocumentType {
        tenant_id: r.try_get("tenant_id")?,
        code: r.try_get("code")?,
        name: r.try_get("name")?,
        group_code: r.try_get("group_code")?,
        active: r.try_get("active")?,
        sgd_template_sha256: r.try_get("sgd_template_sha256")?,
        updated_at: micros(r.try_get("updated_at")?),
    })
}

fn template_row(r: &PgRow) -> std::result::Result<TenantTemplate, sqlx::Error> {
    Ok(TenantTemplate {
        tenant_id: r.try_get("tenant_id")?,
        doc_type_code: r.try_get("doc_type_code")?,
        filename: r.try_get("filename")?,
        sha256: r.try_get("sha256")?,
        size_bytes: r.try_get("size_bytes")?,
        source: r.try_get("source")?,
        updated_at: micros(r.try_get("updated_at")?),
    })
}

fn rows<T>(rows: &[PgRow], f: fn(&PgRow) -> std::result::Result<T, sqlx::Error>) -> Result<Vec<T>> {
    rows.iter()
        .map(f)
        .collect::<std::result::Result<_, _>>()
        .map_err(db)
}

/// Missing entity → NotFound; the rest like [`db`].
fn write_error(e: sqlx::Error) -> DomainError {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23503") => DomainError::not_found("Entidad no encontrada"),
        _ => db(e),
    }
}

impl SgdTemplateRepository for Postgres {
    fn replace_catalog<'a>(
        &'a self,
        tenant_id: &'a str,
        types: Vec<NewSgdDocumentType>,
    ) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>> {
        Box::pin(async move {
            let codes: Vec<&str> = types.iter().map(|t| t.code.as_str()).collect();
            let names: Vec<&str> = types.iter().map(|t| t.name.as_str()).collect();
            let groups: Vec<&str> = types.iter().map(|t| t.group_code.as_str()).collect();
            let active: Vec<bool> = types.iter().map(|t| t.active).collect();
            let shas: Vec<Option<&str>> = types
                .iter()
                .map(|t| t.sgd_template_sha256.as_deref())
                .collect();
            let mut tx = self.pool().begin().await.map_err(db)?;
            sqlx::query(
                "DELETE FROM sgd_document_types WHERE tenant_id = $1::uuid AND code <> ALL($2::text[])",
            )
            .bind(tenant_id)
            .bind(&codes)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            let sql = format!(
                "INSERT INTO sgd_document_types \
                   (tenant_id, code, name, group_code, active, sgd_template_sha256, updated_at) \
                 SELECT $1::uuid, c, n, g, a, s, NOW() \
                   FROM UNNEST($2::text[], $3::text[], $4::text[], $5::bool[], $6::text[]) AS u(c, n, g, a, s) \
                 ON CONFLICT (tenant_id, code) DO UPDATE SET name = EXCLUDED.name, \
                   group_code = EXCLUDED.group_code, active = EXCLUDED.active, \
                   sgd_template_sha256 = EXCLUDED.sgd_template_sha256, updated_at = NOW() \
                 RETURNING {TYPE_COLUMNS}"
            );
            let saved = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(&codes)
                .bind(&names)
                .bind(&groups)
                .bind(&active)
                .bind(&shas)
                .fetch_all(&mut *tx)
                .await
                .map_err(write_error)?;
            tx.commit().await.map_err(db)?;
            let mut out = rows(&saved, type_row)?;
            out.sort_by(|a, b| a.code.cmp(&b.code));
            Ok(out)
        })
    }

    fn catalog<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {TYPE_COLUMNS} FROM sgd_document_types WHERE tenant_id = $1::uuid ORDER BY code"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows(&r, type_row)
        })
    }

    fn get_type<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<SgdDocumentType>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {TYPE_COLUMNS} FROM sgd_document_types WHERE tenant_id = $1::uuid AND code = $2"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(code)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(type_row).transpose().map_err(db)
        })
    }

    fn list_templates<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TenantTemplate>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {TEMPLATE_COLUMNS} FROM tenant_templates WHERE tenant_id = $1::uuid \
                 ORDER BY doc_type_code"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows(&r, template_row)
        })
    }

    fn get_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTemplate>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {TEMPLATE_COLUMNS}, docx FROM tenant_templates \
                 WHERE tenant_id = $1::uuid AND doc_type_code = $2"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(code)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.map(|r| Ok((template_row(&r)?, r.try_get("docx")?)))
                .transpose()
                .map_err(db)
        })
    }

    fn upsert_template(&self, t: NewTenantTemplate) -> BoxFuture<'_, Result<TenantTemplate>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO tenant_templates (tenant_id, doc_type_code, filename, docx, sha256, size_bytes, source) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (tenant_id, doc_type_code) DO UPDATE SET filename = EXCLUDED.filename, \
                   docx = EXCLUDED.docx, sha256 = EXCLUDED.sha256, size_bytes = EXCLUDED.size_bytes, \
                   source = EXCLUDED.source, updated_at = NOW() \
                 RETURNING {TEMPLATE_COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&t.tenant_id)
                .bind(&t.doc_type_code)
                .bind(&t.filename)
                .bind(&t.docx)
                .bind(&t.sha256)
                .bind(t.docx.len() as i32)
                .bind(&t.source)
                .fetch_one(self.pool())
                .await
                .map_err(write_error)?;
            template_row(&r).map_err(db)
        })
    }

    fn insert_template(
        &self,
        t: NewTenantTemplate,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO tenant_templates (tenant_id, doc_type_code, filename, docx, sha256, size_bytes, source) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (tenant_id, doc_type_code) DO NOTHING \
                 RETURNING {TEMPLATE_COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&t.tenant_id)
                .bind(&t.doc_type_code)
                .bind(&t.filename)
                .bind(&t.docx)
                .bind(&t.sha256)
                .bind(t.docx.len() as i32)
                .bind(&t.source)
                .fetch_optional(self.pool())
                .await
                .map_err(write_error)?;
            r.as_ref().map(template_row).transpose().map_err(db)
        })
    }

    fn replace_template(
        &self,
        t: NewTenantTemplate,
        expected_sha256: String,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>> {
        Box::pin(async move {
            let sql = format!(
                "UPDATE tenant_templates SET filename = $3, docx = $4, sha256 = $5, size_bytes = $6, \
                   source = $7, updated_at = NOW() \
                 WHERE tenant_id = $1::uuid AND doc_type_code = $2 AND sha256 = $8 \
                 RETURNING {TEMPLATE_COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&t.tenant_id)
                .bind(&t.doc_type_code)
                .bind(&t.filename)
                .bind(&t.docx)
                .bind(&t.sha256)
                .bind(t.docx.len() as i32)
                .bind(&t.source)
                .bind(&expected_sha256)
                .fetch_optional(self.pool())
                .await
                .map_err(write_error)?;
            r.as_ref().map(template_row).transpose().map_err(db)
        })
    }

    fn delete_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query(
                "DELETE FROM tenant_templates WHERE tenant_id = $1::uuid AND doc_type_code = $2",
            )
            .bind(tenant_id)
            .bind(code)
            .execute(self.pool())
            .await
            .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }
}
