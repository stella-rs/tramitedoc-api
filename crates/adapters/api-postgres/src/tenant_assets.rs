//! `tenant_logos` and `tenant_samples`: [`TenantLogoRepository`] and [`TenantSampleRepository`] for [`Postgres`].

use api_domain::{
    BoxFuture, DOC_TYPE_TAKEN, DomainError, LOGO_KINDS, NewTenantLogo, NewTenantSample, Result,
    StoredSample, StoredTenantLogo, TenantLogo, TenantLogoRepository, TenantSample,
    TenantSampleRepository, TenantSampleUpdate, logo_kind_order,
};
use sqlx::postgres::PgRow;
use sqlx::{PgExecutor, Row};

use crate::{Postgres, db, micros};

const LOGO_COLUMNS: &str =
    "tenant_id::text AS tenant_id, kind, sha256, width, height, size_bytes, updated_at";
/// `LOGO_KINDS` order.
const LOGO_ORDER: &str =
    "array_position(ARRAY['firma','visto_bueno','solo_logo','recibido','membrete'], kind)";
const SAMPLE_COLUMNS: &str = "id::text AS id, tenant_id::text AS tenant_id, name, description, \
     filename, pages, size_bytes, sha256, profile_id::text AS profile_id, stamp_style, doc_type_code, created_at, updated_at";

fn logo_row(r: &PgRow) -> std::result::Result<TenantLogo, sqlx::Error> {
    Ok(TenantLogo {
        tenant_id: r.try_get("tenant_id")?,
        kind: r.try_get("kind")?,
        sha256: r.try_get("sha256")?,
        width: r.try_get("width")?,
        height: r.try_get("height")?,
        size_bytes: r.try_get("size_bytes")?,
        updated_at: micros(r.try_get("updated_at")?),
    })
}

fn sample_row(r: &PgRow) -> std::result::Result<TenantSample, sqlx::Error> {
    Ok(TenantSample {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        filename: r.try_get("filename")?,
        pages: r.try_get("pages")?,
        size_bytes: r.try_get("size_bytes")?,
        sha256: r.try_get("sha256")?,
        profile_id: r.try_get("profile_id")?,
        stamp_style: r.try_get("stamp_style")?,
        doc_type_code: r.try_get("doc_type_code")?,
        created_at: micros(r.try_get("created_at")?),
        updated_at: micros(r.try_get("updated_at")?),
    })
}

/// Duplicate name or document type → Conflict, missing entity → NotFound, missing profile → InvalidParams.
fn write_error(e: sqlx::Error) -> DomainError {
    let Some(d) = e.as_database_error() else {
        return db(e);
    };
    match (d.code().as_deref(), d.constraint()) {
        (Some("23505"), Some(c)) if c.contains("doc_type") => DomainError::conflict(DOC_TYPE_TAKEN),
        (Some("23505"), _) => {
            DomainError::conflict("Ya existe una plantilla de prueba con ese nombre en la entidad")
        }
        (Some("23503"), Some(c)) if c.contains("profile") => {
            DomainError::invalid("El perfil de firma no existe")
        }
        (Some("23503"), _) => DomainError::not_found("Entidad no encontrada"),
        _ => db(e),
    }
}

impl TenantLogoRepository for Postgres {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantLogo>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {LOGO_COLUMNS} FROM tenant_logos WHERE tenant_id = $1::uuid ORDER BY {LOGO_ORDER}"
            );
            let rows = sqlx::query(&sql)
                .bind(tenant_id)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows.iter()
                .map(logo_row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTenantLogo>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {LOGO_COLUMNS}, png FROM tenant_logos WHERE tenant_id = $1::uuid AND kind = $2"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(kind)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.map(|r| Ok((logo_row(&r)?, r.try_get("png")?)))
                .transpose()
                .map_err(db)
        })
    }

    fn upsert(&self, l: NewTenantLogo) -> BoxFuture<'_, Result<TenantLogo>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO tenant_logos (tenant_id, kind, png, sha256, width, height, size_bytes) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (tenant_id, kind) DO UPDATE SET png = EXCLUDED.png, \
                   sha256 = EXCLUDED.sha256, width = EXCLUDED.width, height = EXCLUDED.height, \
                   size_bytes = EXCLUDED.size_bytes, updated_at = NOW() \
                 RETURNING {LOGO_COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&l.tenant_id)
                .bind(&l.kind)
                .bind(&l.png)
                .bind(&l.sha256)
                .bind(l.width)
                .bind(l.height)
                .bind(l.png.len() as i32)
                .fetch_one(self.pool())
                .await
                .map_err(write_error)?;
            logo_row(&r).map_err(db)
        })
    }

    fn upsert_all(&self, l: NewTenantLogo) -> BoxFuture<'_, Result<Vec<TenantLogo>>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO tenant_logos (tenant_id, kind, png, sha256, width, height, size_bytes) \
                 SELECT $1::uuid, k, $3, $4, $5, $6, $7 FROM unnest($2::text[]) AS k \
                 ON CONFLICT (tenant_id, kind) DO UPDATE SET png = EXCLUDED.png, \
                   sha256 = EXCLUDED.sha256, width = EXCLUDED.width, height = EXCLUDED.height, \
                   size_bytes = EXCLUDED.size_bytes, updated_at = NOW() \
                 RETURNING {LOGO_COLUMNS}"
            );
            let rows = sqlx::query(&sql)
                .bind(&l.tenant_id)
                .bind(LOGO_KINDS.map(String::from).to_vec())
                .bind(&l.png)
                .bind(&l.sha256)
                .bind(l.width)
                .bind(l.height)
                .bind(l.png.len() as i32)
                .fetch_all(self.pool())
                .await
                .map_err(write_error)?;
            let mut out = rows
                .iter()
                .map(logo_row)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db)?;
            out.sort_by_key(|l| logo_kind_order(&l.kind));
            Ok(out)
        })
    }

    fn delete_all<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query("DELETE FROM tenant_logos WHERE tenant_id = $1::uuid")
                .bind(tenant_id)
                .execute(self.pool())
                .await
                .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }

    fn delete<'a>(&'a self, tenant_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r =
                sqlx::query("DELETE FROM tenant_logos WHERE tenant_id = $1::uuid AND kind = $2")
                    .bind(tenant_id)
                    .bind(kind)
                    .execute(self.pool())
                    .await
                    .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }
}

async fn insert_sample(executor: impl PgExecutor<'_>, s: &NewTenantSample) -> Result<TenantSample> {
    let sql = format!(
        "INSERT INTO tenant_samples \
                   (tenant_id, name, description, filename, pdf, pages, size_bytes, sha256, profile_id, stamp_style, doc_type_code) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9::uuid, $10, $11) RETURNING {SAMPLE_COLUMNS}"
    );
    let r = sqlx::query(&sql)
        .bind(&s.tenant_id)
        .bind(&s.name)
        .bind(&s.description)
        .bind(&s.filename)
        .bind(&s.pdf)
        .bind(s.pages)
        .bind(s.pdf.len() as i32)
        .bind(&s.sha256)
        .bind(s.profile_id.as_deref())
        .bind(s.stamp_style.as_deref())
        .bind(s.doc_type_code.as_deref())
        .fetch_one(executor)
        .await
        .map_err(write_error)?;
    sample_row(&r).map_err(db)
}

impl TenantSampleRepository for Postgres {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantSample>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {SAMPLE_COLUMNS} FROM tenant_samples WHERE tenant_id = $1::uuid ORDER BY name"
            );
            let rows = sqlx::query(&sql)
                .bind(tenant_id)
                .fetch_all(self.pool())
                .await
                .map_err(db)?;
            rows.iter()
                .map(sample_row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredSample>>> {
        Box::pin(async move {
            let sql = format!(
                "SELECT {SAMPLE_COLUMNS}, pdf FROM tenant_samples \
                 WHERE tenant_id = $1::uuid AND id = $2::uuid"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(id)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.map(|r| Ok((sample_row(&r)?, r.try_get("pdf")?)))
                .transpose()
                .map_err(db)
        })
    }

    fn insert(&self, s: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>> {
        Box::pin(async move { insert_sample(self.pool(), &s).await })
    }

    fn replace_for_type(&self, s: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db)?;
            sqlx::query(
                "DELETE FROM tenant_samples WHERE tenant_id = $1::uuid AND doc_type_code = $2",
            )
            .bind(&s.tenant_id)
            .bind(s.doc_type_code.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            let sample = insert_sample(&mut *tx, &s).await?;
            tx.commit().await.map_err(db)?;
            Ok(sample)
        })
    }

    fn update<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
        u: &'a TenantSampleUpdate,
    ) -> BoxFuture<'a, Result<Option<TenantSample>>> {
        Box::pin(async move {
            // $5/$7/$9 say whether to touch the nullable columns ($6/$8/$10 may be NULL).
            let sql = format!(
                "UPDATE tenant_samples SET \
                   name = COALESCE($3, name), \
                   description = COALESCE($4, description), \
                   profile_id = CASE WHEN $5 THEN $6::uuid ELSE profile_id END, \
                   stamp_style = CASE WHEN $7 THEN $8 ELSE stamp_style END, \
                   doc_type_code = CASE WHEN $9 THEN $10 ELSE doc_type_code END, \
                   updated_at = NOW() \
                 WHERE tenant_id = $1::uuid AND id = $2::uuid RETURNING {SAMPLE_COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(tenant_id)
                .bind(id)
                .bind(u.name.as_deref())
                .bind(u.description.as_deref())
                .bind(u.profile_id.is_some())
                .bind(u.profile_id.clone().flatten())
                .bind(u.stamp_style.is_some())
                .bind(u.stamp_style.clone().flatten())
                .bind(u.doc_type_code.is_some())
                .bind(u.doc_type_code.clone().flatten())
                .fetch_optional(self.pool())
                .await
                .map_err(write_error)?;
            r.as_ref().map(sample_row).transpose().map_err(db)
        })
    }

    fn delete<'a>(&'a self, tenant_id: &'a str, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query(
                "DELETE FROM tenant_samples WHERE tenant_id = $1::uuid AND id = $2::uuid",
            )
            .bind(tenant_id)
            .bind(id)
            .execute(self.pool())
            .await
            .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }
}
