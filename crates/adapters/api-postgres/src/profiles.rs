//! `signing_profiles` table: [`SigningProfileRepository`] for [`Postgres`].

use api_domain::{
    BoxFuture, DomainError, NewSigningProfile, Result, SigningProfile, SigningProfileRepository,
};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::{Postgres, db, micros};

const COLUMNS: &str = "id::text AS id, api_key_id::text AS api_key_id, name, signature_level, \
     tsa_url, reason, cargo, lugar, page_mode, pages, stamp_x, stamp_y, visto_bueno, stamp_style, \
     logo_url, created_at, updated_at";

fn row(r: &PgRow) -> std::result::Result<SigningProfile, sqlx::Error> {
    Ok(SigningProfile {
        id: r.try_get("id")?,
        api_key_id: r.try_get("api_key_id")?,
        name: r.try_get("name")?,
        signature_level: r.try_get("signature_level")?,
        tsa_url: r.try_get("tsa_url")?,
        reason: r.try_get("reason")?,
        cargo: r.try_get("cargo")?,
        lugar: r.try_get("lugar")?,
        page_mode: r.try_get("page_mode")?,
        pages: r.try_get("pages")?,
        stamp_x: r.try_get("stamp_x")?,
        stamp_y: r.try_get("stamp_y")?,
        visto_bueno: r.try_get("visto_bueno")?,
        stamp_style: r.try_get("stamp_style")?,
        logo_url: r.try_get("logo_url")?,
        created_at: micros(r.try_get("created_at")?),
        updated_at: micros(r.try_get("updated_at")?),
    })
}

/// Unique name → Conflict, missing key → NotFound; the rest like [`db`].
fn write_error(e: sqlx::Error) -> DomainError {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("23505") => {
            DomainError::conflict("Ya existe un perfil de firma con ese nombre para esa key")
        }
        Some("23503") => DomainError::not_found("Key no encontrada"),
        _ => db(e),
    }
}

impl SigningProfileRepository for Postgres {
    fn insert(&self, p: NewSigningProfile) -> BoxFuture<'_, Result<SigningProfile>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO signing_profiles (api_key_id, name, signature_level, tsa_url, reason, \
                   cargo, lugar, page_mode, pages, stamp_x, stamp_y, visto_bueno, logo_url, stamp_style) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
                 RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(p.api_key_id.as_deref())
                .bind(&p.name)
                .bind(&p.signature_level)
                .bind(&p.tsa_url)
                .bind(&p.reason)
                .bind(&p.cargo)
                .bind(&p.lugar)
                .bind(&p.page_mode)
                .bind(&p.pages)
                .bind(p.stamp_x)
                .bind(p.stamp_y)
                .bind(p.visto_bueno)
                .bind(&p.logo_url)
                .bind(&p.stamp_style)
                .fetch_one(&self.pool)
                .await
                .map_err(write_error)?;
            row(&r).map_err(db)
        })
    }

    fn list<'a>(
        &'a self,
        key: Option<Option<&'a str>>,
    ) -> BoxFuture<'a, Result<Vec<SigningProfile>>> {
        Box::pin(async move {
            // $1: filter at all; $2: the key (NULL = global profiles).
            let sql = format!(
                "SELECT {COLUMNS} FROM signing_profiles \
                 WHERE NOT $1 OR api_key_id IS NOT DISTINCT FROM $2::uuid \
                 ORDER BY created_at DESC, id"
            );
            let rows = sqlx::query(&sql)
                .bind(key.is_some())
                .bind(key.flatten())
                .fetch_all(&self.pool)
                .await
                .map_err(db)?;
            rows.iter()
                .map(row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SigningProfile>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM signing_profiles WHERE id = $1::uuid");
            let r = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        p: &'a NewSigningProfile,
    ) -> BoxFuture<'a, Result<Option<SigningProfile>>> {
        Box::pin(async move {
            let sql = format!(
                "UPDATE signing_profiles SET api_key_id = $2::uuid, name = $3, \
                   signature_level = $4, tsa_url = $5, reason = $6, cargo = $7, lugar = $8, \
                   page_mode = $9, pages = $10, stamp_x = $11, stamp_y = $12, \
                   visto_bueno = $13, logo_url = $14, stamp_style = $15, updated_at = NOW() \
                 WHERE id = $1::uuid RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(id)
                .bind(p.api_key_id.as_deref())
                .bind(&p.name)
                .bind(&p.signature_level)
                .bind(&p.tsa_url)
                .bind(&p.reason)
                .bind(&p.cargo)
                .bind(&p.lugar)
                .bind(&p.page_mode)
                .bind(&p.pages)
                .bind(p.stamp_x)
                .bind(p.stamp_y)
                .bind(p.visto_bueno)
                .bind(&p.logo_url)
                .bind(&p.stamp_style)
                .fetch_optional(&self.pool)
                .await
                .map_err(write_error)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query("DELETE FROM signing_profiles WHERE id = $1::uuid")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }
}
