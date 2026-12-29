//! PostgreSQL repositories on the 1.x schema (idempotent migrations); runtime queries, so no DB needed to build.

use std::time::Duration;

use api_domain::BoxFuture;
use api_domain::*;
use api_domain::{DomainError, Result};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::{Row, migrate::Migrator};
use time::OffsetDateTime;

mod audit;
mod certificates;
mod doc_type_stamps;
mod logos;
mod profiles;
mod sgd;
mod sgd_templates;
mod tenant_assets;
mod tenant_users;
mod tenants;
mod type_tests;

pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// PostgreSQL connection (implements [`ApiKeyRepository`], [`AuditLog`] and [`SigningProfileRepository`]).
#[derive(Clone)]
pub struct Postgres {
    pool: PgPool,
}

pub(crate) fn db(e: sqlx::Error) -> DomainError {
    DomainError::internal(format!("base de datos: {e}"))
}

pub(crate) fn micros(t: OffsetDateTime) -> Micros {
    (t.unix_timestamp_nanos() / 1_000) as Micros
}

pub(crate) fn from_micros(us: Micros) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

const KEY_COLUMNS: &str = "id::text AS id, slug, name, is_active, check_domains, require_signer, tenant_id::text AS tenant_id, created_at, last_used_at, expires_at";

fn key_row(r: &PgRow) -> std::result::Result<ApiKey, sqlx::Error> {
    Ok(ApiKey {
        id: r.try_get("id")?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        is_active: r.try_get("is_active")?,
        check_domains: r.try_get("check_domains")?,
        require_signer: r.try_get("require_signer")?,
        tenant_id: r.try_get("tenant_id")?,
        created_at: micros(r.try_get("created_at")?),
        last_used_at: r
            .try_get::<Option<OffsetDateTime>, _>("last_used_at")?
            .map(micros),
        expires_at: r
            .try_get::<Option<OffsetDateTime>, _>("expires_at")?
            .map(micros),
    })
}

impl Postgres {
    /// Pool like 1.x's (2–10 connections); fails if the database doesn't respond.
    pub async fn connect(url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .min_connections(2)
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await
            .map_err(db)?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|e| DomainError::internal(format!("migraciones: {e}")))
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

impl ApiKeyRepository for Postgres {
    fn insert(&self, k: NewApiKey) -> BoxFuture<'_, Result<ApiKey>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO api_keys (name, key_hash, check_domains, require_signer, expires_at, slug, tenant_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7::uuid) RETURNING {KEY_COLUMNS}"
            );
            let row = sqlx::query(&sql)
                .bind(&k.name)
                .bind(&k.key_hash)
                .bind(k.check_domains)
                .bind(k.require_signer)
                .bind(k.expires_at.map(from_micros))
                .bind(&k.slug)
                .bind(k.tenant_id.as_deref())
                .fetch_one(&self.pool)
                .await
                .map_err(db)?;
            key_row(&row).map_err(db)
        })
    }

    fn find_by_hash<'a>(&'a self, key_hash: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        Box::pin(async move {
            let sql = format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE key_hash = $1");
            let row = sqlx::query(&sql)
                .bind(key_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
            row.as_ref().map(key_row).transpose().map_err(db)
        })
    }

    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1::uuid")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(db)?;
            Ok(())
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        Box::pin(async move {
            let sql = format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE id = $1::uuid");
            let row = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
            row.as_ref().map(key_row).transpose().map_err(db)
        })
    }

    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        Box::pin(async move {
            let sql = format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE slug = $1");
            let row = sqlx::query(&sql)
                .bind(slug)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
            row.as_ref().map(key_row).transpose().map_err(db)
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<ApiKey>>> {
        Box::pin(async move {
            let sql = format!("SELECT {KEY_COLUMNS} FROM api_keys ORDER BY created_at DESC");
            let rows = sqlx::query(&sql).fetch_all(&self.pool).await.map_err(db)?;
            rows.iter()
                .map(key_row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn update<'a>(&'a self, id: &'a str, u: &'a ApiKeyUpdate) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // COALESCE keeps absent fields; $4 says whether to touch expiry ($5 may be NULL).
            sqlx::query(
                "UPDATE api_keys SET \
                   name = COALESCE($2, name), \
                   check_domains = COALESCE($3, check_domains), \
                   expires_at = CASE WHEN $4 THEN $5 ELSE expires_at END, \
                   require_signer = COALESCE($6, require_signer), \
                   tenant_id = CASE WHEN $7 THEN $8::uuid ELSE tenant_id END \
                 WHERE id = $1::uuid",
            )
            .bind(id)
            .bind(u.name.as_deref())
            .bind(u.check_domains)
            .bind(u.expires_at.is_some())
            .bind(u.expires_at.flatten().map(from_micros))
            .bind(u.require_signer)
            .bind(u.tenant_id.is_some())
            .bind(u.tenant_id.clone().flatten())
            .execute(&self.pool)
            .await
            .map_err(db)?;
            Ok(())
        })
    }

    fn revoke<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query(
                "UPDATE api_keys SET is_active = FALSE WHERE id = $1::uuid AND is_active = TRUE",
            )
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }

    fn domains<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Vec<AllowedDomain>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT domain, created_at FROM allowed_domains \
                 WHERE api_key_id = $1::uuid ORDER BY created_at",
            )
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(db)?;
            rows.iter()
                .map(|r| {
                    Ok(AllowedDomain {
                        domain: r.try_get("domain")?,
                        created_at: micros(r.try_get("created_at")?),
                    })
                })
                .collect::<std::result::Result<_, sqlx::Error>>()
                .map_err(db)
        })
    }

    fn add_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query(
                "INSERT INTO allowed_domains (api_key_id, domain) VALUES ($1::uuid, $2) \
                 ON CONFLICT (api_key_id, domain) DO NOTHING",
            )
            .bind(id)
            .bind(domain)
            .execute(&self.pool)
            .await
            .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }

    fn remove_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM allowed_domains WHERE api_key_id = $1::uuid AND domain = $2")
                .bind(id)
                .bind(domain)
                .execute(&self.pool)
                .await
                .map_err(db)?;
            Ok(())
        })
    }

    fn is_domain_allowed<'a>(
        &'a self,
        id: &'a str,
        domain: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT 1 FROM allowed_domains \
                 WHERE (api_key_id = $1::uuid OR api_key_id IS NULL) AND domain = $2 LIMIT 1",
            )
            .bind(id)
            .bind(domain)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
            Ok(row.is_some())
        })
    }
}
