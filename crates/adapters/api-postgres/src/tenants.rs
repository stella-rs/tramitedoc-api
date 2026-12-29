//! `tenants`: entities and the Zitadel their users' tokens must come from.

use api_domain::BoxFuture;
use api_domain::*;
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{Postgres, db, micros};

const COLUMNS: &str = "id::text AS id, slug, name, issuer, audiences, dni_claim, is_active, logo_label, created_at, updated_at";

fn row(r: &PgRow) -> std::result::Result<Tenant, sqlx::Error> {
    Ok(Tenant {
        id: r.try_get("id")?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        issuer: r.try_get("issuer")?,
        audiences: r.try_get("audiences")?,
        dni_claim: r.try_get("dni_claim")?,
        is_active: r.try_get("is_active")?,
        logo_label: r.try_get("logo_label")?,
        created_at: micros(r.try_get("created_at")?),
        updated_at: micros(r.try_get("updated_at")?),
    })
}

fn unique(e: sqlx::Error) -> DomainError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            DomainError::conflict("Ya existe una entidad con ese nombre")
        }
        sqlx::Error::Database(d) if d.is_foreign_key_violation() => DomainError::conflict(
            "La entidad tiene sistemas o certificados; muévelos o desactiva la entidad",
        ),
        _ => db(e),
    }
}

impl TenantRepository for Postgres {
    fn insert(&self, t: NewTenant) -> BoxFuture<'_, Result<Tenant>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO tenants (slug, name, issuer, audiences, dni_claim) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&t.slug)
                .bind(&t.name)
                .bind(&t.issuer)
                .bind(&t.audiences)
                .bind(&t.dni_claim)
                .fetch_one(self.pool())
                .await
                .map_err(unique)?;
            row(&r).map_err(db)
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<Tenant>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM tenants ORDER BY name");
            let rows = sqlx::query(&sql).fetch_all(self.pool()).await.map_err(db)?;
            rows.iter()
                .map(row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM tenants WHERE id = $1::uuid");
            let r = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM tenants WHERE slug = $1");
            let r = sqlx::query(&sql)
                .bind(slug)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        u: &'a TenantUpdate,
    ) -> BoxFuture<'a, Result<Option<Tenant>>> {
        Box::pin(async move {
            let sql = format!(
                "UPDATE tenants SET \
                   name = COALESCE($2, name), \
                   issuer = COALESCE($3, issuer), \
                   audiences = COALESCE($4, audiences), \
                   dni_claim = COALESCE($5, dni_claim), \
                   is_active = COALESCE($6, is_active), \
                   logo_label = COALESCE($7, logo_label), \
                   updated_at = NOW() \
                 WHERE id = $1::uuid RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(id)
                .bind(u.name.as_deref())
                .bind(u.issuer.as_deref())
                .bind(u.audiences.as_ref())
                .bind(u.dni_claim.as_deref())
                .bind(u.is_active)
                .bind(u.logo_label)
                .fetch_optional(self.pool())
                .await
                .map_err(unique)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query("DELETE FROM tenants WHERE id = $1::uuid")
                .bind(id)
                .execute(self.pool())
                .await
                .map_err(unique)?;
            Ok(r.rows_affected() > 0)
        })
    }
}
