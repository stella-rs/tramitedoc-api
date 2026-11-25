//! `server_certificates`: metadata in clear, `.pfx` + password only as the sealed blob.

use api_domain::BoxFuture;
use api_domain::*;
use chrono::{DateTime, Utc};
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{Postgres, db, from_micros, micros};

const COLUMNS: &str = "id::text AS id, name, subject, issuer, serial, dni, not_before, not_after, \
     allowed_subjects, tenant_id::text AS tenant_id, is_test, is_active, created_at, last_used_at";

fn row(r: &PgRow) -> std::result::Result<ServerCertificate, sqlx::Error> {
    Ok(ServerCertificate {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        subject: r.try_get("subject")?,
        issuer: r.try_get("issuer")?,
        serial: r.try_get("serial")?,
        dni: r.try_get("dni")?,
        not_before: micros(r.try_get("not_before")?),
        not_after: micros(r.try_get("not_after")?),
        allowed_subjects: r.try_get("allowed_subjects")?,
        tenant_id: r.try_get("tenant_id")?,
        is_test: r.try_get("is_test")?,
        is_active: r.try_get("is_active")?,
        created_at: micros(r.try_get("created_at")?),
        last_used_at: r
            .try_get::<Option<DateTime<Utc>>, _>("last_used_at")?
            .map(micros),
    })
}

fn unique(e: sqlx::Error) -> DomainError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            DomainError::conflict("Ese certificado ya está registrado")
        }
        _ => db(e),
    }
}

impl ServerCertificateRepository for Postgres {
    fn insert(&self, c: NewServerCertificate) -> BoxFuture<'_, Result<ServerCertificate>> {
        Box::pin(async move {
            let sql = format!(
                "INSERT INTO server_certificates \
                   (name, subject, issuer, serial, dni, not_before, not_after, allowed_subjects, sealed, tenant_id, is_test) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::uuid, $11) RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(&c.name)
                .bind(&c.subject)
                .bind(&c.issuer)
                .bind(&c.serial)
                .bind(&c.dni)
                .bind(from_micros(c.not_before))
                .bind(from_micros(c.not_after))
                .bind(&c.allowed_subjects)
                .bind(&c.sealed)
                .bind(c.tenant_id.as_deref())
                .bind(c.is_test)
                .fetch_one(self.pool())
                .await
                .map_err(unique)?;
            row(&r).map_err(db)
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<ServerCertificate>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM server_certificates ORDER BY created_at DESC");
            let rows = sqlx::query(&sql).fetch_all(self.pool()).await.map_err(db)?;
            rows.iter()
                .map(row)
                .collect::<std::result::Result<_, _>>()
                .map_err(db)
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        Box::pin(async move {
            let sql = format!("SELECT {COLUMNS} FROM server_certificates WHERE id = $1::uuid");
            let r = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn sealed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let r = sqlx::query("SELECT sealed FROM server_certificates WHERE id = $1::uuid")
                .bind(id)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.map(|r| r.try_get("sealed")).transpose().map_err(db)
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        u: &'a ServerCertificateUpdate,
    ) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        Box::pin(async move {
            let sql = format!(
                "UPDATE server_certificates SET \
                   name = COALESCE($2, name), \
                   allowed_subjects = COALESCE($3, allowed_subjects), \
                   is_active = COALESCE($4, is_active), \
                   tenant_id = CASE WHEN $5 THEN $6::uuid ELSE tenant_id END, \
                   is_test = COALESCE($7, is_test) \
                 WHERE id = $1::uuid RETURNING {COLUMNS}"
            );
            let r = sqlx::query(&sql)
                .bind(id)
                .bind(u.name.as_deref())
                .bind(u.allowed_subjects.as_ref())
                .bind(u.is_active)
                .bind(u.tenant_id.is_some())
                .bind(u.tenant_id.clone().flatten())
                .bind(u.is_test)
                .fetch_optional(self.pool())
                .await
                .map_err(db)?;
            r.as_ref().map(row).transpose().map_err(db)
        })
    }

    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let r = sqlx::query("DELETE FROM server_certificates WHERE id = $1::uuid")
                .bind(id)
                .execute(self.pool())
                .await
                .map_err(db)?;
            Ok(r.rows_affected() > 0)
        })
    }

    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            sqlx::query("UPDATE server_certificates SET last_used_at = NOW() WHERE id = $1::uuid")
                .bind(id)
                .execute(self.pool())
                .await
                .map_err(db)?;
            Ok(())
        })
    }
}
