//! `tenant_users`: [`TenantUserRepository`] for [`Postgres`].

use api_domain::{BoxFuture, NewTenantUser, Result, TenantUser, TenantUserRepository};
use sqlx::Row;

use crate::{Postgres, db, micros};

impl TenantUserRepository for Postgres {
    fn replace<'a>(
        &'a self,
        tenant_id: &'a str,
        users: Vec<NewTenantUser>,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move {
            let dnis: Vec<&str> = users.iter().map(|u| u.dni.as_str()).collect();
            let names: Vec<&str> = users.iter().map(|u| u.full_name.as_str()).collect();
            let mut tx = self.pool().begin().await.map_err(db)?;
            // Anti-join instead of `<> ALL`: linear with thousands of users.
            let deleted = sqlx::query(
                "DELETE FROM tenant_users u WHERE u.tenant_id = $1::uuid AND NOT EXISTS \
                   (SELECT 1 FROM UNNEST($2::text[]) AS n(dni) WHERE n.dni = u.dni)",
            )
            .bind(tenant_id)
            .bind(&dnis)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            let saved = sqlx::query(
                "INSERT INTO tenant_users (tenant_id, dni, full_name) \
                 SELECT $1::uuid, d, n FROM UNNEST($2::text[], $3::text[]) AS u(d, n) \
                 ON CONFLICT (tenant_id, dni) DO UPDATE \
                   SET full_name = EXCLUDED.full_name, updated_at = NOW() \
                   WHERE tenant_users.full_name <> EXCLUDED.full_name",
            )
            .bind(tenant_id)
            .bind(&dnis)
            .bind(&names)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)?;
            Ok(deleted.rows_affected() + saved.rows_affected())
        })
    }

    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantUser>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT tenant_id::text AS tenant_id, dni, full_name, updated_at FROM tenant_users \
                 WHERE tenant_id = $1::uuid ORDER BY full_name, dni",
            )
            .bind(tenant_id)
            .fetch_all(self.pool())
            .await
            .map_err(db)?;
            rows.iter()
                .map(|r| {
                    Ok(TenantUser {
                        tenant_id: r.try_get("tenant_id")?,
                        dni: r.try_get("dni")?,
                        full_name: r.try_get("full_name")?,
                        updated_at: micros(r.try_get("updated_at")?),
                    })
                })
                .collect::<std::result::Result<_, sqlx::Error>>()
                .map_err(db)
        })
    }
}
