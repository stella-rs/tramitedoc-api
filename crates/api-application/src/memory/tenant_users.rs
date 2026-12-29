//! Entity users in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready};

#[derive(Default)]
pub struct MemoryTenantUsers {
    rows: Mutex<Vec<TenantUser>>,
}

impl TenantUserRepository for MemoryTenantUsers {
    fn replace<'a>(
        &'a self,
        tenant_id: &'a str,
        users: Vec<NewTenantUser>,
    ) -> BoxFuture<'a, Result<u64>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|r| r.tenant_id != tenant_id || users.iter().any(|u| u.dni == r.dni));
        let mut changed = (before - rows.len()) as u64;
        for u in users {
            let current = rows
                .iter_mut()
                .find(|r| r.tenant_id == tenant_id && r.dni == u.dni);
            match current {
                Some(r) if r.full_name == u.full_name => continue,
                Some(r) => (r.full_name, r.updated_at) = (u.full_name, now()),
                None => rows.push(TenantUser {
                    tenant_id: tenant_id.into(),
                    dni: u.dni,
                    full_name: u.full_name,
                    updated_at: now(),
                }),
            }
            changed += 1;
        }
        ready(Ok(changed))
    }

    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantUser>>> {
        let mut out: Vec<TenantUser> = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| (&a.full_name, &a.dni).cmp(&(&b.full_name, &b.dni)));
        ready(Ok(out))
    }
}
