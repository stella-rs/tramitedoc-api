//! Entities in memory; like the PostgreSQL unique index, names are unique.

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready, uuid_v4};

#[derive(Default)]
pub struct MemoryTenants {
    rows: Mutex<Vec<Tenant>>,
}

fn duplicate(rows: &[Tenant], name: &str, except: &str) -> bool {
    rows.iter().any(|t| t.id != except && t.name == name)
}

fn conflict() -> DomainError {
    DomainError::conflict("Ya existe una entidad con ese nombre")
}

impl TenantRepository for MemoryTenants {
    fn insert(&self, new: NewTenant) -> BoxFuture<'_, Result<Tenant>> {
        let mut rows = self.rows.lock().unwrap();
        if duplicate(&rows, &new.name, "") {
            return ready(Err(conflict()));
        }
        let t = Tenant {
            id: uuid_v4(),
            slug: new.slug,
            name: new.name,
            issuer: new.issuer,
            audiences: new.audiences,
            dni_claim: new.dni_claim,
            is_active: true,
            logo_label: false,
            created_at: now(),
            updated_at: now(),
        };
        rows.push(t.clone());
        ready(Ok(t))
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<Tenant>>> {
        let mut rows = self.rows.lock().unwrap().clone();
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        ready(Ok(rows))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().find(|t| t.id == id).cloned()))
    }
    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Tenant>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().find(|t| t.slug == slug).cloned()))
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        u: &'a TenantUpdate,
    ) -> BoxFuture<'a, Result<Option<Tenant>>> {
        let mut rows = self.rows.lock().unwrap();
        if u.name.as_deref().is_some_and(|n| duplicate(&rows, n, id)) {
            return ready(Err(conflict()));
        }
        let out = rows.iter_mut().find(|t| t.id == id).map(|t| {
            if let Some(v) = &u.name {
                t.name = v.clone();
            }
            if let Some(v) = &u.issuer {
                t.issuer = v.clone();
            }
            if let Some(v) = &u.audiences {
                t.audiences = v.clone();
            }
            if let Some(v) = &u.dni_claim {
                t.dni_claim = v.clone();
            }
            if let Some(v) = u.is_active {
                t.is_active = v;
            }
            if let Some(v) = u.logo_label {
                t.logo_label = v;
            }
            t.updated_at = now();
            t.clone()
        });
        ready(Ok(out))
    }
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|t| t.id != id);
        ready(Ok(rows.len() != before))
    }
}
