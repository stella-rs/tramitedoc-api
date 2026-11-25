//! Server certificates in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready, uuid_v4};

#[derive(Default)]
pub struct MemoryCertificates {
    rows: Mutex<Vec<(ServerCertificate, Vec<u8>)>>,
}

impl ServerCertificateRepository for MemoryCertificates {
    fn insert(&self, c: NewServerCertificate) -> BoxFuture<'_, Result<ServerCertificate>> {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .iter()
            .any(|(r, _)| r.issuer == c.issuer && r.serial == c.serial)
        {
            return ready(Err(DomainError::conflict(
                "Ese certificado ya está registrado",
            )));
        }
        let cert = ServerCertificate {
            id: uuid_v4(),
            name: c.name,
            subject: c.subject,
            issuer: c.issuer,
            serial: c.serial,
            dni: c.dni,
            not_before: c.not_before,
            not_after: c.not_after,
            allowed_subjects: c.allowed_subjects,
            tenant_id: c.tenant_id,
            is_test: c.is_test,
            is_active: true,
            created_at: now(),
            last_used_at: None,
        };
        rows.push((cert.clone(), c.sealed));
        ready(Ok(cert))
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<ServerCertificate>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().rev().map(|(c, _)| c.clone()).collect()))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(c, _)| c.id == id)
            .map(|(c, _)| c.clone())))
    }
    fn sealed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(c, _)| c.id == id)
            .map(|(_, s)| s.clone())))
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        u: &'a ServerCertificateUpdate,
    ) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        let mut rows = self.rows.lock().unwrap();
        let out = rows.iter_mut().find(|(c, _)| c.id == id).map(|(c, _)| {
            if let Some(n) = &u.name {
                c.name = n.clone();
            }
            if let Some(a) = &u.allowed_subjects {
                c.allowed_subjects = a.clone();
            }
            if let Some(a) = u.is_active {
                c.is_active = a;
            }
            if let Some(t) = &u.tenant_id {
                c.tenant_id = t.clone();
            }
            if let Some(t) = u.is_test {
                c.is_test = t;
            }
            c.clone()
        });
        ready(Ok(out))
    }
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(c, _)| c.id != id);
        ready(Ok(rows.len() != before))
    }
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>> {
        let mut rows = self.rows.lock().unwrap();
        if let Some((c, _)) = rows.iter_mut().find(|(c, _)| c.id == id) {
            c.last_used_at = Some(now());
        }
        ready(Ok(()))
    }
}
