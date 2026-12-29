//! Server certificates in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready, uuid_v4};

struct Row {
    cert: ServerCertificate,
    sealed: Vec<u8>,
    key: Option<CertificateKeyState>,
}

#[derive(Default)]
pub struct MemoryCertificates {
    rows: Mutex<Vec<Row>>,
}

impl ServerCertificateRepository for MemoryCertificates {
    fn insert(&self, c: NewServerCertificate) -> BoxFuture<'_, Result<ServerCertificate>> {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .iter()
            .any(|r| r.cert.issuer == c.issuer && r.cert.serial == c.serial)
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
            has_key: c.key_hash.is_some(),
            is_active: true,
            created_at: now(),
            last_used_at: None,
        };
        rows.push(Row {
            cert: cert.clone(),
            sealed: c.sealed,
            key: c.key_hash.map(CertificateKeyState::new),
        });
        ready(Ok(cert))
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<ServerCertificate>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().rev().map(|r| r.cert.clone()).collect()))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|r| r.cert.id == id)
            .map(|r| r.cert.clone())))
    }
    fn sealed<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|r| r.cert.id == id)
            .map(|r| r.sealed.clone())))
    }
    fn key_state<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateKeyState>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|r| r.cert.id == id)
            .and_then(|r| r.key.clone())))
    }
    fn settle_key<'a>(
        &'a self,
        id: &'a str,
        matches: bool,
        now: Micros,
    ) -> BoxFuture<'a, Result<std::result::Result<(), KeyRefusal>>> {
        let mut rows = self.rows.lock().unwrap();
        let key = rows
            .iter_mut()
            .find(|r| r.cert.id == id)
            .and_then(|r| r.key.as_mut());
        ready(Ok(key.map_or(Ok(()), |k| k.settle(matches, now))))
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        u: &'a ServerCertificateUpdate,
    ) -> BoxFuture<'a, Result<Option<ServerCertificate>>> {
        let mut rows = self.rows.lock().unwrap();
        let out = rows.iter_mut().find(|r| r.cert.id == id).map(|r| {
            let c = &mut r.cert;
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
            if let Some(h) = &u.key_hash {
                r.key = Some(CertificateKeyState::new(h.clone()));
                c.has_key = true;
            }
            c.clone()
        });
        ready(Ok(out))
    }
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|r| r.cert.id != id);
        ready(Ok(rows.len() != before))
    }
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(r) = rows.iter_mut().find(|r| r.cert.id == id) {
            r.cert.last_used_at = Some(now());
        }
        ready(Ok(()))
    }
}
