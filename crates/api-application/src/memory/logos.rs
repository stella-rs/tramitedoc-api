//! System logos in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready};

#[derive(Default)]
pub struct MemoryLogos {
    rows: Mutex<Vec<(SystemLogo, Vec<u8>)>>,
}

impl SystemLogoRepository for MemoryLogos {
    fn list<'a>(&'a self, api_key_id: &'a str) -> BoxFuture<'a, Result<Vec<SystemLogo>>> {
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<SystemLogo> = rows
            .iter()
            .filter(|(l, _)| l.api_key_id == api_key_id)
            .map(|(l, _)| l.clone())
            .collect();
        out.sort_by_key(|l| logo_kind_order(&l.kind));
        ready(Ok(out))
    }
    fn get<'a>(
        &'a self,
        api_key_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredLogo>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(l, _)| l.api_key_id == api_key_id && l.kind == kind)
            .cloned()))
    }
    fn upsert(&self, new: NewSystemLogo) -> BoxFuture<'_, Result<SystemLogo>> {
        let logo = SystemLogo {
            api_key_id: new.api_key_id,
            kind: new.kind,
            sha256: new.sha256,
            width: new.width,
            height: new.height,
            size_bytes: new.png.len() as i32,
            updated_at: now(),
        };
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|(l, _)| !(l.api_key_id == logo.api_key_id && l.kind == logo.kind));
        rows.push((logo.clone(), new.png));
        ready(Ok(logo))
    }
    fn delete<'a>(&'a self, api_key_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(l, _)| !(l.api_key_id == api_key_id && l.kind == kind));
        ready(Ok(rows.len() != before))
    }
}
