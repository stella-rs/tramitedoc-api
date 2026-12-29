//! Entity logos and sample PDFs in memory; like PostgreSQL, sample names are unique per entity.

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready, uuid_v4};

#[derive(Default)]
pub struct MemoryTenantLogos {
    rows: Mutex<Vec<StoredTenantLogo>>,
}

impl TenantLogoRepository for MemoryTenantLogos {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantLogo>>> {
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<TenantLogo> = rows
            .iter()
            .filter(|(l, _)| l.tenant_id == tenant_id)
            .map(|(l, _)| l.clone())
            .collect();
        out.sort_by_key(|l| logo_kind_order(&l.kind));
        ready(Ok(out))
    }
    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTenantLogo>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(l, _)| l.tenant_id == tenant_id && l.kind == kind)
            .cloned()))
    }
    fn upsert(&self, new: NewTenantLogo) -> BoxFuture<'_, Result<TenantLogo>> {
        let logo = TenantLogo {
            tenant_id: new.tenant_id,
            kind: new.kind,
            sha256: new.sha256,
            width: new.width,
            height: new.height,
            size_bytes: new.png.len() as i32,
            updated_at: now(),
        };
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|(l, _)| !(l.tenant_id == logo.tenant_id && l.kind == logo.kind));
        rows.push((logo.clone(), new.png));
        ready(Ok(logo))
    }
    fn upsert_all(&self, new: NewTenantLogo) -> BoxFuture<'_, Result<Vec<TenantLogo>>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for kind in LOGO_KINDS {
                let kind = kind.to_string();
                out.push(
                    self.upsert(NewTenantLogo {
                        kind,
                        ..new.clone()
                    })
                    .await?,
                );
            }
            Ok(out)
        })
    }
    fn delete_all<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(l, _)| l.tenant_id != tenant_id);
        ready(Ok(rows.len() != before))
    }
    fn delete<'a>(&'a self, tenant_id: &'a str, kind: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(l, _)| !(l.tenant_id == tenant_id && l.kind == kind));
        ready(Ok(rows.len() != before))
    }
}

#[derive(Default)]
pub struct MemorySamples {
    rows: Mutex<Vec<StoredSample>>,
}

fn duplicate(rows: &[StoredSample], tenant_id: &str, name: &str, except: &str) -> bool {
    rows.iter()
        .any(|(s, _)| s.id != except && s.tenant_id == tenant_id && s.name == name)
}

fn conflict() -> DomainError {
    DomainError::conflict("Ya existe una plantilla de prueba con ese nombre en la entidad")
}

/// Like the partial unique index on `(tenant_id, doc_type_code)`.
fn duplicate_type(
    rows: &[StoredSample],
    tenant_id: &str,
    code: Option<&str>,
    except: &str,
) -> bool {
    code.is_some_and(|c| {
        rows.iter().any(|(s, _)| {
            s.id != except && s.tenant_id == tenant_id && s.doc_type_code.as_deref() == Some(c)
        })
    })
}

fn type_conflict() -> DomainError {
    DomainError::conflict(DOC_TYPE_TAKEN)
}

impl TenantSampleRepository for MemorySamples {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<TenantSample>>> {
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<TenantSample> = rows
            .iter()
            .filter(|(s, _)| s.tenant_id == tenant_id)
            .map(|(s, _)| s.clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        ready(Ok(out))
    }
    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredSample>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(s, _)| s.tenant_id == tenant_id && s.id == id)
            .cloned()))
    }
    fn insert(&self, new: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>> {
        let mut rows = self.rows.lock().unwrap();
        if duplicate(&rows, &new.tenant_id, &new.name, "") {
            return ready(Err(conflict()));
        }
        if duplicate_type(&rows, &new.tenant_id, new.doc_type_code.as_deref(), "") {
            return ready(Err(type_conflict()));
        }
        let sample = TenantSample {
            id: uuid_v4(),
            tenant_id: new.tenant_id,
            name: new.name,
            description: new.description,
            filename: new.filename,
            pages: new.pages,
            size_bytes: new.pdf.len() as i32,
            sha256: new.sha256,
            profile_id: new.profile_id,
            stamp_style: new.stamp_style,
            doc_type_code: new.doc_type_code,
            created_at: now(),
            updated_at: now(),
        };
        rows.push((sample.clone(), new.pdf));
        ready(Ok(sample))
    }
    fn replace_for_type(&self, new: NewTenantSample) -> BoxFuture<'_, Result<TenantSample>> {
        let of_type =
            |s: &TenantSample| s.tenant_id == new.tenant_id && s.doc_type_code == new.doc_type_code;
        {
            let mut rows = self.rows.lock().unwrap();
            let old = rows.iter().find(|(s, _)| of_type(s));
            let old = old.map(|(s, _)| s.id.clone()).unwrap_or_default();
            if duplicate(&rows, &new.tenant_id, &new.name, &old) {
                return ready(Err(conflict()));
            }
            rows.retain(|(s, _)| !of_type(s));
        }
        self.insert(new)
    }
    fn update<'a>(
        &'a self,
        tenant_id: &'a str,
        id: &'a str,
        u: &'a TenantSampleUpdate,
    ) -> BoxFuture<'a, Result<Option<TenantSample>>> {
        let mut rows = self.rows.lock().unwrap();
        if u.name
            .as_deref()
            .is_some_and(|n| duplicate(&rows, tenant_id, n, id))
        {
            return ready(Err(conflict()));
        }
        if let Some(Some(code)) = &u.doc_type_code
            && duplicate_type(&rows, tenant_id, Some(code), id)
        {
            return ready(Err(type_conflict()));
        }
        let out = rows
            .iter_mut()
            .find(|(s, _)| s.tenant_id == tenant_id && s.id == id)
            .map(|(s, _)| {
                if let Some(v) = &u.name {
                    s.name = v.clone();
                }
                if let Some(v) = &u.description {
                    s.description = v.clone();
                }
                if let Some(v) = &u.profile_id {
                    s.profile_id = v.clone();
                }
                if let Some(v) = &u.stamp_style {
                    s.stamp_style = v.clone();
                }
                if let Some(v) = &u.doc_type_code {
                    s.doc_type_code = v.clone();
                }
                s.updated_at = now();
                s.clone()
            });
        ready(Ok(out))
    }
    fn delete<'a>(&'a self, tenant_id: &'a str, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(s, _)| !(s.tenant_id == tenant_id && s.id == id));
        ready(Ok(rows.len() != before))
    }
}
