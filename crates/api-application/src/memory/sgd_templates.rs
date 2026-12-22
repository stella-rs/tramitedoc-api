//! SGD catalog and templates in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready};

#[derive(Default)]
pub struct MemorySgdTemplates {
    types: Mutex<Vec<SgdDocumentType>>,
    templates: Mutex<Vec<StoredTemplate>>,
}

fn by_code<T>(mut v: Vec<T>, code: impl Fn(&T) -> &str) -> Vec<T> {
    v.sort_by(|a, b| code(a).cmp(code(b)));
    v
}

impl MemorySgdTemplates {
    fn meta(t: &NewTenantTemplate) -> TenantTemplate {
        TenantTemplate {
            tenant_id: t.tenant_id.clone(),
            doc_type_code: t.doc_type_code.clone(),
            filename: t.filename.clone(),
            sha256: t.sha256.clone(),
            size_bytes: t.docx.len() as i32,
            source: t.source.clone(),
            updated_at: now(),
        }
    }
}

impl SgdTemplateRepository for MemorySgdTemplates {
    fn replace_catalog<'a>(
        &'a self,
        tenant_id: &'a str,
        types: Vec<NewSgdDocumentType>,
    ) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>> {
        let mut rows = self.types.lock().unwrap();
        rows.retain(|t| t.tenant_id != tenant_id);
        let at = now();
        let fresh: Vec<SgdDocumentType> = types
            .into_iter()
            .map(|t| SgdDocumentType {
                tenant_id: tenant_id.to_string(),
                code: t.code,
                name: t.name,
                group_code: t.group_code,
                active: t.active,
                sgd_template_sha256: t.sgd_template_sha256,
                updated_at: at,
            })
            .collect();
        rows.extend(fresh.iter().cloned());
        ready(Ok(by_code(fresh, |t| &t.code)))
    }
    fn catalog<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<SgdDocumentType>>> {
        let rows = self.types.lock().unwrap();
        let out = rows
            .iter()
            .filter(|t| t.tenant_id == tenant_id)
            .cloned()
            .collect();
        ready(Ok(by_code(out, |t| &t.code)))
    }
    fn get_type<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<SgdDocumentType>>> {
        let rows = self.types.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|t| t.tenant_id == tenant_id && t.code == code)
            .cloned()))
    }
    fn list_templates<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TenantTemplate>>> {
        let rows = self.templates.lock().unwrap();
        let out = rows
            .iter()
            .filter(|(t, _)| t.tenant_id == tenant_id)
            .map(|(t, _)| t.clone())
            .collect();
        ready(Ok(by_code(out, |t| &t.doc_type_code)))
    }
    fn get_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredTemplate>>> {
        let rows = self.templates.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|(t, _)| t.tenant_id == tenant_id && t.doc_type_code == code)
            .cloned()))
    }
    fn upsert_template(&self, new: NewTenantTemplate) -> BoxFuture<'_, Result<TenantTemplate>> {
        let meta = Self::meta(&new);
        let mut rows = self.templates.lock().unwrap();
        rows.retain(|(t, _)| {
            !(t.tenant_id == new.tenant_id && t.doc_type_code == new.doc_type_code)
        });
        rows.push((meta.clone(), new.docx));
        ready(Ok(meta))
    }
    fn insert_template(
        &self,
        new: NewTenantTemplate,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>> {
        let mut rows = self.templates.lock().unwrap();
        if rows
            .iter()
            .any(|(t, _)| t.tenant_id == new.tenant_id && t.doc_type_code == new.doc_type_code)
        {
            return ready(Ok(None));
        }
        let meta = Self::meta(&new);
        rows.push((meta.clone(), new.docx));
        ready(Ok(Some(meta)))
    }
    fn replace_template(
        &self,
        new: NewTenantTemplate,
        expected_sha256: String,
    ) -> BoxFuture<'_, Result<Option<TenantTemplate>>> {
        let mut rows = self.templates.lock().unwrap();
        let Some(row) = rows.iter_mut().find(|(t, _)| {
            t.tenant_id == new.tenant_id
                && t.doc_type_code == new.doc_type_code
                && t.sha256 == expected_sha256
        }) else {
            return ready(Ok(None));
        };
        let meta = Self::meta(&new);
        *row = (meta.clone(), new.docx);
        ready(Ok(Some(meta)))
    }
    fn delete_template<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.templates.lock().unwrap();
        let before = rows.len();
        rows.retain(|(t, _)| !(t.tenant_id == tenant_id && t.doc_type_code == code));
        ready(Ok(rows.len() != before))
    }
}
