//! Stamps per document type in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready};

#[derive(Default)]
pub struct MemoryDocTypeStamps {
    rows: Mutex<Vec<DocTypeStamp>>,
}

fn same(s: &DocTypeStamp, tenant_id: &str, code: &str, style: &str) -> bool {
    s.tenant_id == tenant_id && s.doc_type_code == code && s.stamp_style == style
}

impl DocTypeStampRepository for MemoryDocTypeStamps {
    fn list<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Vec<DocTypeStamp>>> {
        let mut out: Vec<DocTypeStamp> = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            (&a.doc_type_code, &a.stamp_style).cmp(&(&b.doc_type_code, &b.stamp_style))
        });
        ready(Ok(out))
    }

    fn get<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<Option<DocTypeStamp>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|s| same(s, tenant_id, code, style))
            .cloned()))
    }

    fn save(
        &self,
        s: NewDocTypeStamp,
        expected_version: Option<i32>,
    ) -> BoxFuture<'_, Result<Option<DocTypeStamp>>> {
        let mut rows = self.rows.lock().unwrap();
        let current = rows
            .iter()
            .position(|r| same(r, &s.tenant_id, &s.doc_type_code, &s.stamp_style));
        let version = match (current, expected_version) {
            (Some(i), Some(v)) if rows[i].version != v => return ready(Ok(None)),
            (None, Some(_)) => return ready(Ok(None)),
            (Some(i), _) => rows[i].version + 1,
            (None, None) => 1,
        };
        let saved = DocTypeStamp {
            tenant_id: s.tenant_id,
            doc_type_code: s.doc_type_code,
            stamp_style: s.stamp_style,
            page_mode: s.page_mode,
            pages: s.pages,
            stamp_x: s.stamp_x,
            stamp_y: s.stamp_y,
            locked: s.locked,
            version,
            updated_by: s.updated_by,
            updated_at: now(),
        };
        match current {
            Some(i) => rows[i] = saved.clone(),
            None => rows.push(saved.clone()),
        }
        ready(Ok(Some(saved)))
    }

    fn delete<'a>(
        &'a self,
        tenant_id: &'a str,
        code: &'a str,
        style: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|s| !same(s, tenant_id, code, style));
        ready(Ok(rows.len() != before))
    }
}
