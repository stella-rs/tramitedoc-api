use std::sync::{Arc, Mutex};

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{MemoryKeys, now, ready};

#[derive(Default)]
pub struct MemoryAudit {
    /// Oldest first; `key_name` is resolved when listing.
    entries: Mutex<Vec<AuditEntry>>,
    /// Resolves `key_name` like the PostgreSQL `LEFT JOIN`.
    pub keys: Option<Arc<MemoryKeys>>,
}

impl MemoryAudit {
    pub fn new(keys: Arc<MemoryKeys>) -> Self {
        Self {
            entries: Mutex::default(),
            keys: Some(keys),
        }
    }

    /// Name and entity of a key.
    fn key(&self, id: Option<&str>) -> Option<(String, Option<String>)> {
        let rows = self.keys.as_ref()?.rows.lock().unwrap();
        rows.iter()
            .find(|r| Some(r.key.id.as_str()) == id)
            .map(|r| (r.key.name.clone(), r.key.tenant_id.clone()))
    }

    fn push(&self, mut e: AuditEntry) {
        let mut entries = self.entries.lock().unwrap();
        e.id = entries.len() as i64 + 1;
        entries.push(e);
    }

    fn found(&self, f: &AuditFilter) -> Vec<AuditEntry> {
        let entries = self.entries.lock().unwrap().clone();
        entries
            .into_iter()
            .rev()
            .map(|mut e| {
                e.key_name = self.key(e.api_key_id.as_deref()).map(|(name, _)| name);
                e
            })
            .filter(|e| matches(e, f))
            .collect()
    }
}

fn matches(e: &AuditEntry, f: &AuditFilter) -> bool {
    let kind = match f.kind {
        AuditKind::All => true,
        AuditKind::Events => e.event.is_some(),
        AuditKind::Signatures => e.event.is_none(),
    };
    let text = f.text.as_ref().is_none_or(|t| {
        let ev = e.event.clone().unwrap_or_default();
        let target = ev.target.unwrap_or_default();
        let who = e.details.signer.clone().unwrap_or_default();
        [
            Some(e.action.clone()),
            e.key_name.clone(),
            e.error.clone(),
            e.pdf_hash.clone(),
            e.pfx_domain.clone(),
            e.details.cert_subject.clone(),
            Some(who.subject),
            Some(who.name),
            Some(who.email),
            Some(who.dni),
            target.id,
            target.name,
            ev.detail,
        ]
        .into_iter()
        .flatten()
        .any(|v| v.to_lowercase().contains(&t.to_lowercase()))
    });
    kind && text
        && (f.tenant_id.is_none() || e.tenant_id == f.tenant_id)
        && f.action.as_ref().is_none_or(|a| *a == e.action)
        && f.success.is_none_or(|s| s == e.success)
}

impl AuditLog for MemoryAudit {
    fn record(&self, e: NewAuditEntry) -> BoxFuture<'_, Result<()>> {
        let tenant_id = self.key(e.api_key_id.as_deref()).and_then(|(_, t)| t);
        self.push(AuditEntry {
            id: 0,
            api_key_id: e.api_key_id,
            key_name: None,
            action: e.action.as_str().into(),
            pfx_domain: e.pfx_domain,
            pdf_hash: e.pdf_hash,
            pages_stamped: Some(e.pages_stamped),
            success: e.success,
            error: e.error,
            details: e.details,
            tenant_id,
            tenant_name: None,
            event: None,
            time: now(),
        });
        ready(Ok(()))
    }

    fn record_event(&self, e: NewAuditEvent) -> BoxFuture<'_, Result<()>> {
        let key_tenant = self.key(e.api_key_id.as_deref()).and_then(|(_, t)| t);
        self.push(AuditEntry {
            id: 0,
            api_key_id: e.api_key_id,
            key_name: None,
            action: e.action,
            pfx_domain: None,
            pdf_hash: None,
            pages_stamped: None,
            success: e.success,
            error: e.error,
            details: AuditDetails {
                signer: e.who,
                client_ip: e.client_ip,
                ..Default::default()
            },
            tenant_id: e.tenant_id.or(key_tenant),
            tenant_name: None,
            event: Some(e.event),
            time: now(),
        });
        ready(Ok(()))
    }

    fn list<'a>(
        &'a self,
        filter: &'a AuditFilter,
        limit: i64,
        offset: i64,
    ) -> BoxFuture<'a, Result<Vec<AuditEntry>>> {
        ready(Ok(self
            .found(filter)
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect()))
    }

    fn count<'a>(&'a self, filter: &'a AuditFilter) -> BoxFuture<'a, Result<i64>> {
        ready(Ok(self.found(filter).len() as i64))
    }
}
