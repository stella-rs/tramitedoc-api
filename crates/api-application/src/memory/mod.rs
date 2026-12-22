//! In-memory repositories (tests and development without PostgreSQL).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

mod certificates;
mod doc_type_stamps;
mod logos;
mod sessions;
mod sgd;
mod sgd_templates;
mod tenant_assets;
mod tenants;

pub use certificates::MemoryCertificates;
pub use doc_type_stamps::MemoryDocTypeStamps;
pub use logos::MemoryLogos;
pub use sessions::{DisabledSessions, MemorySessions, StaticSigners};
pub use sgd::MemorySgdStatus;
pub use sgd_templates::MemorySgdTemplates;
pub use tenant_assets::{MemorySamples, MemoryTenantLogos};
pub use tenants::MemoryTenants;

pub(crate) fn now() -> Micros {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i64)
}

/// v4-shaped UUID from a counter: these repositories are test doubles, so no randomness (and deterministic).
pub(crate) fn uuid_v4() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut b = [0u8; 16];
    b[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = super::keys::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

struct Row {
    key: ApiKey,
    hash: String,
}

#[derive(Default)]
pub struct MemoryKeys {
    rows: Mutex<Vec<Row>>,
    /// (key, domain, created at); key `None` = global.
    domains: Mutex<Vec<(Option<String>, String, Micros)>>,
}

impl MemoryKeys {
    /// Domain allowed for every key (`api_key_id IS NULL`).
    pub fn allow_global(&self, domain: &str) {
        self.domains
            .lock()
            .unwrap()
            .push((None, domain.to_string(), now()));
    }
}

pub(crate) fn ready<'a, T: Send + 'a>(v: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(v))
}

impl ApiKeyRepository for MemoryKeys {
    fn insert(&self, new: NewApiKey) -> BoxFuture<'_, Result<ApiKey>> {
        let key = ApiKey {
            id: uuid_v4(),
            slug: new.slug,
            name: new.name,
            is_active: true,
            check_domains: new.check_domains,
            require_signer: new.require_signer,
            tenant_id: new.tenant_id,
            created_at: now(),
            last_used_at: None,
            expires_at: new.expires_at,
        };
        self.rows.lock().unwrap().push(Row {
            key: key.clone(),
            hash: new.key_hash,
        });
        ready(Ok(key))
    }
    fn find_by_hash<'a>(&'a self, h: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().find(|r| r.hash == h).map(|r| r.key.clone())))
    }
    fn touch<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<()>> {
        for r in self.rows.lock().unwrap().iter_mut() {
            if r.key.id == id {
                r.key.last_used_at = Some(now());
            }
        }
        ready(Ok(()))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|r| r.key.id == id)
            .map(|r| r.key.clone())))
    }
    fn find_by_slug<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<ApiKey>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .find(|r| r.key.slug == slug)
            .map(|r| r.key.clone())))
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<ApiKey>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().rev().map(|r| r.key.clone()).collect()))
    }
    fn update<'a>(&'a self, id: &'a str, u: &'a ApiKeyUpdate) -> BoxFuture<'a, Result<()>> {
        for r in self.rows.lock().unwrap().iter_mut() {
            if r.key.id == id {
                if let Some(n) = &u.name {
                    r.key.name = n.clone();
                }
                if let Some(c) = u.check_domains {
                    r.key.check_domains = c;
                }
                if let Some(c) = u.require_signer {
                    r.key.require_signer = c;
                }
                if let Some(e) = u.expires_at {
                    r.key.expires_at = e;
                }
                if let Some(t) = &u.tenant_id {
                    r.key.tenant_id = t.clone();
                }
            }
        }
        ready(Ok(()))
    }
    fn revoke<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let hit = rows
            .iter_mut()
            .find(|r| r.key.id == id && r.key.is_active)
            .map(|r| r.key.is_active = false)
            .is_some();
        ready(Ok(hit))
    }
    fn domains<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Vec<AllowedDomain>>> {
        let d = self.domains.lock().unwrap();
        ready(Ok(d
            .iter()
            .filter(|(k, _, _)| k.as_deref() == Some(id))
            .map(|(_, domain, at)| AllowedDomain {
                domain: domain.clone(),
                created_at: *at,
            })
            .collect()))
    }
    fn add_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut d = self.domains.lock().unwrap();
        let dup = d
            .iter()
            .any(|(k, x, _)| k.as_deref() == Some(id) && x == domain);
        if !dup {
            d.push((Some(id.to_string()), domain.to_string(), now()));
        }
        ready(Ok(!dup))
    }
    fn remove_domain<'a>(&'a self, id: &'a str, domain: &'a str) -> BoxFuture<'a, Result<()>> {
        self.domains
            .lock()
            .unwrap()
            .retain(|(k, x, _)| !(k.as_deref() == Some(id) && x == domain));
        ready(Ok(()))
    }
    fn is_domain_allowed<'a>(
        &'a self,
        id: &'a str,
        domain: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let d = self.domains.lock().unwrap();
        ready(Ok(d.iter().any(|(k, x, _)| {
            (k.is_none() || k.as_deref() == Some(id)) && x == domain
        })))
    }
}

#[derive(Default)]
pub struct MemoryAudit {
    entries: Mutex<Vec<NewAuditEntry>>,
    /// Resolves `key_name` like the PostgreSQL `LEFT JOIN`.
    pub keys: Option<std::sync::Arc<MemoryKeys>>,
}

impl MemoryAudit {
    pub fn new(keys: std::sync::Arc<MemoryKeys>) -> Self {
        Self {
            entries: Mutex::default(),
            keys: Some(keys),
        }
    }
}

impl AuditLog for MemoryAudit {
    fn record(&self, entry: NewAuditEntry) -> BoxFuture<'_, Result<()>> {
        self.entries.lock().unwrap().push(entry);
        ready(Ok(()))
    }
    fn list(&self, limit: i64, offset: i64) -> BoxFuture<'_, Result<Vec<AuditEntry>>> {
        let entries = self.entries.lock().unwrap();
        let name = |id: &Option<String>| {
            let keys = self.keys.as_ref()?;
            let rows = keys.rows.lock().unwrap();
            rows.iter()
                .find(|r| Some(&r.key.id) == id.as_ref())
                .map(|r| r.key.name.clone())
        };
        let out = entries
            .iter()
            .enumerate()
            .rev()
            .skip(offset as usize)
            .take(limit as usize)
            .map(|(i, e)| AuditEntry {
                id: i as i64 + 1,
                api_key_id: e.api_key_id.clone(),
                key_name: name(&e.api_key_id),
                action: e.action.as_str().into(),
                pfx_domain: e.pfx_domain.clone(),
                pdf_hash: e.pdf_hash.clone(),
                pages_stamped: Some(e.pages_stamped),
                success: e.success,
                error: e.error.clone(),
                details: e.details.clone(),
                time: now(),
            })
            .collect();
        ready(Ok(out))
    }
}

/// Signing profiles in memory; like the PostgreSQL unique index, `(api_key_id, name)` is unique.
#[derive(Default)]
pub struct MemoryProfiles {
    rows: Mutex<Vec<SigningProfile>>,
}

impl MemoryProfiles {
    fn conflict(rows: &[SigningProfile], p: &NewSigningProfile, except: &str) -> Result<()> {
        if rows
            .iter()
            .any(|r| r.id != except && r.api_key_id == p.api_key_id && r.name == p.name)
        {
            return Err(td_domain::DomainError::conflict(
                "Ya existe un perfil de firma con ese nombre para esa key",
            ));
        }
        Ok(())
    }
}

fn profile_from(id: String, p: &NewSigningProfile, created_at: Micros) -> SigningProfile {
    SigningProfile {
        id,
        api_key_id: p.api_key_id.clone(),
        name: p.name.clone(),
        signature_level: p.signature_level.clone(),
        tsa_url: p.tsa_url.clone(),
        reason: p.reason.clone(),
        cargo: p.cargo.clone(),
        lugar: p.lugar.clone(),
        page_mode: p.page_mode.clone(),
        pages: p.pages.clone(),
        stamp_x: p.stamp_x,
        stamp_y: p.stamp_y,
        visto_bueno: p.visto_bueno,
        stamp_style: p.stamp_style.clone(),
        logo_url: p.logo_url.clone(),
        created_at,
        updated_at: now(),
    }
}

impl SigningProfileRepository for MemoryProfiles {
    fn insert(&self, new: NewSigningProfile) -> BoxFuture<'_, Result<SigningProfile>> {
        let mut rows = self.rows.lock().unwrap();
        let result = Self::conflict(&rows, &new, "").map(|()| {
            let p = profile_from(uuid_v4(), &new, now());
            rows.push(p.clone());
            p
        });
        ready(result)
    }
    fn list<'a>(
        &'a self,
        key: Option<Option<&'a str>>,
    ) -> BoxFuture<'a, Result<Vec<SigningProfile>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows
            .iter()
            .rev()
            .filter(|p| key.is_none_or(|k| p.api_key_id.as_deref() == k))
            .cloned()
            .collect()))
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<SigningProfile>>> {
        let rows = self.rows.lock().unwrap();
        ready(Ok(rows.iter().find(|p| p.id == id).cloned()))
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        new: &'a NewSigningProfile,
    ) -> BoxFuture<'a, Result<Option<SigningProfile>>> {
        let mut rows = self.rows.lock().unwrap();
        if let Err(e) = Self::conflict(&rows, new, id) {
            return ready(Err(e));
        }
        let out = rows.iter_mut().find(|p| p.id == id).map(|p| {
            *p = profile_from(id.to_string(), new, p.created_at);
            p.clone()
        });
        ready(Ok(out))
    }
    fn delete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool>> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|p| p.id != id);
        ready(Ok(rows.len() != before))
    }
}
