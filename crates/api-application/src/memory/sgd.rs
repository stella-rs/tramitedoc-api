//! SGD statuses in memory (tests and development without PostgreSQL).

use std::sync::Mutex;

use api_domain::*;
use td_domain::Result;
use td_domain::ports::BoxFuture;

use super::{now, ready};

#[derive(Default)]
pub struct MemorySgdStatus {
    rows: Mutex<Vec<SgdStatus>>,
}

impl SgdStatusRepository for MemorySgdStatus {
    fn upsert(&self, new: NewSgdStatus) -> BoxFuture<'_, Result<SgdStatus>> {
        let mut rows = self.rows.lock().unwrap();
        // Strictly increasing, like distinct NOW()s, so "newest first" is deterministic.
        let last = rows.iter().map(|r| r.reported_at).max().unwrap_or(0);
        let status = SgdStatus {
            api_key_id: new.api_key_id,
            version: new.version,
            app_url: new.app_url,
            checks: new.checks,
            remote_ip: new.remote_ip,
            reported_at: now().max(last + 1),
        };
        rows.retain(|r| r.api_key_id != status.api_key_id);
        rows.push(status.clone());
        ready(Ok(status))
    }
    fn list_for_keys<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, Result<Vec<SgdStatus>>> {
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<SgdStatus> = rows
            .iter()
            .filter(|r| ids.contains(&r.api_key_id))
            .cloned()
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.reported_at));
        ready(Ok(out))
    }
}
