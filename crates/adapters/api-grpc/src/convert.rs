//! Conversions between server-mode protobuf messages and domain types.

use prost_types::Timestamp;
use api_application::Document as ServerDocument;
use api_domain::{AllowedDomain, ApiKey as DomainKey, AuditEntry as DomainAudit};
use td_proto::v1::document_source::Source as DocSource;
use td_proto::v1::*;
use tonic::Status;

/// Server documents arrive only as `content` or `url`; local paths and stored files exist only on desktop.
pub(super) fn document(source: Option<DocumentSource>) -> Result<ServerDocument, Status> {
    match source.and_then(|d| d.source) {
        Some(DocSource::Content(b)) => Ok(ServerDocument::Content(b)),
        Some(DocSource::Url(u)) => Ok(ServerDocument::Url(u)),
        Some(DocSource::LocalPath(_) | DocSource::Stored(_)) => Err(Status::invalid_argument(
            "en el servidor el documento llega como content o url",
        )),
        None => Err(Status::invalid_argument("falta el documento")),
    }
}

pub(super) fn ts(micros: i64) -> Timestamp {
    Timestamp {
        seconds: micros.div_euclid(1_000_000),
        nanos: (micros.rem_euclid(1_000_000) * 1000) as i32,
    }
}

pub(super) fn micros(t: &Timestamp) -> i64 {
    t.seconds * 1_000_000 + i64::from(t.nanos) / 1000
}

pub(super) fn to_proto(k: DomainKey, domains: &[AllowedDomain]) -> ApiKey {
    ApiKey {
        id: k.id,
        name: k.name,
        is_active: k.is_active,
        check_domains: k.check_domains,
        allowed_domains: domains.iter().map(|d| d.domain.clone()).collect(),
        created_at: Some(ts(k.created_at)),
        last_used_at: k.last_used_at.map(ts),
        expires_at: k.expires_at.map(ts),
    }
}

pub(super) fn audit_proto(e: DomainAudit) -> AuditEntry {
    AuditEntry {
        id: e.id,
        api_key_id: e.api_key_id.unwrap_or_default(),
        api_key_name: e.key_name.unwrap_or_default(),
        action: e.action,
        pfx_domain: e.pfx_domain.unwrap_or_default(),
        pdf_sha256: e.pdf_hash.unwrap_or_default(),
        pages_stamped: e.pages_stamped.unwrap_or(0).max(0) as u32,
        success: e.success,
        error: e.error.unwrap_or_default(),
        time: Some(ts(e.time)),
    }
}
