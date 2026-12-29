//! `GET /api/admin/audit`: signatures (what 1.x clients read) and, with `kind`, every other recorded event.

use std::collections::HashMap;

use api_domain::{AuditEntry, AuditFilter, AuditKind};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_profiles::uuid_at;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{ApiError, ApiResult, St};

/// 1.x shape plus the 2.x signer/certificate fields, only when recorded.
fn audit_json(e: &AuditEntry) -> Value {
    let mut v = json!({
        "id": e.id.to_string(), "api_key_id": e.api_key_id, "key_name": e.key_name,
        "action": e.action, "pfx_domain": e.pfx_domain, "pdf_hash": e.pdf_hash,
        "pages_stamped": e.pages_stamped, "success": e.success, "error": e.error,
        "ts": iso_micros(e.time),
    });
    if let Some(t) = &e.tenant_id {
        v["tenant_id"] = json!(t);
        v["tenant_name"] = json!(e.tenant_name);
    }
    let d = &e.details;
    if let Some(ev) = &e.event {
        v["kind"] = json!("event");
        v["actor"] = json!(ev.actor.map(|a| {
            let who = d.signer.clone().unwrap_or_default();
            json!({"type": a.as_str(), "sub": who.subject, "name": who.name, "email": who.email, "dni": who.dni})
        }));
        v["target"] = json!(
            ev.target
                .as_ref()
                .map(|t| json!({"type": t.kind, "id": t.id, "name": t.name}))
        );
        v["detail"] = json!(ev.detail);
        v["fields"] = json!(ev.fields);
    } else if let Some(u) = &d.signer {
        v["signer"] =
            json!({"sub": u.subject, "name": u.name, "email": u.email, "dni": u.dni, "mfa": u.mfa});
    }
    for (k, val) in [
        ("cert_subject", &d.cert_subject),
        ("cert_serial", &d.cert_serial),
        ("client_ip", &d.client_ip),
        ("session_id", &d.session_id),
    ] {
        if let Some(x) = val {
            v[k] = json!(x);
        }
    }
    v
}

/// `kind` (`signature` by default, `event`, `all`), `tenant_id`, `action`, `success` and `q`.
fn audit_filter(query: &HashMap<String, String>) -> ApiResult<AuditFilter> {
    let bad = |m: &str| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    let text = |k: &str| {
        query
            .get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    Ok(AuditFilter {
        kind: match text("kind").as_deref() {
            None | Some("signature") => AuditKind::Signatures,
            Some("event") => AuditKind::Events,
            Some("all") => AuditKind::All,
            Some(_) => return Err(bad("kind debe ser signature, event o all")),
        },
        tenant_id: text("tenant_id")
            .map(|t| uuid_at(&t, ["query", "tenant_id"]))
            .transpose()?,
        action: text("action"),
        success: match text("success").as_deref() {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(_) => return Err(bad("success debe ser true o false")),
        },
        text: text("q"),
    })
}

pub(crate) async fn audit(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let limit = query_int(&query, "limit", 50)?;
    let offset = query_int(&query, "offset", 0)?;
    let filter = audit_filter(&query)?;
    let entries = api
        .server
        .audit_entries(&filter, limit, offset)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    let mut out = json!({
        "audit": entries.iter().map(audit_json).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    });
    // 1.x clients, which don't send `kind`, keep their JSON.
    if query.contains_key("kind") {
        let total = api.server.audit_count(&filter).await;
        out["total"] = json!(total.map_err(|e| map(e, Mapping::Admin))?);
    }
    Ok(Json(out))
}
