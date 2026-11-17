//! `/api/admin/*`: API key, allowed domain and audit management (Zitadel `admin` role).

use std::collections::HashMap;

use api_domain::{AllowedDomain, ApiKey, ApiKeyUpdate, AuditEntry};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::{iso_micros, parse_iso};
use crate::{Api, ApiError, ApiResult, St};

pub(crate) async fn admin(api: &Api, token: &str) -> ApiResult<()> {
    api.server
        .admin(token)
        .await
        .map(|_| ())
        .map_err(|e| map(e, Mapping::Admin))
}

/// 1.x shape; `require_signer` and `tenant_id` (2.x) appear only when set, so 1.x clients see the same JSON.
fn key_json(k: &ApiKey) -> Value {
    let mut v = json!({
        "id": k.id, "slug": k.slug, "name": k.name, "is_active": k.is_active, "check_domains": k.check_domains,
        "created_at": iso_micros(k.created_at),
        "last_used_at": k.last_used_at.map(iso_micros),
        "expires_at": k.expires_at.map(iso_micros),
    });
    if k.require_signer {
        v["require_signer"] = json!(true);
    }
    if let Some(t) = &k.tenant_id {
        v["tenant_id"] = json!(t);
    }
    v
}

/// `{key_id}` path param: the console slug (`/system/<slug>`) or a UUID (422 like pydantic otherwise).
pub(crate) fn key_ref(raw: &str) -> ApiResult<String> {
    if api_application::is_slug(raw.trim()) {
        Ok(raw.trim().to_string())
    } else {
        key_id(raw)
    }
}

fn domain_json(d: &AllowedDomain) -> Value {
    json!({"domain": d.domain, "created_at": iso_micros(d.created_at)})
}

/// 1.x shape plus the 2.x signer/certificate fields, only when recorded.
fn audit_json(e: &AuditEntry) -> Value {
    let mut v = json!({
        "id": e.id.to_string(), "api_key_id": e.api_key_id, "key_name": e.key_name,
        "action": e.action, "pfx_domain": e.pfx_domain, "pdf_hash": e.pdf_hash,
        "pages_stamped": e.pages_stamped, "success": e.success, "error": e.error,
        "ts": iso_micros(e.time),
    });
    let d = &e.details;
    if let Some(u) = &d.signer {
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

fn expires(raw: Option<&str>) -> ApiResult<Option<i64>> {
    raw.map(|s| {
        parse_iso(s).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "expires_at debe ser ISO 8601",
            )
        })
    })
    .transpose()
}

#[derive(Deserialize)]
struct CreateKeyBody {
    name: String,
    #[serde(default, deserialize_with = "lax_bool")]
    check_domains: bool,
    #[serde(default, deserialize_with = "lax_bool")]
    require_signer: bool,
    #[serde(default)]
    expires_at: Option<String>,
    /// Entity (UUID or slug).
    #[serde(default)]
    tenant_id: Option<String>,
}

impl Body for CreateKeyBody {
    const REQUIRED: &'static [&'static str] = &["name"];
}

pub(crate) async fn create_key(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let body: CreateKeyBody = raw.parse()?;
    let expires_at = expires(body.expires_at.as_deref())?;
    let (raw, key) = api
        .server
        .create_key(
            &body.name,
            body.check_domains,
            body.require_signer,
            expires_at,
            body.tenant_id.as_deref(),
        )
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    let mut out = json!({
        "message": "API key creada. Guárdala, no se mostrará de nuevo.",
        "key": raw,
        "name": key.name,
        "id": key.id,
        "slug": key.slug,
    });
    if let Some(t) = &key.tenant_id {
        out["tenant_id"] = json!(t);
    }
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

/// `?tenant_id=<uuid|slug>` lists only that entity's systems.
pub(crate) async fn list_keys(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let mut keys = api
        .server
        .list_keys()
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    if let Some(reference) = query.get("tenant_id").filter(|r| !r.trim().is_empty()) {
        let tenant = api
            .server
            .get_tenant(reference)
            .await
            .map_err(|e| map(e, Mapping::Admin))?;
        keys.retain(|k| k.tenant_id.as_deref() == Some(tenant.id.as_str()));
    }
    Ok(Json(json!({
        "keys": keys.iter().map(key_json).collect::<Vec<_>>(),
        "total": keys.len(),
    })))
}

pub(crate) async fn get_key(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let reference = key_ref(&raw_id)?;
    let (key, domains) = api
        .server
        .get_key_by_ref(&reference)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    let mut out = key_json(&key);
    out["domains"] = domains.iter().map(domain_json).collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
struct UpdateKeyBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    check_domains: Option<bool>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    require_signer: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<String>>,
    /// Entity (UUID or slug); `null` detaches the key.
    #[serde(default, deserialize_with = "present")]
    tenant_id: Option<Option<String>>,
}

impl Body for UpdateKeyBody {
    const REQUIRED: &'static [&'static str] = &[];
}

pub(crate) async fn update_key(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let id = key_id(&raw_id)?;
    let body: UpdateKeyBody = raw.parse()?;
    // 1.x validates the key (404/409) before the date: same order.
    let expires_at = match &body.expires_at {
        None => None,
        Some(None) => Some(None),
        Some(Some(s)) => match parse_iso(s) {
            Some(t) => Some(Some(t)),
            None => {
                let (key, _) = api
                    .server
                    .get_key(&id)
                    .await
                    .map_err(|e| map(e, Mapping::Admin))?;
                if !key.is_active {
                    return Err(map(
                        api_domain::DomainError::conflict("No se puede modificar una key revocada"),
                        Mapping::Admin,
                    ));
                }
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "expires_at debe ser ISO 8601",
                ));
            }
        },
    };
    let update = ApiKeyUpdate {
        name: body.name,
        check_domains: body.check_domains,
        require_signer: body.require_signer,
        expires_at,
        tenant_id: body.tenant_id,
    };
    let key = api
        .server
        .update_key(&id, &update)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(key_json(&key)))
}

pub(crate) async fn revoke_key(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    let id = key_id(&raw_id)?;
    api.server
        .revoke_key(&id)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AddDomainBody {
    domain: String,
}

impl Body for AddDomainBody {
    const REQUIRED: &'static [&'static str] = &["domain"];
}

pub(crate) async fn add_domain(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let id = key_id(&raw_id)?;
    let body: AddDomainBody = raw.parse()?;
    let domain = api
        .server
        .add_domain(&id, &body.domain)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"key_id": id, "domain": domain})),
    )
        .into_response())
}

pub(crate) async fn remove_domain(
    State(api): St,
    Path((raw_id, domain)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    let id = key_id(&raw_id)?;
    api.server
        .remove_domain(&id, &domain)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn audit(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let limit = query_int(&query, "limit", 50)?;
    let offset = query_int(&query, "offset", 0)?;
    let entries = api
        .server
        .audit_entries(limit, offset)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(json!({
        "audit": entries.iter().map(audit_json).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    })))
}
