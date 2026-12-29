//! `/api/sgd/*` (2.x, system API key): the entity's SGD reports its status and manages its certificates;
//! `/api/admin/tenants/{ref}/sgd-status`: what each system reported.

use api_application::{SgdCertificate, SgdReport, SgdSync};
use api_domain::{ApiKey, ServerCertificateUpdate, SgdStatus};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::certificates_admin::{certs_json, one_cert_json};
use crate::context::Caller;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{Api, ApiError, ApiResult, St};

fn err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Sessions)
}

/// Same authentication as `/api/sign` (401 for a missing, revoked or expired key).
pub(crate) async fn system(api: &Api, token: &str) -> ApiResult<ApiKey> {
    let key = api
        .server
        .authenticate(token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    crate::audit_trail::system(api, &key).await;
    Ok(key)
}

/// Stored checks back as JSON (always an object).
fn checks_json(s: &SgdStatus) -> Value {
    serde_json::from_str::<Value>(&s.checks)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn sync_json(s: &SgdSync) -> Value {
    json!({
        "tenant": {"id": s.tenant.id, "slug": s.tenant.slug, "name": s.tenant.name},
        "key": {"id": s.key.id, "name": s.key.name},
        "logos": s.logos.iter()
            .map(|(kind, source)| json!({"kind": kind, "source": source.as_str()}))
            .collect::<Vec<_>>(),
        "certificates": {
            "total": s.certificates.total,
            "active": s.certificates.active,
            "expiring_30d": s.certificates.expiring_30d,
        },
        "server_time": iso_micros(s.server_time),
    })
}

#[derive(Deserialize)]
struct StatusBody {
    #[serde(default)]
    version: String,
    #[serde(default)]
    app_url: String,
    #[serde(default)]
    checks: Option<Value>,
}

impl Body for StatusBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// `PUT /api/sgd/status`.
pub(crate) async fn put_status(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: StatusBody = raw.parse()?;
    let checks = match b.checks {
        None | Some(Value::Null) => "{}".to_string(),
        Some(v @ Value::Object(_)) => v.to_string(),
        Some(other) => {
            return Err(ApiError::validation(vec![json!({
                "type": "dict_type", "loc": ["body", "checks"],
                "msg": "Input should be a valid dictionary", "input": other,
            })]));
        }
    };
    let sync = api
        .server
        .report_sgd_status(
            &key,
            SgdReport {
                version: b.version,
                app_url: b.app_url,
                checks,
                remote_ip: caller.client_ip,
            },
        )
        .await
        .map_err(err)?;
    Ok(Json(sync_json(&sync)))
}

/// `GET /api/sgd/certificates`: the entity's real certificates.
pub(crate) async fn list_certificates(
    State(api): St,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let certs = api.server.sgd_certificates(&key).await.map_err(err)?;
    Ok(Json(json!({
        "certificates": certs_json(&api, &certs).await,
        "total": certs.len(),
    })))
}

#[derive(Deserialize)]
struct UploadBody {
    name: String,
    pfx_base64: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    allowed_subjects: Vec<String>,
    /// Key asked on every signature with it.
    #[serde(default)]
    certificate_key: Option<String>,
}

impl Body for UploadBody {
    const REQUIRED: &'static [&'static str] = &["name", "pfx_base64"];
}

/// `POST /api/sgd/certificates`.
pub(crate) async fn upload_certificate(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = system(&api, &token).await?;
    let b: UploadBody = raw.parse()?;
    let pfx = STANDARD
        .decode(b.pfx_base64.trim())
        .map_err(|_| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "pfx_base64 no es base64"))?;
    let cert = api
        .server
        .sgd_upload_certificate(
            &key,
            SgdCertificate {
                name: b.name,
                pfx,
                password: b.password,
                allowed_subjects: b.allowed_subjects,
                key: b.certificate_key,
            },
        )
        .await
        .map_err(err)?;
    Ok((StatusCode::CREATED, Json(one_cert_json(&api, cert).await)).into_response())
}

#[derive(Deserialize)]
pub(crate) struct UpdateBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub allowed_subjects: Option<Vec<String>>,
    /// New key.
    #[serde(default)]
    pub certificate_key: Option<String>,
}

impl Body for UpdateBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// `PATCH /api/sgd/certificates/{id}`.
pub(crate) async fn update_certificate(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: UpdateBody = raw.parse()?;
    let key_hash = api
        .server
        .hash_certificate_key(b.certificate_key.as_deref())
        .await
        .map_err(err)?;
    let update = ServerCertificateUpdate {
        name: b.name,
        allowed_subjects: b.allowed_subjects,
        is_active: b.is_active,
        key_hash,
        ..Default::default()
    };
    let cert = api
        .server
        .sgd_update_certificate(&key, &id, update)
        .await
        .map_err(err)?;
    Ok(Json(one_cert_json(&api, cert).await))
}

/// `DELETE /api/sgd/certificates/{id}`.
pub(crate) async fn delete_certificate(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    let key = system(&api, &token).await?;
    api.server
        .sgd_delete_certificate(&key, &id)
        .await
        .map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/admin/tenants/{tenant_ref}/sgd-status` (admin JWT).
pub(crate) async fn admin_status(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let systems = api
        .server
        .sgd_systems(&tenant_ref)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(json!({
        "systems": systems.iter().map(|s| json!({
            "key_id": s.status.api_key_id, "key_name": s.key_name,
            "version": s.status.version, "app_url": s.status.app_url,
            "checks": checks_json(&s.status), "remote_ip": s.status.remote_ip,
            "reported_at": iso_micros(s.status.reported_at),
        })).collect::<Vec<_>>(),
    })))
}
