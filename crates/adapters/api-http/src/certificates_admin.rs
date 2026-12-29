//! `/api/admin/certificates*` (2.x): server certificates, and `/api/certificates`: the ones the signing user may use.

use api_application::UploadCertificate;
use api_domain::{ServerCertificate, ServerCertificateUpdate};
use axum::Json;
use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::context::Caller;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{Api, ApiError, ApiResult, St};

fn err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Sessions)
}

fn cert_json(c: &ServerCertificate, holder: Option<&str>) -> Value {
    json!({
        "id": c.id, "name": c.name, "subject": c.subject, "issuer": c.issuer,
        "serial": c.serial, "dni": c.dni, "holder_name": holder,
        "not_before": iso_micros(c.not_before), "not_after": iso_micros(c.not_after),
        "allowed_subjects": c.allowed_subjects, "tenant_id": c.tenant_id, "is_test": c.is_test, "has_key": c.has_key, "is_active": c.is_active,
        "created_at": iso_micros(c.created_at),
        "last_used_at": c.last_used_at.map(iso_micros),
    })
}

/// Certificates with their holder's name (the entity's SGD user with that DNI).
pub(crate) async fn certs_json(api: &Api, certs: &[ServerCertificate]) -> Vec<Value> {
    let holders = api.server.certificate_holders(certs).await;
    certs.iter().map(|c| cert_json(c, holders.of(c))).collect()
}

pub(crate) async fn one_cert_json(api: &Api, cert: ServerCertificate) -> Value {
    certs_json(api, &[cert]).await.remove(0)
}

#[derive(Deserialize)]
struct UploadBody {
    name: String,
    /// `.pfx` in base64.
    pfx: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    allowed_subjects: Vec<String>,
    /// Entity (UUID or slug) whose users may use it.
    #[serde(default)]
    tenant_id: Option<String>,
    /// Console test runs only; requires `tenant_id`.
    #[serde(default, deserialize_with = "lax_opt_bool")]
    is_test: Option<bool>,
    /// Key asked on every signature with it.
    #[serde(default)]
    certificate_key: Option<String>,
}

impl Body for UploadBody {
    const REQUIRED: &'static [&'static str] = &["name", "pfx"];
}

pub(crate) async fn upload(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let body: UploadBody = raw.parse()?;
    let pfx = STANDARD
        .decode(body.pfx.trim())
        .map_err(|_| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "pfx no es base64"))?;
    let cert = api
        .server
        .upload_certificate(UploadCertificate {
            name: body.name,
            pfx,
            password: body.password,
            allowed_subjects: body.allowed_subjects,
            tenant: body.tenant_id,
            is_test: body.is_test.unwrap_or(false),
            key: body.certificate_key,
        })
        .await
        .map_err(err)?;
    Ok((StatusCode::CREATED, Json(one_cert_json(&api, cert).await)).into_response())
}

#[derive(Deserialize)]
pub(crate) struct GenerateBody {
    pub dni: String,
    /// Key asked on every signature with it.
    pub certificate_key: String,
    /// Deletes the ones generated before for that user.
    #[serde(default)]
    pub replace: bool,
}

impl Body for GenerateBody {
    const REQUIRED: &'static [&'static str] = &["dni", "certificate_key"];
}

/// `POST /api/admin/tenants/{tenant_ref}/test-certificates`: a new test certificate for one of its SGD users.
pub(crate) async fn generate_test(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let body: GenerateBody = raw.parse()?;
    let cert = api
        .server
        .generate_test_certificate(&tenant_ref, &body.dni, &body.certificate_key, body.replace)
        .await
        .map_err(crate::sgd_templates::admin_err)?;
    Ok((StatusCode::CREATED, Json(one_cert_json(&api, cert).await)).into_response())
}

/// `?is_test=true|false` like pydantic's lax bool.
fn is_test_query(query: &HashMap<String, String>) -> ApiResult<Option<bool>> {
    let Some(raw) = query.get("is_test") else {
        return Ok(None);
    };
    lax_bool(Value::String(raw.clone())).map(Some).map_err(|_| {
        ApiError::validation(vec![json!({
            "type": "bool_parsing", "loc": ["query", "is_test"],
            "msg": "Input should be a valid boolean, unable to interpret input", "input": raw,
        })])
    })
}

/// `?tenant_id=<uuid|slug>` lists only that entity's certificates; `?is_test=` only test (or real) ones.
pub(crate) async fn list(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let tenant = query.get("tenant_id").map(String::as_str);
    let is_test = is_test_query(&query)?;
    let certs = api
        .server
        .list_certificates(tenant, is_test)
        .await
        .map_err(err)?;
    Ok(Json(json!({
        "certificates": certs_json(&api, &certs).await,
        "total": certs.len(),
    })))
}

pub(crate) async fn get(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let c = api.server.get_certificate(&id).await.map_err(err)?;
    Ok(Json(one_cert_json(&api, c).await))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    allowed_subjects: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    is_active: Option<bool>,
    /// Entity (UUID or slug); `null` = users of the global issuer.
    #[serde(default, deserialize_with = "present")]
    tenant_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    is_test: Option<bool>,
    /// New key (it can be changed, not removed).
    #[serde(default)]
    certificate_key: Option<String>,
}

impl Body for UpdateBody {
    const REQUIRED: &'static [&'static str] = &[];
}

pub(crate) async fn update(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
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
        tenant_id: b.tenant_id,
        is_test: b.is_test,
        key_hash,
    };
    let c = api
        .server
        .update_certificate(&id, update)
        .await
        .map_err(err)?;
    Ok(Json(one_cert_json(&api, c).await))
}

pub(crate) async fn delete(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server.delete_certificate(&id).await.map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// System + Zitadel user: certificates this user can pass as `certificate_id` to `/api/sign`.
pub(crate) async fn mine(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
) -> ApiResult<Json<Value>> {
    let key = api
        .server
        .authenticate(&token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let ctx = caller.context(&api, &key).await?;
    let signer = ctx.signer.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Se requiere el usuario (X-Signer-Token)",
        )
    })?;
    let certs = api.server.certificates_for(&signer).await.map_err(err)?;
    Ok(Json(json!({
        "certificates": certs.iter().map(|c| json!({
            "id": c.id, "name": c.name, "subject": c.subject, "dni": c.dni,
            "not_after": iso_micros(c.not_after),
        })).collect::<Vec<_>>(),
    })))
}
