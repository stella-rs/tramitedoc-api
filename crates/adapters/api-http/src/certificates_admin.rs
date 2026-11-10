//! `/api/admin/certificates*` (2.x): server certificates, and `/api/certificates`: the ones the signing user may use.

use api_application::UploadCertificate;
use api_domain::{ServerCertificate, ServerCertificateUpdate};
use axum::Json;
use axum::extract::{Path, State};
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
use crate::{ApiError, ApiResult, St};

fn err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Sessions)
}

fn cert_json(c: &ServerCertificate) -> Value {
    json!({
        "id": c.id, "name": c.name, "subject": c.subject, "issuer": c.issuer,
        "serial": c.serial, "dni": c.dni,
        "not_before": iso_micros(c.not_before), "not_after": iso_micros(c.not_after),
        "allowed_subjects": c.allowed_subjects, "is_active": c.is_active,
        "created_at": iso_micros(c.created_at),
        "last_used_at": c.last_used_at.map(iso_micros),
    })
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
        })
        .await
        .map_err(err)?;
    Ok((StatusCode::CREATED, Json(cert_json(&cert))).into_response())
}

pub(crate) async fn list(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let certs = api.server.list_certificates().await.map_err(err)?;
    Ok(Json(json!({
        "certificates": certs.iter().map(cert_json).collect::<Vec<_>>(),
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
    Ok(Json(cert_json(&c)))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    allowed_subjects: Option<Vec<String>>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    is_active: Option<bool>,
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
    let update = ServerCertificateUpdate {
        name: b.name,
        allowed_subjects: b.allowed_subjects,
        is_active: b.is_active,
    };
    let c = api
        .server
        .update_certificate(&id, update)
        .await
        .map_err(err)?;
    Ok(Json(cert_json(&c)))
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
