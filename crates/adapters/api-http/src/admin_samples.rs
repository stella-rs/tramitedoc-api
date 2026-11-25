//! `/api/admin/tenants/{tenant_ref}/samples*` (2.x): an entity's sample PDFs for console test runs.

use api_application::NewSample;
use api_domain::{TenantSample, TenantSampleUpdate};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{ApiError, ApiResult, St};

fn err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Admin)
}

pub(crate) fn sample_json(s: &TenantSample) -> Value {
    json!({
        "id": s.id, "tenant_id": s.tenant_id, "name": s.name, "description": s.description,
        "filename": s.filename, "pages": s.pages, "size_bytes": s.size_bytes, "sha256": s.sha256,
        "profile_id": s.profile_id, "stamp_style": s.stamp_style, "doc_type_code": s.doc_type_code,
        "created_at": iso_micros(s.created_at), "updated_at": iso_micros(s.updated_at),
    })
}

/// Plain base64 or a `data:…;base64,` URL (browser FileReader); 422 naming `field` otherwise.
pub(crate) fn decode_base64(raw: &str, field: &str) -> ApiResult<Vec<u8>> {
    let b64 = raw.trim();
    let b64 = match b64.strip_prefix("data:") {
        Some(rest) => rest.split_once(";base64,").map_or(rest, |(_, data)| data),
        None => b64,
    };
    STANDARD.decode(b64).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{field} no es base64 válido"),
        )
    })
}

pub(crate) async fn list(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let list = api.server.list_samples(&tenant_ref).await.map_err(err)?;
    Ok(Json(json!({
        "samples": list.iter().map(sample_json).collect::<Vec<_>>(),
        "total": list.len(),
    })))
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    #[serde(default)]
    description: Option<String>,
    pdf_base64: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    stamp_style: Option<String>,
    /// SGD document type this PDF previews.
    #[serde(default)]
    doc_type_code: Option<String>,
}

impl Body for CreateBody {
    const REQUIRED: &'static [&'static str] = &["name", "pdf_base64"];
}

pub(crate) async fn create(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let b: CreateBody = raw.parse()?;
    let pdf = decode_base64(&b.pdf_base64, "pdf_base64")?;
    let sample = api
        .server
        .create_sample(
            &tenant_ref,
            NewSample {
                name: b.name,
                description: b.description.unwrap_or_default(),
                pdf,
                filename: b.filename,
                profile_id: b.profile_id,
                stamp_style: b.stamp_style,
                doc_type_code: b.doc_type_code,
            },
        )
        .await
        .map_err(err)?;
    Ok((StatusCode::CREATED, Json(sample_json(&sample))).into_response())
}

pub(crate) async fn get(
    State(api): St,
    Path((tenant_ref, id)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let (sample, pdf) = api.server.get_sample(&tenant_ref, &id).await.map_err(err)?;
    let mut out = sample_json(&sample);
    out["pdf_base64"] = json!(STANDARD.encode(pdf));
    Ok(Json(out))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    /// `null` clears it.
    #[serde(default, deserialize_with = "present")]
    profile_id: Option<Option<String>>,
    /// `null` clears it.
    #[serde(default, deserialize_with = "present")]
    stamp_style: Option<Option<String>>,
    /// `null` unlinks it from its document type.
    #[serde(default, deserialize_with = "present")]
    doc_type_code: Option<Option<String>>,
}

impl Body for UpdateBody {
    const REQUIRED: &'static [&'static str] = &[];
}

pub(crate) async fn update(
    State(api): St,
    Path((tenant_ref, id)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: UpdateBody = raw.parse()?;
    let update = TenantSampleUpdate {
        name: b.name,
        description: b.description,
        profile_id: b.profile_id,
        stamp_style: b.stamp_style,
        doc_type_code: b.doc_type_code,
    };
    let sample = api
        .server
        .update_sample(&tenant_ref, &id, update)
        .await
        .map_err(err)?;
    Ok(Json(sample_json(&sample)))
}

pub(crate) async fn delete(
    State(api): St,
    Path((tenant_ref, id)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_sample(&tenant_ref, &id)
        .await
        .map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}
