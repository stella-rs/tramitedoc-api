//! Stamp logos (2.x, PNG, one per kind) per system and per entity: admin CRUD, and `/api/logos/{kind}` for the system.

use api_domain::{SystemLogo, TenantLogo};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::{admin, key_ref};
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{ApiError, ApiResult, St};

fn logos(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Logos)
}

fn logo_json(l: &SystemLogo) -> Value {
    json!({
        "kind": l.kind, "content_type": "image/png", "size_bytes": l.size_bytes,
        "width": l.width, "height": l.height, "sha256": l.sha256,
        "updated_at": iso_micros(l.updated_at),
    })
}

/// Same shape as a system logo.
fn tenant_logo_json(l: &TenantLogo) -> Value {
    json!({
        "kind": l.kind, "content_type": "image/png", "size_bytes": l.size_bytes,
        "width": l.width, "height": l.height, "sha256": l.sha256,
        "updated_at": iso_micros(l.updated_at),
    })
}

/// `png_base64` of a PUT body; a `data:image/png;base64,` URL (browser FileReader) is accepted too.
fn png_of(raw: &RawJson) -> ApiResult<Vec<u8>> {
    let body: PutLogoBody = raw.parse()?;
    let b64 = body.png_base64.trim();
    let b64 = b64.strip_prefix("data:image/png;base64,").unwrap_or(b64);
    STANDARD
        .decode(b64)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "png_base64 no es base64 válido"))
}

pub(crate) async fn list(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let (own, inherited) = api
        .server
        .list_logos(&key_ref(&raw_id)?)
        .await
        .map_err(logos)?;
    Ok(Json(json!({
        "logos": own.iter().map(logo_json).collect::<Vec<_>>(),
        "tenant_logos": inherited.iter().map(tenant_logo_json).collect::<Vec<_>>(),
    })))
}

pub(crate) async fn get(
    State(api): St,
    Path((raw_id, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let (logo, png) = api
        .server
        .get_logo(&key_ref(&raw_id)?, &kind)
        .await
        .map_err(logos)?;
    let mut out = logo_json(&logo);
    out["png_base64"] = json!(STANDARD.encode(png));
    Ok(Json(out))
}

#[derive(Deserialize)]
struct PutLogoBody {
    png_base64: String,
}

impl Body for PutLogoBody {
    const REQUIRED: &'static [&'static str] = &["png_base64"];
}

pub(crate) async fn put(
    State(api): St,
    Path((raw_id, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let reference = key_ref(&raw_id)?;
    let png = png_of(&raw)?;
    let logo = api
        .server
        .put_logo(&reference, &kind, png)
        .await
        .map_err(logos)?;
    Ok(Json(logo_json(&logo)))
}

pub(crate) async fn delete(
    State(api): St,
    Path((raw_id, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_logo(&key_ref(&raw_id)?, &kind)
        .await
        .map_err(logos)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn tenant_list(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let list = api
        .server
        .list_tenant_logos(&tenant_ref)
        .await
        .map_err(logos)?;
    Ok(Json(
        json!({"logos": list.iter().map(tenant_logo_json).collect::<Vec<_>>()}),
    ))
}

/// The institution's logo: the same PNG for every stamp kind.
pub(crate) async fn tenant_put_all(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let png = png_of(&raw)?;
    let list = api
        .server
        .put_institution_logo(&tenant_ref, png)
        .await
        .map_err(logos)?;
    Ok(Json(
        json!({"logos": list.iter().map(tenant_logo_json).collect::<Vec<_>>()}),
    ))
}

pub(crate) async fn tenant_delete_all(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_institution_logo(&tenant_ref)
        .await
        .map_err(logos)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn tenant_get(
    State(api): St,
    Path((tenant_ref, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let (logo, png) = api
        .server
        .get_tenant_logo(&tenant_ref, &kind)
        .await
        .map_err(logos)?;
    let mut out = tenant_logo_json(&logo);
    out["png_base64"] = json!(STANDARD.encode(png));
    Ok(Json(out))
}

pub(crate) async fn tenant_put(
    State(api): St,
    Path((tenant_ref, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let png = png_of(&raw)?;
    let logo = api
        .server
        .put_tenant_logo(&tenant_ref, &kind, png)
        .await
        .map_err(logos)?;
    Ok(Json(tenant_logo_json(&logo)))
}

pub(crate) async fn tenant_delete(
    State(api): St,
    Path((tenant_ref, kind)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_tenant_logo(&tenant_ref, &kind)
        .await
        .map_err(logos)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/logos/{kind}` (API key): the raw PNG of the caller's logo (else its entity's), for clients that stamp on their side (Firma Perú).
pub(crate) async fn own(
    State(api): St,
    Path(kind): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Response> {
    let key = api.server.authenticate(&token).await.map_err(logos)?;
    let (sha256, png) = api.server.own_logo(&key, &kind).await.map_err(logos)?;
    let mut resp = png.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{sha256}\"")) {
        h.insert(header::ETAG, etag);
    }
    Ok(resp)
}
