//! `/api/admin/keys/{key_id}/logos*` (2.x): each system's stamp logos (PNG, one per kind), Zitadel `admin` role;
//! `/api/logos/{kind}`: the calling system reads its own logo with its API key.

use api_domain::SystemLogo;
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

pub(crate) async fn list(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let list = api
        .server
        .list_logos(&key_ref(&raw_id)?)
        .await
        .map_err(logos)?;
    Ok(Json(
        json!({"logos": list.iter().map(logo_json).collect::<Vec<_>>()}),
    ))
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
    let body: PutLogoBody = raw.parse()?;
    // A `data:image/png;base64,` URL (browser FileReader) is accepted too.
    let b64 = body.png_base64.trim();
    let b64 = b64.strip_prefix("data:image/png;base64,").unwrap_or(b64);
    let png = STANDARD
        .decode(b64)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "png_base64 no es base64 válido"))?;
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

/// `GET /api/logos/{kind}` (API key): the raw PNG of the caller's logo, for clients that stamp on their side (Firma Perú).
pub(crate) async fn own(
    State(api): St,
    Path(kind): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Response> {
    let key = api.server.authenticate(&token).await.map_err(logos)?;
    let (logo, png) = api.server.own_logo(&key, &kind).await.map_err(logos)?;
    let mut resp = png.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", logo.sha256)) {
        h.insert(header::ETAG, etag);
    }
    Ok(resp)
}
