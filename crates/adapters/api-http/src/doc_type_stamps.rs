//! Stamp position per document type (2.x): `/api/sgd/stamps` and `/api/sgd/document-types/{code}/stamps/{style}`
//! (system API key), `/api/admin/tenants/{ref}/stamps` and `…/document-types/{code}/stamps/{style}` (admin JWT).

use api_application::StampInput;
use api_domain::DocTypeStamp;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::sgd::system;
use crate::{ApiResult, St};

fn stamp_json(s: &DocTypeStamp) -> Value {
    json!({
        "code": s.doc_type_code, "stamp_style": s.stamp_style, "page_mode": s.page_mode,
        "pages": s.pages, "stamp_x": s.stamp_x, "stamp_y": s.stamp_y, "locked": s.locked,
        "version": s.version, "updated_by": s.updated_by, "updated_at": iso_micros(s.updated_at),
    })
}

fn list_json(list: &[DocTypeStamp]) -> Json<Value> {
    Json(json!({ "stamps": list.iter().map(stamp_json).collect::<Vec<_>>() }))
}

#[derive(Deserialize)]
struct StampBody {
    page_mode: String,
    #[serde(default, deserialize_with = "lax_int_list")]
    pages: Vec<i64>,
    #[serde(deserialize_with = "lax_f64")]
    stamp_x: f64,
    #[serde(deserialize_with = "lax_f64")]
    stamp_y: f64,
    #[serde(default, deserialize_with = "lax_bool")]
    locked: bool,
    /// The version that was read (409 if it changed); absent = overwrite.
    #[serde(default)]
    version: Option<i32>,
}

impl Body for StampBody {
    const REQUIRED: &'static [&'static str] = &["page_mode", "stamp_x", "stamp_y"];
}

impl From<StampBody> for StampInput {
    fn from(b: StampBody) -> Self {
        Self {
            page_mode: b.page_mode,
            pages: b.pages,
            stamp_x: b.stamp_x,
            stamp_y: b.stamp_y,
            locked: b.locked,
            version: b.version,
        }
    }
}

fn err(e: api_domain::DomainError) -> crate::ApiError {
    map(e, Mapping::Admin)
}

/// `GET /api/sgd/stamps`: every stamp of the key's entity.
pub(crate) async fn sgd_list(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let list = api.server.sgd_stamps(&key).await.map_err(err)?;
    Ok(list_json(&list))
}

/// `PUT /api/sgd/document-types/{code}/stamps/{style}`.
pub(crate) async fn sgd_put(
    State(api): St,
    Path((code, style)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: StampBody = raw.parse()?;
    let s = api
        .server
        .sgd_put_stamp(&key, &code, &style, b.into())
        .await
        .map_err(err)?;
    Ok(Json(stamp_json(&s)))
}

/// `DELETE /api/sgd/document-types/{code}/stamps/{style}` → 204.
pub(crate) async fn sgd_delete(
    State(api): St,
    Path((code, style)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    let key = system(&api, &token).await?;
    api.server
        .sgd_delete_stamp(&key, &code, &style)
        .await
        .map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/admin/tenants/{tenant_ref}/stamps`.
pub(crate) async fn admin_list(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let list = api.server.tenant_stamps(&tenant_ref).await.map_err(err)?;
    Ok(list_json(&list))
}

/// `PUT /api/admin/tenants/{tenant_ref}/document-types/{code}/stamps/{style}`.
pub(crate) async fn admin_put(
    State(api): St,
    Path((tenant_ref, code, style)): Path<(String, String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let who = api.server.admin(&token).await.map_err(err)?;
    let b: StampBody = raw.parse()?;
    let s = api
        .server
        .put_tenant_stamp(&tenant_ref, &code, &style, b.into(), &who.subject)
        .await
        .map_err(err)?;
    Ok(Json(stamp_json(&s)))
}

/// `DELETE /api/admin/tenants/{tenant_ref}/document-types/{code}/stamps/{style}` → 204.
pub(crate) async fn admin_delete(
    State(api): St,
    Path((tenant_ref, code, style)): Path<(String, String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_tenant_stamp(&tenant_ref, &code, &style)
        .await
        .map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}
