//! `/api/admin/tenants*` (2.x): entities and their Zitadel (central admin, Zitadel `admin` role).

use api_domain::{Tenant, TenantUpdate};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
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

pub(crate) fn tenant_json(t: &Tenant) -> Value {
    json!({
        "id": t.id, "slug": t.slug, "name": t.name, "issuer": t.issuer,
        "audiences": t.audiences, "dni_claim": t.dni_claim, "is_active": t.is_active,
        "logo_label": t.logo_label,
        "created_at": iso_micros(t.created_at), "updated_at": iso_micros(t.updated_at),
    })
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    issuer: String,
    audiences: Vec<String>,
    #[serde(default)]
    dni_claim: Option<String>,
}

impl Body for CreateBody {
    const REQUIRED: &'static [&'static str] = &["name", "issuer", "audiences"];
}

pub(crate) async fn create(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let b: CreateBody = raw.parse()?;
    let t = api
        .server
        .create_tenant(&b.name, &b.issuer, b.audiences, b.dni_claim.as_deref())
        .await
        .map_err(err)?;
    Ok((StatusCode::CREATED, Json(tenant_json(&t))).into_response())
}

pub(crate) async fn list(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let list = api.server.list_tenants().await.map_err(err)?;
    Ok(Json(json!({
        "tenants": list.iter().map(tenant_json).collect::<Vec<_>>(),
        "total": list.len(),
    })))
}

pub(crate) async fn get(
    State(api): St,
    Path(reference): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let t = api.server.get_tenant(&reference).await.map_err(err)?;
    Ok(Json(tenant_json(&t)))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    audiences: Option<Vec<String>>,
    #[serde(default)]
    dni_claim: Option<String>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    is_active: Option<bool>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    logo_label: Option<bool>,
}

impl Body for UpdateBody {
    const REQUIRED: &'static [&'static str] = &[];
}

pub(crate) async fn update(
    State(api): St,
    Path(reference): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: UpdateBody = raw.parse()?;
    let update = TenantUpdate {
        name: b.name,
        issuer: b.issuer,
        audiences: b.audiences,
        dni_claim: b.dni_claim,
        is_active: b.is_active,
        logo_label: b.logo_label,
    };
    let t = api
        .server
        .update_tenant(&reference, update)
        .await
        .map_err(err)?;
    Ok(Json(tenant_json(&t)))
}

pub(crate) async fn delete(
    State(api): St,
    Path(reference): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server.delete_tenant(&reference).await.map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}
