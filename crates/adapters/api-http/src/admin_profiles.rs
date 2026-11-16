//! `/api/admin/profiles*`: signing profiles (Firma Perú "agente automatizado" parameters), Zitadel `admin` role.

use std::collections::HashMap;

use api_domain::{NewSigningProfile, SigningProfile, SigningProfileUpdate};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::admin::admin;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{ApiError, ApiResult, St};

pub(crate) fn profile_json(p: &SigningProfile) -> Value {
    json!({
        "id": p.id, "key_id": p.api_key_id, "name": p.name,
        "signature_level": p.signature_level, "tsa_url": p.tsa_url, "reason": p.reason,
        "cargo": p.cargo, "lugar": p.lugar, "page_mode": p.page_mode, "pages": p.pages,
        "stamp_x": p.stamp_x, "stamp_y": p.stamp_y, "visto_bueno": p.visto_bueno,
        "stamp_style": p.stamp_style, "logo_url": p.logo_url,
        "created_at": iso_micros(p.created_at), "updated_at": iso_micros(p.updated_at),
    })
}

/// UUID in `loc` (e.g. `["path", "profile_id"]`), same error as pydantic-core.
pub(crate) fn uuid_at(raw: &str, loc: [&str; 2]) -> ApiResult<String> {
    parse_uuid(raw).map_err(|e| {
        ApiError::validation(vec![json!({
            "type": "uuid_parsing", "loc": loc,
            "msg": format!("Input should be a valid UUID, {e}"),
            "input": raw, "ctx": {"error": e},
        })])
    })
}

/// `key_id` of a body: absent, `null`, `""` or `"global"` = global profile.
fn owner(raw: Option<String>) -> ApiResult<Option<String>> {
    match raw.as_deref().map(str::trim) {
        None | Some("") | Some("global") => Ok(None),
        Some(s) => uuid_at(s, ["body", "key_id"]).map(Some),
    }
}

fn opt_f64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    let v = Value::deserialize(d)?;
    if v.is_null() {
        return Ok(None);
    }
    lax_f64(v).map(Some).map_err(serde::de::Error::custom)
}

fn opt_int_list<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<i64>>, D::Error> {
    let v = Value::deserialize(d)?;
    if v.is_null() {
        return Ok(None);
    }
    lax_int_list(v).map(Some).map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
struct CreateProfileBody {
    #[serde(default)]
    key_id: Option<String>,
    name: String,
    #[serde(default)]
    signature_level: Option<String>,
    #[serde(default)]
    tsa_url: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    cargo: Option<String>,
    #[serde(default)]
    lugar: Option<String>,
    #[serde(default)]
    page_mode: Option<String>,
    #[serde(default, deserialize_with = "opt_int_list")]
    pages: Option<Vec<i64>>,
    #[serde(default, deserialize_with = "opt_f64")]
    stamp_x: Option<f64>,
    #[serde(default, deserialize_with = "opt_f64")]
    stamp_y: Option<f64>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    visto_bueno: Option<bool>,
    #[serde(default)]
    stamp_style: Option<String>,
    #[serde(default)]
    logo_url: Option<String>,
}

impl Body for CreateProfileBody {
    const REQUIRED: &'static [&'static str] = &["name"];
}

pub(crate) async fn create_profile(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    admin(&api, &token).await?;
    let b: CreateProfileBody = raw.parse()?;
    let new = NewSigningProfile {
        api_key_id: owner(b.key_id)?,
        name: b.name,
        signature_level: b.signature_level.unwrap_or_else(|| "B".into()),
        tsa_url: b.tsa_url.unwrap_or_default(),
        reason: b.reason.unwrap_or_default(),
        cargo: b.cargo.unwrap_or_default(),
        lugar: b.lugar.unwrap_or_default(),
        page_mode: b.page_mode.unwrap_or_else(|| "all".into()),
        pages: b.pages.unwrap_or_default(),
        stamp_x: b.stamp_x.unwrap_or_default(),
        stamp_y: b.stamp_y.unwrap_or_default(),
        visto_bueno: b.visto_bueno.unwrap_or_default(),
        stamp_style: b.stamp_style.unwrap_or_default(),
        logo_url: b.logo_url.unwrap_or_default(),
    };
    let p = api
        .server
        .create_profile(new)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok((StatusCode::CREATED, Json(profile_json(&p))).into_response())
}

pub(crate) async fn list_profiles(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let key = match query.get("key_id").map(|s| s.trim()) {
        None | Some("") => None,
        Some("global") => Some(None),
        Some(s) => Some(Some(uuid_at(s, ["query", "key_id"])?)),
    };
    let profiles = api
        .server
        .list_profiles(key.as_ref().map(Option::as_deref))
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(json!({
        "profiles": profiles.iter().map(profile_json).collect::<Vec<_>>(),
        "total": profiles.len(),
    })))
}

pub(crate) async fn get_profile(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let id = uuid_at(&raw_id, ["path", "profile_id"])?;
    let p = api
        .server
        .get_profile(&id)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(profile_json(&p)))
}

#[derive(Deserialize)]
struct UpdateProfileBody {
    #[serde(default, deserialize_with = "present")]
    key_id: Option<Option<String>>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    signature_level: Option<String>,
    #[serde(default)]
    tsa_url: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    cargo: Option<String>,
    #[serde(default)]
    lugar: Option<String>,
    #[serde(default)]
    page_mode: Option<String>,
    #[serde(default, deserialize_with = "opt_int_list")]
    pages: Option<Vec<i64>>,
    #[serde(default, deserialize_with = "opt_f64")]
    stamp_x: Option<f64>,
    #[serde(default, deserialize_with = "opt_f64")]
    stamp_y: Option<f64>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    visto_bueno: Option<bool>,
    #[serde(default)]
    stamp_style: Option<String>,
    #[serde(default)]
    logo_url: Option<String>,
}

impl Body for UpdateProfileBody {
    const REQUIRED: &'static [&'static str] = &[];
}

pub(crate) async fn update_profile(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let id = uuid_at(&raw_id, ["path", "profile_id"])?;
    let b: UpdateProfileBody = raw.parse()?;
    let update = SigningProfileUpdate {
        api_key_id: b.key_id.map(owner).transpose()?,
        name: b.name,
        signature_level: b.signature_level,
        tsa_url: b.tsa_url,
        reason: b.reason,
        cargo: b.cargo,
        lugar: b.lugar,
        page_mode: b.page_mode,
        pages: b.pages,
        stamp_x: b.stamp_x,
        stamp_y: b.stamp_y,
        visto_bueno: b.visto_bueno,
        stamp_style: b.stamp_style,
        logo_url: b.logo_url,
    };
    let p = api
        .server
        .update_profile(&id, &update)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(Json(profile_json(&p)))
}

pub(crate) async fn delete_profile(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    let id = uuid_at(&raw_id, ["path", "profile_id"])?;
    api.server
        .delete_profile(&id)
        .await
        .map_err(|e| map(e, Mapping::Admin))?;
    Ok(StatusCode::NO_CONTENT)
}
