//! Users of an entity (DNI and name): `/api/sgd/users` (system API key) and `/api/admin/tenants/{ref}/users`
//! (admin JWT).

use api_application::SgdUserInput;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::extract::*;
use crate::format::iso_micros;
use crate::sgd::system;
use crate::sgd_templates::{admin_err, sgd_err};
use crate::{ApiResult, St};

#[derive(Deserialize)]
struct UserBody {
    dni: String,
    full_name: String,
}

#[derive(Deserialize)]
struct UsersBody {
    users: Vec<UserBody>,
}

impl Body for UsersBody {
    const REQUIRED: &'static [&'static str] = &["users"];
}

/// `PUT /api/sgd/users`: replaces the entity's users.
pub(crate) async fn sgd_put(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: UsersBody = raw.parse()?;
    let users = b
        .users
        .into_iter()
        .map(|u| SgdUserInput {
            dni: u.dni,
            full_name: u.full_name,
        })
        .collect();
    let (total, changed) = api
        .server
        .sgd_replace_users(&key, users)
        .await
        .map_err(sgd_err)?;
    Ok(Json(json!({"total": total, "changed": changed})))
}

/// `GET /api/admin/tenants/{tenant_ref}/users`.
pub(crate) async fn admin_list(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let users = api
        .server
        .tenant_users(&tenant_ref)
        .await
        .map_err(admin_err)?;
    Ok(Json(json!({
        "users": users.iter().map(|u| json!({
            "dni": u.dni, "full_name": u.full_name, "updated_at": iso_micros(u.updated_at),
        })).collect::<Vec<_>>(),
        "total": users.len(),
    })))
}
