//! `POST /api/sign-receipts` (2.x): a system reports a PDF signed with the agent so it lands in the central audit.

use api_application::DeclaredUser;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::context::Caller;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::{ApiError, ApiResult, St};

#[derive(Deserialize, Default)]
struct UserBody {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    dni: String,
}

#[derive(Deserialize)]
struct ReceiptBody {
    /// Signed PDF in base64.
    content: String,
    #[serde(default)]
    user: Option<UserBody>,
}

impl Body for ReceiptBody {
    const REQUIRED: &'static [&'static str] = &["content"];
}

pub(crate) async fn create(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = api
        .server
        .authenticate(&token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let ctx = caller.context(&api, &key).await?;
    let body: ReceiptBody = raw.parse()?;
    let pdf = STANDARD
        .decode(body.content.trim())
        .map_err(|_| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "content no es base64"))?;
    let u = body.user.unwrap_or_default();
    let declared = DeclaredUser {
        id: u.id,
        name: u.name,
        dni: u.dni,
    };
    let c = api
        .server
        .record_receipt(&key, &pdf, declared, &ctx)
        .await
        .map_err(|e| map(e, Mapping::Sessions))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "recorded": true,
            "valid": c.valid,
            "trusted": c.trusted,
            "dni_matches": c.dni_matches,
            "signer": {"name": c.signer_name, "dni": c.dni, "subject": c.subject, "serial": c.serial},
            "problems": c.problems,
        })),
    ))
}
