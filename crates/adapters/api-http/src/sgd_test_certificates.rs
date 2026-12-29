//! `/api/sgd/test-certificates*`: the entity's test certificates, seen and managed from its SGD (system API key).

use api_domain::ServerCertificateUpdate;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::certificates_admin::{GenerateBody, certs_json, one_cert_json};
use crate::extract::*;
use crate::sgd::{UpdateBody, system};
use crate::sgd_templates::sgd_err;
use crate::{ApiResult, St};

pub(crate) async fn list(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let certs = api
        .server
        .sgd_test_certificates(&key)
        .await
        .map_err(sgd_err)?;
    Ok(Json(json!({
        "certificates": certs_json(&api, &certs).await,
        "total": certs.len(),
    })))
}

/// Generates one for a user of the entity, like the console.
pub(crate) async fn generate(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = system(&api, &token).await?;
    let b: GenerateBody = raw.parse()?;
    let cert = api
        .server
        .sgd_generate_test_certificate(&key, &b.dni, &b.certificate_key, b.replace)
        .await
        .map_err(sgd_err)?;
    Ok((StatusCode::CREATED, Json(one_cert_json(&api, cert).await)).into_response())
}

pub(crate) async fn update(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: UpdateBody = raw.parse()?;
    let update = ServerCertificateUpdate {
        name: b.name,
        is_active: b.is_active,
        key_hash: api
            .server
            .hash_certificate_key(b.certificate_key.as_deref())
            .await
            .map_err(sgd_err)?,
        ..Default::default()
    };
    let cert = api
        .server
        .sgd_update_test_certificate(&key, &id, update)
        .await
        .map_err(sgd_err)?;
    Ok(Json(one_cert_json(&api, cert).await))
}

/// → 204.
pub(crate) async fn delete(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    let key = system(&api, &token).await?;
    api.server
        .sgd_delete_test_certificate(&key, &id)
        .await
        .map_err(sgd_err)?;
    Ok(StatusCode::NO_CONTENT)
}
