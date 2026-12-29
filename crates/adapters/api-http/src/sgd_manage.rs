//! What the SGD manages of its entity besides the DOCX and the stamps (system API key): each type's PDF and
//! the institution's logo.

use api_application::StampLooks;
use api_domain::{DomainError, TenantUpdate};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::admin_samples::decode_base64;
use crate::extract::*;
use crate::sgd::system;
use crate::sgd_templates::sgd_err;
use crate::type_tests::{PdfBody, type_pdf_json};
use crate::{ApiResult, St};

/// `{"logos": {style: {png_base64, width, height}}, "logo_label"}`.
fn looks_json(looks: &StampLooks) -> Value {
    let logos: Map<String, Value> = looks
        .logos
        .iter()
        .map(|l| {
            let logo = json!({
                "png_base64": STANDARD.encode(&l.png), "width": l.width, "height": l.height,
            });
            (l.style.to_string(), logo)
        })
        .collect();
    json!({ "logos": logos, "logo_label": looks.logo_label })
}

/// `GET /api/sgd/templates/{code}/pdf`: the type's unsigned PDF, with the logos and label its stamps are drawn with.
pub(crate) async fn get_pdf(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let (doc, looks) = api
        .server
        .sgd_type_pdf(&key, &code)
        .await
        .map_err(sgd_err)?;
    let mut out = json!({
        "code": doc.doc_type_code, "filename": doc.filename, "pages": doc.pages,
        "uploaded": doc.docx_sha256.is_none(), "pdf_base64": STANDARD.encode(&doc.pdf),
    });
    if let (Value::Object(out), Value::Object(looks)) = (&mut out, looks_json(&looks)) {
        out.extend(looks);
    }
    Ok(Json(out))
}

/// `PUT /api/sgd/templates/{code}/pdf`: uploads or replaces the type's PDF.
pub(crate) async fn put_pdf(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: PdfBody = raw.parse()?;
    let pdf = decode_base64(&b.pdf_base64, "pdf_base64")?;
    let tenant = api.server.sgd_tenant(&key).await.map_err(sgd_err)?;
    let sample = api
        .server
        .put_type_pdf(&tenant.id, &code, pdf, b.filename.as_deref())
        .await
        .map_err(sgd_err)?;
    Ok(Json(type_pdf_json(&sample)))
}

/// `DELETE /api/sgd/templates/{code}/pdf` → 204: back to the generated one.
pub(crate) async fn delete_pdf(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    let key = system(&api, &token).await?;
    let tenant = api.server.sgd_tenant(&key).await.map_err(sgd_err)?;
    api.server
        .delete_type_pdf(&tenant.id, &code)
        .await
        .map_err(sgd_err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/sgd/logos`.
pub(crate) async fn get_logos(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let looks = api.server.stamp_looks(&key).await.map_err(sgd_err)?;
    Ok(Json(looks_json(&looks)))
}

#[derive(Deserialize)]
struct LogosBody {
    /// Absent: the logo stays.
    #[serde(default)]
    png_base64: Option<String>,
    /// Absent: the label stays.
    #[serde(default)]
    logo_label: Option<bool>,
}

impl Body for LogosBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// `PUT /api/sgd/logos`: the institution's logo for every stamp and/or its «| Firma Digital» label.
pub(crate) async fn put_logos(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: LogosBody = raw.parse()?;
    if b.png_base64.is_none() && b.logo_label.is_none() {
        return Err(sgd_err(DomainError::invalid(
            "Envía png_base64, logo_label o ambos",
        )));
    }
    let tenant = api.server.sgd_tenant(&key).await.map_err(sgd_err)?;
    if let Some(png) = &b.png_base64 {
        let png = decode_base64(png, "png_base64")?;
        api.server
            .put_institution_logo(&tenant.id, png)
            .await
            .map_err(sgd_err)?;
    }
    if b.logo_label.is_some() {
        let update = TenantUpdate {
            logo_label: b.logo_label,
            ..Default::default()
        };
        api.server
            .update_tenant(&tenant.id, update)
            .await
            .map_err(sgd_err)?;
    }
    let looks = api.server.stamp_looks(&key).await.map_err(sgd_err)?;
    Ok(Json(looks_json(&looks)))
}

/// `DELETE /api/sgd/logos` → 204.
pub(crate) async fn delete_logos(State(api): St, Bearer(token): Bearer) -> ApiResult<StatusCode> {
    let key = system(&api, &token).await?;
    let tenant = api.server.sgd_tenant(&key).await.map_err(sgd_err)?;
    api.server
        .delete_institution_logo(&tenant.id)
        .await
        .map_err(sgd_err)?;
    Ok(StatusCode::NO_CONTENT)
}
