//! What a document type is test-signed with (admin JWT): its PDF (`/templates/{code}/pdf`) and its guide.

use api_domain::TenantSample;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_samples::decode_base64;
use crate::extract::*;
use crate::format::iso_micros;
use crate::sgd_templates::{admin_err, guide_json, sgd_err};
use crate::{ApiResult, St};

/// The PDF uploaded for a type.
pub(crate) fn type_pdf_json(s: &TenantSample) -> Value {
    json!({
        "filename": s.filename, "pages": s.pages, "size_bytes": s.size_bytes,
        "sha256": s.sha256, "updated_at": iso_micros(s.updated_at),
    })
}

/// `GET /api/admin/tenants/{tenant_ref}/templates/{code}/pdf`: the uploaded PDF, else the one generated from the template (503 without converter).
pub(crate) async fn admin_template_pdf(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let doc = api
        .server
        .template_pdf(&tenant_ref, &code)
        .await
        .map_err(sgd_err)?;
    Ok(Json(json!({
        "code": doc.doc_type_code, "filename": doc.filename, "pages": doc.pages,
        "docx_sha256": doc.docx_sha256, "pdf_base64": STANDARD.encode(&doc.pdf),
    })))
}

#[derive(Deserialize)]
pub(crate) struct PdfBody {
    pub pdf_base64: String,
    #[serde(default)]
    pub filename: Option<String>,
}

impl Body for PdfBody {
    const REQUIRED: &'static [&'static str] = &["pdf_base64"];
}

/// `PUT /api/admin/tenants/{tenant_ref}/templates/{code}/pdf`: uploads or replaces the type's PDF.
pub(crate) async fn admin_put_pdf(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: PdfBody = raw.parse()?;
    let pdf = decode_base64(&b.pdf_base64, "pdf_base64")?;
    let sample = api
        .server
        .put_type_pdf(&tenant_ref, &code, pdf, b.filename.as_deref())
        .await
        .map_err(admin_err)?;
    Ok(Json(type_pdf_json(&sample)))
}

/// `DELETE /api/admin/tenants/{tenant_ref}/templates/{code}/pdf` → 204: back to the generated one.
pub(crate) async fn admin_delete_pdf(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_type_pdf(&tenant_ref, &code)
        .await
        .map_err(admin_err)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct GuideBody {
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    stamp_style: Option<String>,
}

impl Body for GuideBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// `PUT /api/admin/tenants/{tenant_ref}/document-types/{code}/guide`: the stamp of its tests (null/absent: firma).
pub(crate) async fn admin_put_guide(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: GuideBody = raw.parse()?;
    let guide = api
        .server
        .set_type_guide(
            &tenant_ref,
            &code,
            b.profile_id.as_deref(),
            b.stamp_style.as_deref(),
        )
        .await
        .map_err(admin_err)?;
    Ok(Json(json!({ "guide": guide_json(guide.as_ref()) })))
}
