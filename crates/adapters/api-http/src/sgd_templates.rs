//! SGD document templates (2.x): `/api/sgd/document-types` and `/api/sgd/templates*` (system API key), and
//! `/api/admin/tenants/{ref}/document-types` and `/templates/{code}` (admin JWT).

use std::time::Instant;

use api_application::{SgdTypeInput, TypeGuide};
use api_domain::TenantTemplate;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_console::run_json;
use crate::admin_samples::decode_base64;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::sgd::system;
use crate::test_templates::{TEST_PFX, TEST_PFX_PASSWORD};
use crate::type_tests::type_pdf_json;
use crate::{ApiError, ApiResult, St};

pub(crate) fn sgd_err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Sessions)
}

pub(crate) fn admin_err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Admin)
}

/// Template metadata, the same in every route.
fn template_json(t: &TenantTemplate) -> Value {
    json!({
        "code": t.doc_type_code, "sha256": t.sha256, "size_bytes": t.size_bytes,
        "filename": t.filename, "source": t.source, "updated_at": iso_micros(t.updated_at),
    })
}

/// `profile_*` are always null: kept for the SGDs that read them.
pub(crate) fn guide_json(g: Option<&TypeGuide>) -> Value {
    g.map_or(
        Value::Null,
        |g| json!({"profile_id": null, "profile_name": null, "stamp_style": g.stamp_style}),
    )
}

#[derive(Deserialize)]
struct TypeBody {
    code: String,
    name: String,
    #[serde(default)]
    group: Option<String>,
    #[serde(default, deserialize_with = "lax_opt_bool")]
    active: Option<bool>,
    /// `null`/absent: the SGD has no template for this type.
    #[serde(default)]
    template_sha256: Option<String>,
}

#[derive(Deserialize)]
struct CatalogBody {
    types: Vec<TypeBody>,
}

impl Body for CatalogBody {
    const REQUIRED: &'static [&'static str] = &["types"];
}

/// `PUT /api/sgd/document-types`: replaces the entity's catalog.
pub(crate) async fn put_document_types(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let b: CatalogBody = raw.parse()?;
    let types = b
        .types
        .into_iter()
        .map(|t| SgdTypeInput {
            code: t.code,
            name: t.name,
            group: t.group.unwrap_or_default(),
            active: t.active.unwrap_or(true),
            template_sha256: t.template_sha256,
        })
        .collect();
    let sync = api
        .server
        .sgd_replace_catalog(&key, types)
        .await
        .map_err(sgd_err)?;
    Ok(Json(json!({
        "templates": sync.templates.iter().map(template_json).collect::<Vec<_>>(),
        "import": sync.import,
    })))
}

/// `GET /api/sgd/templates`: the catalog types tramitedoc has a template for.
pub(crate) async fn list_templates(
    State(api): St,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let list = api.server.sgd_template_list(&key).await.map_err(sgd_err)?;
    let templates: Vec<Value> = list
        .iter()
        .map(|i| {
            let mut v = template_json(&i.template);
            v["name"] = json!(i.name);
            v["guide"] = guide_json(i.guide.as_ref());
            v["has_sample"] = json!(i.has_sample);
            v
        })
        .collect();
    Ok(Json(json!({ "templates": templates })))
}

/// `GET /api/sgd/templates/{code}`.
pub(crate) async fn get_template(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let (t, docx) = api
        .server
        .sgd_template(&key, &code)
        .await
        .map_err(sgd_err)?;
    Ok(Json(json!({
        "code": t.doc_type_code, "filename": t.filename, "sha256": t.sha256,
        "docx_base64": STANDARD.encode(docx),
    })))
}

#[derive(Deserialize)]
struct DocxBody {
    docx_base64: String,
    #[serde(default)]
    filename: Option<String>,
    /// SGD update: the SHA-256 of the template it downloaded (absent = bootstrap import).
    #[serde(default)]
    base_sha256: Option<String>,
}

impl Body for DocxBody {
    const REQUIRED: &'static [&'static str] = &["docx_base64"];
}

/// `PUT /api/sgd/templates/{code}`: bootstrap import (201, only while tramitedoc has none, else 409) or,
/// with `base_sha256`, update of the version the SGD downloaded (200; 409 if it changed).
pub(crate) async fn import_template(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = system(&api, &token).await?;
    let b: DocxBody = raw.parse()?;
    let docx = decode_base64(&b.docx_base64, "docx_base64")?;
    let (t, created) = api
        .server
        .sgd_import_template(&key, &code, docx, b.filename, b.base_sha256)
        .await
        .map_err(sgd_err)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(template_json(&t))).into_response())
}

/// `POST /api/sgd/templates/{code}/preview`: the PDF of the type's template test-signed (body ignored), like `test-sign-pdf`.
pub(crate) async fn preview(
    State(api): St,
    Path(code): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = system(&api, &token).await?;
    let started = Instant::now();
    let out = api
        .server
        .sgd_preview(&key, &code, (TEST_PFX, TEST_PFX_PASSWORD))
        .await
        .map_err(sgd_err)?;
    Ok(Json(run_json(out, started.elapsed().as_millis() as u64)))
}

/// `GET /api/admin/tenants/{tenant_ref}/document-types`.
pub(crate) async fn admin_document_types(
    State(api): St,
    Path(tenant_ref): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let view = api
        .server
        .tenant_document_types(&tenant_ref)
        .await
        .map_err(admin_err)?;
    let types: Vec<Value> = view
        .types
        .iter()
        .map(|v| {
            let d = &v.doc_type;
            json!({
                "code": d.code, "name": d.name, "group": d.group_code, "active": d.active,
                "sgd_template_sha256": d.sgd_template_sha256,
                "template": v.template.as_ref().map(template_json),
                "in_sync": v.in_sync,
                "guide": guide_json(v.guide.as_ref()),
                "pdf": v.pdf.as_ref().map(type_pdf_json),
            })
        })
        .collect();
    Ok(Json(json!({
        "types": types,
        "orphans": view.orphans.iter().map(template_json).collect::<Vec<_>>(),
        "catalog_updated_at": view.catalog_updated_at.map(iso_micros),
    })))
}

/// `PUT /api/admin/tenants/{tenant_ref}/templates/{code}`: upload or replace (source "console").
pub(crate) async fn admin_put_template(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: DocxBody = raw.parse()?;
    let docx = decode_base64(&b.docx_base64, "docx_base64")?;
    let t = api
        .server
        .put_tenant_template(&tenant_ref, &code, docx, b.filename)
        .await
        .map_err(admin_err)?;
    Ok(Json(template_json(&t)))
}

/// `GET /api/admin/tenants/{tenant_ref}/templates/{code}`: metadata plus `docx_base64`.
pub(crate) async fn admin_get_template(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let (t, docx) = api
        .server
        .tenant_template(&tenant_ref, &code)
        .await
        .map_err(admin_err)?;
    let mut out = template_json(&t);
    out["docx_base64"] = json!(STANDARD.encode(docx));
    Ok(Json(out))
}

/// `DELETE /api/admin/tenants/{tenant_ref}/templates/{code}` → 204.
pub(crate) async fn admin_delete_template(
    State(api): St,
    Path((tenant_ref, code)): Path<(String, String)>,
    Bearer(token): Bearer,
) -> ApiResult<StatusCode> {
    admin(&api, &token).await?;
    api.server
        .delete_tenant_template(&tenant_ref, &code)
        .await
        .map_err(admin_err)?;
    Ok(StatusCode::NO_CONTENT)
}
