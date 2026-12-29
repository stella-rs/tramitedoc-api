//! Console "Firmar" module: `/api/admin/test-sign-pdf` (uploaded PDF, test certificate, no audit) and `/api/admin/validate-pdf`.

use std::time::Instant;

use api_application::{ConsoleRun, ConsoleSign, TestLayout};
use api_domain::DomainError;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_profiles::uuid_at;
use crate::admin_samples::decode_base64;
use crate::error::{Mapping, map, map_test_sign};
use crate::extract::*;
use crate::test_templates::{TEST_PFX, TEST_PFX_PASSWORD};
use crate::{ApiError, ApiResult, St};

fn err(e: DomainError) -> ApiError {
    map(e, Mapping::Admin)
}

/// Trimmed, non-empty.
fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

#[derive(Deserialize)]
pub(crate) struct TestSignPdfBody {
    pdf_base64: String,
    #[serde(default)]
    filename: Option<String>,
    /// Entity (UUID or slug): enables its logos and test certificates.
    #[serde(default)]
    tenant: Option<String>,
    /// An active test certificate of `tenant`.
    #[serde(default)]
    certificate_id: Option<String>,
    /// Key of that certificate, if it has one.
    #[serde(default)]
    certificate_key: Option<String>,
    /// One-off PNG for this signature only.
    #[serde(default)]
    logo_png_base64: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    /// Only without a profile.
    #[serde(default)]
    stamp_style: Option<String>,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_x: f64,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_y: f64,
    #[serde(default)]
    page_mode: Option<String>,
    #[serde(default, deserialize_with = "lax_int_list")]
    pages: Vec<i64>,
    #[serde(default)]
    motivo: Option<String>,
    #[serde(default)]
    cargo: Option<String>,
    #[serde(default)]
    lugar: Option<String>,
}

impl Body for TestSignPdfBody {
    const REQUIRED: &'static [&'static str] = &["pdf_base64"];
}

/// Always 200 once the run happened (`ok` says whether it signed); 4xx for bad input or an unknown tenant, profile or certificate.
pub(crate) async fn test_sign_pdf(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: TestSignPdfBody = raw.parse()?;
    let pdf = decode_base64(&b.pdf_base64, "pdf_base64")?;
    let logo_png = given(&b.logo_png_base64)
        .map(|l| decode_base64(l, "logo_png_base64"))
        .transpose()?;
    let profile_id = given(&b.profile_id)
        .map(|p| uuid_at(p, ["body", "profile_id"]))
        .transpose()?;
    let certificate_id = given(&b.certificate_id)
        .map(|c| uuid_at(c, ["body", "certificate_id"]))
        .transpose()?;
    let req = ConsoleSign {
        pdf,
        filename: b.filename,
        tenant: b.tenant,
        certificate_id,
        certificate_key: b.certificate_key,
        logo_png,
        profile_id,
        stamp_style: b.stamp_style,
        layout: TestLayout {
            motivo: b.motivo,
            cargo: b.cargo.unwrap_or_default(),
            lugar: b.lugar.unwrap_or_default(),
            stamp_x: b.stamp_x,
            stamp_y: b.stamp_y,
            page_mode: b.page_mode,
            pages: b.pages,
        },
    };
    let started = Instant::now();
    let out = api
        .server
        .console_test_sign(req, (TEST_PFX, TEST_PFX_PASSWORD))
        .await
        .map_err(map_test_sign)?;
    Ok(Json(run_json(out, started.elapsed().as_millis() as u64)))
}

/// `test-sign-pdf` response: `ok` says whether it signed, plus the PDF, certificate, logo source and validation.
pub(crate) fn run_json(out: ConsoleRun, duration_ms: u64) -> Value {
    let run = out.run;
    let (ok, error, pages, filename, pdf) = match &run.signed {
        Ok(d) => (
            true,
            None,
            d.pages_stamped,
            d.filename.clone(),
            Some(base64::engine::general_purpose::STANDARD.encode(&d.bytes)),
        ),
        Err(e) => (false, Some(e.to_string()), 0, out.filename.clone(), None),
    };
    let validation = match run.validation {
        Some(Ok(results)) => Value::Object(td_legacy_json::validation(&results)),
        Some(Err(e)) => {
            json!({"valid": false, "count": 0, "message": e.to_string(), "signatures": []})
        }
        None => Value::Null,
    };
    let cert = &out.certificate;
    let source = if cert.id.is_some() {
        "tenant"
    } else {
        "builtin"
    };
    json!({
        "ok": ok, "error": error, "filename": filename, "pdf_base64": pdf,
        "pages_stamped": pages, "stamp_style": run.stamp_style, "duration_ms": duration_ms,
        "certificate": {"id": cert.id, "subject": cert.subject, "source": source},
        "logo_source": run.logo_source, "validation": validation,
    })
}

#[derive(Deserialize)]
pub(crate) struct ValidatePdfBody {
    pdf_base64: String,
}

impl Body for ValidatePdfBody {
    const REQUIRED: &'static [&'static str] = &["pdf_base64"];
}

/// Same JSON as `/api/validate`, for an uploaded PDF (server trust anchors and TSL).
pub(crate) async fn validate_pdf(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let b: ValidatePdfBody = raw.parse()?;
    let pdf = decode_base64(&b.pdf_base64, "pdf_base64")?;
    let results = api
        .server
        .console_validate(pdf)
        .await
        .map_err(|e| match e {
            // An unreadable or unsupported PDF is bad input here, not a server failure.
            DomainError::UnsupportedDocument(m) => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m)
            }
            e => err(e),
        })?;
    Ok(Json(Value::Object(td_legacy_json::validation(&results))))
}
