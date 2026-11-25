//! Admin test templates and test-sign: bundled or entity PDFs signed with a test cert to check a system's profiles.

use std::collections::HashMap;
use std::time::Instant;

use api_application::{LogoOwner, TestInput};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_profiles::uuid_at;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::test_templates::{TEMPLATES, TEST_PFX, TEST_PFX_PASSWORD, Template};
use crate::{ApiError, ApiResult, St};

fn err(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Admin)
}

/// `expect` in the JSON: what a correct run produces.
fn expect(t: &Template) -> &'static str {
    if t.rejected { "rejected" } else { "signed" }
}

fn template(id: &str) -> ApiResult<&'static Template> {
    TEMPLATES
        .iter()
        .find(|t| t.id == id.trim())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Plantilla de prueba no encontrada"))
}

/// Bundled templates and the built-in certificate; `?tenant=<uuid|slug>` adds that entity's samples and test certificates.
pub(crate) async fn templates(
    State(api): St,
    Query(query): Query<HashMap<String, String>>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let s = &api.server;
    let cert = s
        .pfx_bytes_details(TEST_PFX, TEST_PFX_PASSWORD)
        .map_err(err)?;
    let mut templates: Vec<Value> = TEMPLATES
        .iter()
        .map(|t| {
            json!({"id": t.id, "name": t.name, "description": t.description, "pages": t.pages,
                   "size_bytes": t.bytes.len(), "expect": expect(t), "source": "builtin"})
        })
        .collect();
    let mut tenant_certificates = Vec::new();
    if let Some(tenant) = query
        .get("tenant")
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
    {
        for sample in s.list_samples(tenant).await.map_err(err)? {
            templates.push(json!({
                "id": sample.id, "name": sample.name, "description": sample.description,
                "pages": sample.pages, "size_bytes": sample.size_bytes, "expect": "signed",
                "source": "tenant", "profile_id": sample.profile_id, "stamp_style": sample.stamp_style,
            }));
        }
        for c in s.test_certificates_of(tenant).await.map_err(err)? {
            tenant_certificates.push(json!({
                "id": c.id, "subject": c.subject, "not_after": iso_micros(c.not_after),
            }));
        }
    }
    Ok(Json(json!({
        "templates": templates,
        "certificate": {
            "subject": cert.subject, "issuer": cert.issuer,
            "not_after": iso_micros(cert.not_after * 1_000_000),
            "password_note": TEST_PFX_PASSWORD,
        },
        "tenant_certificates": tenant_certificates,
    })))
}

/// One template's PDF (base64) for the console's thumbnail and preview.
pub(crate) async fn template_pdf(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let t = template(&id)?;
    Ok(Json(json!({
        "id": t.id, "filename": format!("{}.pdf", t.id),
        "pdf_base64": base64::engine::general_purpose::STANDARD.encode(t.bytes),
    })))
}

#[derive(Deserialize)]
pub(crate) struct TestSignBody {
    /// Bundled template id; exactly one of `template` and `sample_id`.
    #[serde(default)]
    template: Option<String>,
    /// One of the key's entity samples.
    #[serde(default)]
    sample_id: Option<String>,
    /// Absent: the sample's profile, if any.
    #[serde(default)]
    profile_id: Option<String>,
    /// Only without a profile (a profile's style applies otherwise); absent: the sample's.
    #[serde(default)]
    stamp_style: Option<String>,
    /// An active test certificate of the key's entity; absent: its newest, else the built-in one.
    #[serde(default)]
    certificate_id: Option<String>,
}

impl Body for TestSignBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// Trimmed, non-empty.
fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Always 200 once the run happened (`ok` says whether it signed); 404/403 for an unknown key, template or foreign profile.
pub(crate) async fn test_sign(
    State(api): St,
    Path(raw_id): Path<String>,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let id = key_id(&raw_id)?;
    let body: TestSignBody = raw.parse()?;
    let s = &api.server;
    let (key, _) = s.get_key(&id).await.map_err(err)?;
    let (tpl, sample) = match (given(&body.template), given(&body.sample_id)) {
        (Some(t), None) => (Some(template(t)?), None),
        (None, Some(sid)) => (None, Some(s.sample_for_key(&key, sid).await.map_err(err)?)),
        _ => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Indique template (plantilla incluida) o sample_id (plantilla de la entidad), solo uno",
            ));
        }
    };
    let profile_id = given(&body.profile_id)
        .map(|p| uuid_at(p, ["body", "profile_id"]))
        .transpose()?;
    let certificate_id = given(&body.certificate_id)
        .map(|c| uuid_at(c, ["body", "certificate_id"]))
        .transpose()?;
    let guide = s
        .test_guide(
            &key,
            profile_id.as_deref(),
            body.stamp_style.as_deref(),
            sample.as_ref().map(|(m, _)| m),
        )
        .await
        .map_err(err)?;
    let cert = s
        .test_certificate(
            &key,
            certificate_id.as_deref(),
            (TEST_PFX, TEST_PFX_PASSWORD),
        )
        .await
        .map_err(err)?;
    let (pdf, filename, expected) = match (&tpl, &sample) {
        (Some(t), _) => (t.bytes, format!("{}.pdf", t.id), expect(t)),
        (None, Some((m, bytes))) => (bytes.as_slice(), m.filename.clone(), "signed"),
        (None, None) => unreachable!("template o sample_id ya validados"),
    };
    let started = Instant::now();
    let run = s
        .test_sign(
            guide.profile.as_ref(),
            TestInput {
                pdf,
                filename: &filename,
                pfx: &cert.pfx,
                pfx_password: &cert.password,
                logos: LogoOwner::Key(&key),
                logo_png: None,
                stamp_style: &guide.stamp_style,
                layout: Default::default(),
            },
        )
        .await;
    let duration_ms = started.elapsed().as_millis() as u64;
    let (ok, error, pages, out_name, pdf) = match &run.signed {
        Ok(d) => (
            true,
            None,
            d.pages_stamped,
            d.filename.clone(),
            Some(base64::engine::general_purpose::STANDARD.encode(&d.bytes)),
        ),
        Err(e) => (false, Some(e.to_string()), 0, String::new(), None),
    };
    let validation = match run.validation {
        Some(Ok(results)) => Value::Object(td_legacy_json::validation(&results)),
        Some(Err(e)) => {
            json!({"valid": false, "count": 0, "message": e.to_string(), "signatures": []})
        }
        None => Value::Null,
    };
    let source = if cert.id.is_some() {
        "tenant"
    } else {
        "builtin"
    };
    Ok(Json(json!({
        "template": tpl.map(|t| t.id), "sample_id": sample.as_ref().map(|(m, _)| m.id.clone()),
        "expect": expected, "profile_id": guide.profile.as_ref().map(|p| p.id.clone()),
        "stamp_style": run.stamp_style, "ok": ok, "error": error, "duration_ms": duration_ms, "pages_stamped": pages,
        "filename": out_name, "pdf_base64": pdf, "validation": validation,
        "certificate": {"id": cert.id, "subject": cert.subject, "source": source},
    })))
}
