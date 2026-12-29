//! Admin test templates and test-sign: bundled or entity PDFs signed with a test cert to check a system's profiles.

use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Instant;

use api_application::{LinkedGuide, LogoOwner, TestInput};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_profiles::uuid_at;
use crate::error::{Mapping, map, map_test_sign};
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
        // The entity's document types (their uploaded PDF, else the one generated from their template), then its samples without type.
        for t in s.tenant_document_types(tenant).await.map_err(err)?.types {
            let (filename, size) = match (&t.pdf, &t.template) {
                (Some(p), _) => (&p.filename, p.size_bytes),
                (None, Some(d)) => (&d.filename, d.size_bytes),
                (None, None) => continue,
            };
            templates.push(json!({
                "id": t.doc_type.code, "name": t.doc_type.name, "description": filename,
                "pages": t.pdf.as_ref().map(|p| p.pages), "size_bytes": size, "expect": "signed",
                "source": "doc_type", "profile_id": null,
                "stamp_style": t.guide.as_ref().map(|g| g.stamp_style.clone()),
            }));
        }
        for sample in s.list_samples(tenant).await.map_err(err)? {
            if sample.doc_type_code.is_some() {
                continue;
            }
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
    /// Bundled template id; exactly one of `template`, `sample_id` and `doc_type_code`.
    #[serde(default)]
    template: Option<String>,
    /// One of the key's entity samples.
    #[serde(default)]
    sample_id: Option<String>,
    /// A document type of the key's entity: signs the PDF generated from its template.
    #[serde(default)]
    doc_type_code: Option<String>,
    /// Absent: the sample's profile, if any.
    #[serde(default)]
    profile_id: Option<String>,
    /// Only without a profile (a profile's style applies otherwise); absent: the sample's.
    #[serde(default)]
    stamp_style: Option<String>,
    /// An active test certificate of the key's entity; absent: its newest, else the built-in one.
    #[serde(default)]
    certificate_id: Option<String>,
    /// Key of that certificate, if it has one.
    #[serde(default)]
    certificate_key: Option<String>,
}

impl Body for TestSignBody {
    const REQUIRED: &'static [&'static str] = &[];
}

/// Trimmed, non-empty.
fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// What a run signs and the guide linked to it.
#[derive(Default)]
struct Source {
    template: Option<&'static Template>,
    sample_id: Option<String>,
    doc_type_code: Option<String>,
    guide: Option<LinkedGuide>,
    filename: String,
    pdf: Cow<'static, [u8]>,
}

impl Source {
    fn bundled(t: &'static Template) -> Self {
        Self {
            template: Some(t),
            filename: format!("{}.pdf", t.id),
            pdf: t.bytes.into(),
            ..Self::default()
        }
    }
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
    let source = match (
        given(&body.template),
        given(&body.sample_id),
        given(&body.doc_type_code),
    ) {
        (Some(t), None, None) => Source::bundled(template(t)?),
        (None, Some(sid), None) => {
            let (m, pdf) = s.sample_for_key(&key, sid).await.map_err(err)?;
            Source {
                sample_id: Some(m.id.clone()),
                guide: Some((&m).into()),
                filename: m.filename,
                pdf: pdf.into(),
                ..Source::default()
            }
        }
        (None, None, Some(code)) => {
            // Same statuses as admin plus 503/422 from the converter.
            let (doc, guide) = s
                .type_test_for_key(&key, code)
                .await
                .map_err(|e| map(e, Mapping::Sessions))?;
            Source {
                doc_type_code: Some(doc.doc_type_code),
                guide: Some(guide),
                filename: doc.filename,
                pdf: doc.pdf.into(),
                ..Source::default()
            }
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Indique template (plantilla incluida), sample_id (plantilla de la entidad) o doc_type_code (tipo de documento), solo uno",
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
            source.guide.as_ref(),
        )
        .await
        .map_err(err)?;
    let cert = s
        .test_certificate(
            &key,
            certificate_id.as_deref(),
            body.certificate_key.as_deref(),
            (TEST_PFX, TEST_PFX_PASSWORD),
        )
        .await
        .map_err(map_test_sign)?;
    let started = Instant::now();
    let run = s
        .test_sign(
            guide.profile.as_ref(),
            TestInput {
                pdf: &source.pdf,
                filename: &source.filename,
                pfx: &cert.pfx,
                pfx_password: &cert.password,
                logos: LogoOwner::Key(&key),
                logo_png: None,
                stamp_style: &guide.stamp_style,
                layout: guide.layout,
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
    let cert_source = if cert.id.is_some() {
        "tenant"
    } else {
        "builtin"
    };
    Ok(Json(json!({
        "template": source.template.map(|t| t.id), "sample_id": source.sample_id,
        "doc_type_code": source.doc_type_code, "expect": source.template.map_or("signed", expect), "profile_id": guide.profile.as_ref().map(|p| p.id.clone()),
        "stamp_style": run.stamp_style, "ok": ok, "error": error, "duration_ms": duration_ms, "pages_stamped": pages,
        "filename": out_name, "pdf_base64": pdf, "validation": validation,
        "certificate": {"id": cert.id, "subject": cert.subject, "source": cert_source},
    })))
}
