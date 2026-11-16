//! `/api/admin/test-templates` and `/api/admin/keys/{key_id}/test-sign`: bundled PDF templates signed with the test certificate, to check a system's profiles from the console.

use std::time::Instant;

use api_application::TestInput;
use axum::Json;
use axum::extract::{Path, State};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::admin;
use crate::admin_profiles::uuid_at;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::{ApiError, ApiResult, St};

/// A bundled PDF (`testdata/pdf`): the agent's synthetic test files plus the SGD's real templates (`sgd-*`).
struct Template {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    pages: u32,
    /// Negative case: the right outcome is a clear rejection, not a signed PDF.
    rejected: bool,
    bytes: &'static [u8],
}

macro_rules! pdf {
    ($file:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/pdf/",
            $file
        ))
    };
}

const TEMPLATES: &[Template] = &[
    Template {
        id: "a4-1p",
        name: "A4 · 1 página",
        description: "Documento simple con cuadrícula y zonas de sello.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-1p.pdf"),
    },
    Template {
        id: "a4-3p",
        name: "A4 · 3 páginas",
        description: "Varias páginas: prueba los modos primera, última, todas y lista.",
        pages: 3,
        rejected: false,
        bytes: pdf!("a4-3p.pdf"),
    },
    Template {
        id: "a4-form",
        name: "A4 · formulario",
        description: "PDF con campos de formulario (AcroForm) existentes.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-form.pdf"),
    },
    Template {
        id: "a4-rotated",
        name: "A4 · rotada",
        description: "Página con /Rotate: el sello debe quedar derecho.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-rotated.pdf"),
    },
    Template {
        id: "a4-utf8",
        name: "A4 · tildes y ñ",
        description: "Textos con acentos y ñ en el sello y los metadatos.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-utf8.pdf"),
    },
    Template {
        id: "letter-1p",
        name: "Carta · 1 página",
        description: "Tamaño carta: posición del sello en otro formato.",
        pages: 1,
        rejected: false,
        bytes: pdf!("letter-1p.pdf"),
    },
    Template {
        id: "sgd-carta",
        name: "SGD · Carta",
        description: "Carta a un destinatario externo. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-carta.pdf"),
    },
    Template {
        id: "sgd-informe",
        name: "SGD · Informe",
        description: "Informe de una unidad a otra. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-informe.pdf"),
    },
    Template {
        id: "sgd-informe-tecnico",
        name: "SGD · Informe técnico",
        description: "Informe técnico con firma al pie. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-informe-tecnico.pdf"),
    },
    Template {
        id: "sgd-memorandum",
        name: "SGD · Memorándum",
        description: "Memorándum a una unidad. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-memorandum.pdf"),
    },
    Template {
        id: "sgd-memorandum-multiple",
        name: "SGD · Memorándum múltiple",
        description: "Memorándum a varias unidades: 2 páginas, prueba primera/última/todas. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 2,
        rejected: false,
        bytes: pdf!("sgd-memorandum-multiple.pdf"),
    },
    Template {
        id: "sgd-oficio",
        name: "SGD · Oficio",
        description: "Oficio a un destinatario externo. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-oficio.pdf"),
    },
    Template {
        id: "sgd-oficio-multiple",
        name: "SGD · Oficio múltiple",
        description: "Oficio a varios destinatarios: 2 páginas, prueba primera/última/todas. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 2,
        rejected: false,
        bytes: pdf!("sgd-oficio-multiple.pdf"),
    },
    Template {
        id: "sgd-proveido",
        name: "SGD · Proveído",
        description: "Proveído de trámite. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-proveido.pdf"),
    },
    Template {
        id: "sgd-solicitud",
        name: "SGD · Solicitud",
        description: "Solicitud dirigida a la institución. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-solicitud.pdf"),
    },
    Template {
        id: "broken-xref",
        name: "Tabla xref dañada",
        description: "Prueba negativa: la tabla xref está dañada, así que la firma debe rechazarlo con un error claro en vez de firmar un archivo que habría que reparar.",
        pages: 1,
        rejected: true,
        bytes: pdf!("broken-xref.pdf"),
    },
];

/// Test signer (`testdata/pki/fir.p12`), issued by "Tramitedoc TEST Root CA - NO CONFIAR": never trusted in production.
const TEST_PFX: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/pki/fir.p12"
));
const TEST_PFX_PASSWORD: &str = "prueba123";

/// `expect` in the JSON: what a correct run produces.
fn expect(t: &Template) -> &'static str {
    if t.rejected { "rejected" } else { "signed" }
}

fn template(id: &str) -> ApiResult<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id.trim()).ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::NOT_FOUND,
            "Plantilla de prueba no encontrada",
        )
    })
}

pub(crate) async fn templates(State(api): St, Bearer(token): Bearer) -> ApiResult<Json<Value>> {
    admin(&api, &token).await?;
    let cert = api
        .server
        .pfx_bytes_details(TEST_PFX, TEST_PFX_PASSWORD)
        .map_err(|e| map(e, Mapping::Admin))?;
    let templates: Vec<Value> = TEMPLATES
        .iter()
        .map(|t| {
            json!({"id": t.id, "name": t.name, "description": t.description, "pages": t.pages,
                   "size_bytes": t.bytes.len(), "expect": expect(t)})
        })
        .collect();
    Ok(Json(json!({
        "templates": templates,
        "certificate": {
            "subject": cert.subject, "issuer": cert.issuer,
            "not_after": iso_micros(cert.not_after * 1_000_000),
            "password_note": TEST_PFX_PASSWORD,
        },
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
    template: String,
    #[serde(default)]
    profile_id: Option<String>,
    /// Only without `profile_id` (a profile's style applies otherwise).
    #[serde(default)]
    stamp_style: Option<String>,
}

impl Body for TestSignBody {
    const REQUIRED: &'static [&'static str] = &["template"];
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
    let (key, _) = s.get_key(&id).await.map_err(|e| map(e, Mapping::Admin))?;
    let tpl = template(&body.template)?;
    let profile = match body
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        None => None,
        Some(p) => {
            let pid = uuid_at(p, ["body", "profile_id"])?;
            Some(
                s.profile_for(&key, &pid)
                    .await
                    .map_err(|e| map(e, Mapping::Admin))?,
            )
        }
    };
    let stamp_style = match body.stamp_style.as_deref().map(str::trim) {
        Some(st) if !st.is_empty() && profile.is_none() => {
            api_application::check_stamp_style(st).map_err(|e| map(e, Mapping::Admin))?
        }
        _ => String::new(),
    };
    let filename = format!("{}.pdf", tpl.id);
    let started = Instant::now();
    let run = s
        .test_sign(
            profile.as_ref(),
            TestInput {
                pdf: tpl.bytes,
                filename: &filename,
                pfx: TEST_PFX,
                pfx_password: TEST_PFX_PASSWORD,
                api_key_id: &key.id,
                stamp_style: &stamp_style,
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
    Ok(Json(json!({
        "template": tpl.id, "expect": expect(tpl), "profile_id": profile.as_ref().map(|p| p.id.clone()),
        "stamp_style": run.stamp_style, "ok": ok, "error": error, "duration_ms": duration_ms, "pages_stamped": pages,
        "filename": out_name, "pdf_base64": pdf, "validation": validation,
    })))
}
