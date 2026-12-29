//! `/api/sign-sessions*` (2.x): DNIe signing on the user's PC; the system uses its API key, the agent a one-time ticket.

use api_application::{NewSession, SESSION_TICKET_PREFIX};
use api_domain::{SessionOptions, SessionPlacement, SignSession};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use td_application::SignKind;

use crate::context::Caller;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::iso_micros;
use crate::signing::{SignBody, body_profile, pdf_response};

/// Header where the agent declares the session protocol it speaks (absent = 1).
const PROTOCOL_HEADER: &str = "x-tramitedoc-session-protocol";
use crate::{Api, ApiError, ApiResult, St};

fn sessions(e: api_domain::DomainError) -> ApiError {
    map(e, Mapping::Sessions)
}

fn session_json(s: &SignSession) -> Value {
    json!({
        "session_id": s.id,
        "status": s.status.as_str(),
        "filename": s.filename,
        "expected_signatures": s.expected_signatures,
        "signer": {"sub": s.signer.subject, "name": s.signer.name, "email": s.signer.email, "dni": s.signer.dni},
        "error": s.error,
        "created_at": iso_micros(s.created_at),
        "expires_at": iso_micros(s.expires_at),
    })
}

fn options_json(o: &SessionOptions) -> Value {
    let mut v = json!({
        "visto_bueno": o.visto_bueno, "motivo": o.motivo, "cargo": o.cargo, "lugar": o.lugar,
        "page_mode": o.page_mode, "pages": o.pages, "stamp_x": o.stamp_x, "stamp_y": o.stamp_y,
        "vb_orden": o.vb_orden, "tsa_url": o.tsa_url, "logo_url": o.logo_url,
        "stamp_style": o.stamp_style,
    });
    // Protocol 2: letterhead texts and several positions, only when used (1.x agents never see them).
    if o.membrete {
        v["kind"] = json!("membrete");
        v["lugar_y_fecha"] = json!(o.lugar_y_fecha);
        v["nombre_doc"] = json!(o.nombre_doc);
    }
    if !o.placements.is_empty() {
        v["placements"] = o
            .placements
            .iter()
            .map(|p| json!({"page_mode": p.page_mode, "pages": p.pages, "stamp_x": p.stamp_x, "stamp_y": p.stamp_y}))
            .collect();
    }
    // The system's stored logo, inline (the agent prefers it over `logo_url`).
    if let Some(png) = &o.logo_png {
        v["logo_png_base64"] = json!(STANDARD.encode(png));
    }
    if o.logo_label {
        v["logo_label"] = json!(true);
    }
    v
}

async fn key(api: &Api, token: &str) -> ApiResult<api_domain::ApiKey> {
    crate::sgd::system(api, token).await
}

/// The agent's credential: `Authorization: Bearer tds_…`.
fn ticket(token: &str) -> ApiResult<&str> {
    if token.starts_with(SESSION_TICKET_PREFIX) {
        Ok(token)
    } else {
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Se requiere el ticket de la sesión de firma",
        ))
    }
}

/// `POST /api/sign-sessions`: the `/api/sign` fields plus the session's kind and positions.
#[derive(Deserialize)]
struct SessionBody {
    #[serde(flatten)]
    sign: SignBody,
    /// "document" (default) or "membrete".
    #[serde(default)]
    kind: Option<String>,
    /// Several stamp positions, signed one after another (documents only).
    #[serde(default)]
    placements: Vec<PlacementBody>,
}

impl Body for SessionBody {
    const REQUIRED: &'static [&'static str] = &["url", "filename"];
}

#[derive(Deserialize)]
struct PlacementBody {
    #[serde(default)]
    page_mode: String,
    #[serde(default, deserialize_with = "lax_int_list")]
    pages: Vec<i64>,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_x: f64,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_y: f64,
}

impl From<PlacementBody> for SessionPlacement {
    fn from(p: PlacementBody) -> Self {
        Self {
            page_mode: p.page_mode,
            pages: p.pages,
            stamp_x: p.stamp_x,
            stamp_y: p.stamp_y,
        }
    }
}

fn session_kind(raw: Option<&str>) -> ApiResult<SignKind> {
    match raw.map(|k| k.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("document") => Ok(SignKind::Document),
        Some("membrete") => Ok(SignKind::Membrete),
        Some(other) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("kind debe ser document o membrete (valor recibido: {other:?})"),
        )),
    }
}

/// System: prepares the document for the Zitadel user (`X-Signer-Token`) and returns the agent ticket once.
pub(crate) async fn create(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = key(&api, &token).await?;
    let ctx = caller.context(&api, &key).await?;
    let mut body: SessionBody = raw.parse()?;
    let kind = session_kind(body.kind.as_deref())?;
    let profile = body_profile(&api, &key, &mut body.sign).await?;
    let (mut o, stamp) = body
        .sign
        .prepared(&api, &key, kind, profile.is_some())
        .await?;
    if let Some(p) = &profile {
        api_application::apply_profile(&mut o, kind, p);
    }
    // A locked type position decides alone: the request's extra positions are dropped.
    let placements = if stamp.is_some_and(|s| s.locked) {
        Vec::new()
    } else {
        body.placements.into_iter().map(Into::into).collect()
    };
    let options = SessionOptions {
        visto_bueno: o.visto_bueno,
        motivo: o.motivo,
        cargo: o.cargo,
        lugar: o.lugar,
        page_mode: o.page_mode,
        pages: o.pages,
        stamp_x: o.stamp_x,
        stamp_y: o.stamp_y,
        vb_orden: o.vb_orden,
        tsa_url: o.tsa_url,
        logo_url: o.logo_url,
        stamp_style: o.stamp_style,
        logo_png: None,
        logo_label: false,
        membrete: kind == SignKind::Membrete,
        lugar_y_fecha: o.lugar_y_fecha,
        nombre_doc: o.nombre_doc,
        placements,
    };
    let req = NewSession {
        document: api_application::Document::Url(o.url),
        filename: o.filename,
        options,
    };
    let created = api
        .server
        .create_session(&key, ctx.signer, req)
        .await
        .map_err(sessions)?;
    let mut out = session_json(&created.session);
    out["ticket"] = json!(created.ticket);
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

/// System: session state.
pub(crate) async fn status(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Json<Value>> {
    let key = key(&api, &token).await?;
    let s = api
        .server
        .session_status(&key, &id)
        .await
        .map_err(sessions)?;
    Ok(Json(session_json(&s)))
}

/// System: the signed PDF, once the session is `signed`.
pub(crate) async fn result(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
) -> ApiResult<Response> {
    let key = key(&api, &token).await?;
    let (s, pdf) = api
        .server
        .session_result(&key, &id)
        .await
        .map_err(sessions)?;
    let stem = s
        .filename
        .rsplit_once('.')
        .map_or(s.filename.as_str(), |(a, _)| a);
    pdf_response(pdf, &format!("{stem}[F].pdf"), s.expected_signatures)
}

/// Agent: document, options and the DNI the certificate must carry.
pub(crate) async fn document(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let protocol = headers
        .get(PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(1);
    let (s, pdf) = api
        .server
        .session_document(&id, ticket(&token)?, protocol)
        .await
        .map_err(sessions)?;
    Ok(Json(json!({
        "session_id": s.id,
        "filename": s.filename,
        "expected_dni": s.signer.dni,
        "signer_name": s.signer.name,
        "expected_signatures": s.expected_signatures,
        "options": options_json(&s.options),
        "content": STANDARD.encode(pdf),
        "expires_at": iso_micros(s.expires_at),
    })))
}

#[derive(Deserialize)]
struct CompleteBody {
    content: String,
}

impl Body for CompleteBody {
    const REQUIRED: &'static [&'static str] = &["content"];
}

/// Agent: hands in the signed PDF; the API verifies it before accepting.
pub(crate) async fn complete(
    State(api): St,
    Path(id): Path<String>,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let ticket = ticket(&token)?;
    let body: CompleteBody = raw.parse()?;
    let signed = STANDARD
        .decode(body.content.trim())
        .map_err(|_| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "content no es base64"))?;
    let ctx = api_application::SignContext {
        signer: None,
        client_ip: caller.client_ip,
        ..Default::default()
    };
    let s = api
        .server
        .complete_session(&id, ticket, signed, &ctx)
        .await
        .map_err(sessions)?;
    Ok(Json(session_json(&s)))
}
