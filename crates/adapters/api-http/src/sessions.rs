//! `/api/sign-sessions*` (2.x): DNIe signing on the user's PC; the system uses its API key, the agent a one-time ticket.

use api_application::{NewSession, SESSION_TICKET_PREFIX};
use api_domain::{SessionOptions, SignSession};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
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
    // The system's stored logo, inline (the agent prefers it over `logo_url`).
    if let Some(png) = &o.logo_png {
        v["logo_png_base64"] = json!(STANDARD.encode(png));
    }
    v
}

async fn key(api: &Api, token: &str) -> ApiResult<api_domain::ApiKey> {
    api.server
        .authenticate(token)
        .await
        .map_err(|e| map(e, Mapping::Signing))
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

/// System: prepares the document for the Zitadel user (`X-Signer-Token`) and returns the agent ticket once.
pub(crate) async fn create(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = key(&api, &token).await?;
    let ctx = caller.context(&api, &key).await?;
    let mut body: SignBody = raw.parse()?;
    let profile = body_profile(&api, &key, &mut body).await?;
    let mut o = body
        .prepared(&api, &key, SignKind::Document, profile.is_some())
        .await?;
    if let Some(p) = &profile {
        api_application::apply_profile(&mut o, SignKind::Document, p);
    }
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
) -> ApiResult<Json<Value>> {
    let (s, pdf) = api
        .server
        .session_document(&id, ticket(&token)?)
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
    };
    let s = api
        .server
        .complete_session(&id, ticket, signed, &ctx)
        .await
        .map_err(sessions)?;
    Ok(Json(session_json(&s)))
}
