//! Signing endpoints: `/api/sign`, `/api/sign-membrete`, `/api/signatures` and `/api/validate`.

use api_application::Document;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use td_application::{SignKind, SignOptions};

use crate::admin_profiles::uuid_at;
use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::{content_disposition, quote};
use crate::{Api, ApiError, ApiResult, St};

/// `SignBody` from 1.x `api/routes/sign.py`.
#[derive(Deserialize)]
struct SignBody {
    url: String,
    filename: String,
    #[serde(default)]
    certificate_id: String,
    #[serde(default)]
    pin: String,
    #[serde(default)]
    pfx_url: String,
    #[serde(default)]
    pfx_password: String,
    #[serde(default)]
    cargo: String,
    #[serde(default)]
    ruc: String,
    /// Absent: "Firma Digital" (or the profile's reason).
    #[serde(default)]
    motivo: Option<String>,
    #[serde(default)]
    lugar: String,
    #[serde(default)]
    logo_url: String,
    /// Accepted for compatibility, but the server never reads local files.
    #[serde(default)]
    #[allow(dead_code)]
    logo_path: String,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_x: f64,
    #[serde(default, deserialize_with = "lax_f64")]
    stamp_y: f64,
    #[serde(default, deserialize_with = "lax_bool")]
    visto_bueno: bool,
    #[serde(default, deserialize_with = "lax_i64")]
    vb_orden: i64,
    /// Absent: "all" (or the profile's).
    #[serde(default)]
    page_mode: Option<String>,
    #[serde(default, deserialize_with = "lax_int_list")]
    pages: Vec<i64>,
    #[serde(default, deserialize_with = "lax_bool")]
    membrete_solo: bool,
    #[serde(default)]
    nombre_doc: String,
    #[serde(default)]
    lugar_y_fecha: String,
    /// Signing profile (2.x): defaults for the fields left empty, and the signature level.
    #[serde(default)]
    profile_id: Option<String>,
}

impl Body for SignBody {
    const REQUIRED: &'static [&'static str] = &["url", "filename"];
}

impl SignBody {
    /// With a profile, absent `motivo`/`page_mode` stay empty for the profile to fill.
    fn options(self, kind: SignKind, profiled: bool) -> SignOptions {
        let document = kind == SignKind::Document;
        let or = |v: Option<String>, default: &str| {
            v.unwrap_or_else(|| if profiled { "" } else { default }.into())
        };
        SignOptions {
            url: self.url,
            filename: self.filename,
            certificate_id: self.certificate_id,
            pin: self.pin,
            pfx_url: self.pfx_url,
            pfx_password: self.pfx_password,
            cargo: self.cargo,
            ruc: self.ruc,
            motivo: or(self.motivo, "Firma Digital"),
            lugar: self.lugar,
            logo_url: self.logo_url,
            // 1.x `SignMembreteBody` has none of these fields.
            stamp_x: if document { self.stamp_x } else { 0.0 },
            stamp_y: if document { self.stamp_y } else { 0.0 },
            visto_bueno: document && self.visto_bueno,
            vb_orden: if document {
                self.vb_orden.max(0) as u32
            } else {
                0
            },
            page_mode: if document {
                or(self.page_mode, "all")
            } else {
                "all".into()
            },
            pages: if document { self.pages } else { vec![] },
            membrete_solo: document && self.membrete_solo,
            nombre_doc: self.nombre_doc,
            lugar_y_fecha: self.lugar_y_fecha,
            ..Default::default()
        }
    }
}

async fn sign(api: &Api, token: &str, kind: SignKind, raw: RawJson) -> ApiResult<Response> {
    let key = api
        .server
        .authenticate(token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let mut body: SignBody = raw.parse()?;
    let profile = match body.profile_id.take().filter(|s| !s.trim().is_empty()) {
        None => None,
        Some(raw_id) => {
            let id = uuid_at(raw_id.trim(), ["body", "profile_id"])?;
            let p = api.server.profile_for(&key, &id).await;
            Some(p.map_err(|e| map(e, Mapping::Admin))?)
        }
    };
    let opts = body.options(kind, profile.is_some());
    let signed = api
        .server
        .sign_with_profile(&key, kind, &opts, profile.as_ref())
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let header = |v: String| {
        HeaderValue::from_str(&v).map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("cabecera inválida: {e}"),
            )
        })
    };
    let mut resp = signed.bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        header(content_disposition(&signed.filename))?,
    );
    h.insert("x-filename", header(quote(&signed.filename))?);
    h.insert("x-pages-stamped", header(signed.pages_stamped.to_string())?);
    Ok(resp)
}

pub(crate) async fn sign_document(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    sign(&api, &token, SignKind::Document, raw).await
}

pub(crate) async fn sign_membrete(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Response> {
    sign(&api, &token, SignKind::Membrete, raw).await
}

#[derive(Deserialize)]
struct PdfUrlBody {
    url: String,
}

impl Body for PdfUrlBody {
    const REQUIRED: &'static [&'static str] = &["url"];
}

pub(crate) async fn list_signatures(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let s = &api.server;
    s.authenticate(&token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let body: PdfUrlBody = raw.parse()?;
    let list = s
        .list_signatures(&Document::Url(body.url))
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    Ok(Json(Value::Object(td_legacy_json::signatures(&list))))
}

pub(crate) async fn validate_document(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let s = &api.server;
    s.authenticate(&token)
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    let body: PdfUrlBody = raw.parse()?;
    let results = s
        .validate(&Document::Url(body.url))
        .await
        .map_err(|e| map(e, Mapping::Signing))?;
    Ok(Json(Value::Object(td_legacy_json::validation(&results))))
}
