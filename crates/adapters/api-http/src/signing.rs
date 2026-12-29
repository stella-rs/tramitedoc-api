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
use crate::context::Caller;
use crate::error::{Mapping, map, map_sign};
use crate::extract::*;
use crate::format::{content_disposition, quote};
use crate::{Api, ApiError, ApiResult, St};

/// `SignBody` from 1.x `api/routes/sign.py`.
#[derive(Deserialize)]
pub(crate) struct SignBody {
    url: String,
    filename: String,
    #[serde(default)]
    certificate_id: String,
    /// 2.x: key of that server certificate, when it has one.
    #[serde(default)]
    certificate_key: Option<String>,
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
    /// 2.x: "firma", "visto_bueno", "solo_logo" or "recibido"; absent = the profile's (or `visto_bueno` decides).
    #[serde(default)]
    stamp_style: Option<String>,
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
    /// SGD document type (2.x): its fixed stamp position for the request's style, if configured.
    #[serde(default)]
    doc_type_code: Option<String>,
}

/// The body's `profile_id`, which must be global or the key's own.
pub(crate) async fn body_profile(
    api: &Api,
    key: &api_domain::ApiKey,
    body: &mut SignBody,
) -> ApiResult<Option<api_domain::SigningProfile>> {
    match body.profile_id.take().filter(|s| !s.trim().is_empty()) {
        None => Ok(None),
        Some(raw_id) => {
            let id = uuid_at(raw_id.trim(), ["body", "profile_id"])?;
            let p = api.server.profile_for(key, &id).await;
            Ok(Some(p.map_err(|e| map(e, Mapping::Admin))?))
        }
    }
}

impl SignBody {
    /// The request's options with the type's stamp applied (before any profile), and the defaults
    /// a profile would have filled when there is none.
    pub(crate) async fn prepared(
        mut self,
        api: &Api,
        key: &api_domain::ApiKey,
        kind: SignKind,
        profiled: bool,
    ) -> ApiResult<(SignOptions, Option<api_domain::DocTypeStamp>)> {
        let code = self
            .doc_type_code
            .take()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let Some(code) = code else {
            return Ok((self.options(kind, profiled), None));
        };
        let mut o = self.options(kind, true);
        let stamp = api
            .server
            .stamp_for(key, &code, &o)
            .await
            // An invalid `doc_type_code` is the caller's mistake (422), not a signing failure (500).
            .map_err(|e| map(e, Mapping::Sessions))?;
        if let Some(s) = &stamp {
            api_application::apply_doc_type_stamp(&mut o, kind, s);
        }
        if !profiled {
            api_application::fill_sign_defaults(&mut o);
        }
        Ok((o, stamp))
    }
}

impl Body for SignBody {
    const REQUIRED: &'static [&'static str] = &["url", "filename"];
}

impl SignBody {
    /// With a profile, absent `motivo`/`page_mode` stay empty for the profile to fill.
    pub(crate) fn options(self, kind: SignKind, profiled: bool) -> SignOptions {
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
            // The letterhead has no stamp style.
            stamp_style: if document {
                self.stamp_style.unwrap_or_default().trim().to_string()
            } else {
                String::new()
            },
            membrete_solo: document && self.membrete_solo,
            nombre_doc: self.nombre_doc,
            lugar_y_fecha: self.lugar_y_fecha,
            ..Default::default()
        }
    }
}

async fn sign(
    api: &Api,
    token: &str,
    caller: Caller,
    kind: SignKind,
    raw: RawJson,
) -> ApiResult<Response> {
    let key = crate::sgd::system(api, token).await?;
    let mut ctx = caller.context(api, &key).await?;
    let mut body: SignBody = raw.parse()?;
    ctx.certificate_key = body.certificate_key.take();
    let profile = body_profile(api, &key, &mut body).await?;
    let (opts, _) = body.prepared(api, &key, kind, profile.is_some()).await?;
    // From here on the use case records it, also when it refuses to sign.
    crate::audit_trail::recorded();
    let signed = api
        .server
        .sign_with_profile(&key, kind, &opts, profile.as_ref(), &ctx)
        .await
        .map_err(map_sign)?;
    pdf_response(signed.bytes, &signed.filename, signed.pages_stamped)
}

/// Signed PDF with the 1.x headers (`Content-Disposition`, `X-Filename`, `X-Pages-Stamped`).
pub(crate) fn pdf_response(bytes: Vec<u8>, filename: &str, pages: usize) -> ApiResult<Response> {
    let header = |v: String| {
        HeaderValue::from_str(&v).map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("cabecera inválida: {e}"),
            )
        })
    };
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        header(content_disposition(filename))?,
    );
    h.insert("x-filename", header(quote(filename))?);
    h.insert("x-pages-stamped", header(pages.to_string())?);
    Ok(resp)
}

pub(crate) async fn sign_document(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Response> {
    sign(&api, &token, caller, SignKind::Document, raw).await
}

pub(crate) async fn sign_membrete(
    State(api): St,
    Bearer(token): Bearer,
    caller: Caller,
    raw: RawJson,
) -> ApiResult<Response> {
    sign(&api, &token, caller, SignKind::Membrete, raw).await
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
