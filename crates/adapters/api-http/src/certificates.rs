//! `/api/certificate-details`: inspects a PFX downloaded from a URL.

use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{Mapping, map};
use crate::extract::*;
use crate::format::{iso_lima, iso_micros};
use crate::{ApiResult, St};

#[derive(Deserialize)]
struct PfxUrlBody {
    pfx_url: String,
    #[serde(default)]
    pfx_password: String,
}

impl Body for PfxUrlBody {
    const REQUIRED: &'static [&'static str] = &["pfx_url"];
}

pub(crate) async fn certificate_details(
    State(api): St,
    Bearer(token): Bearer,
    raw: RawJson,
) -> ApiResult<Json<Value>> {
    let s = &api.server;
    let key = s
        .authenticate(&token)
        .await
        .map_err(|e| map(e, Mapping::Certificate))?;
    let body: PfxUrlBody = raw.parse()?;
    let d = s
        .pfx_details(&key, &body.pfx_url, &body.pfx_password)
        .await
        .map_err(|e| map(e, Mapping::Certificate))?;
    let iso = |t: i64| iso_micros(t * 1_000_000);
    Ok(Json(json!({"details": {
        "subject": d.subject, "issuer": d.issuer, "serial_number": d.serial_number,
        "not_before": iso(d.not_before), "not_after": iso(d.not_after), "is_ca": d.is_ca,
        "is_valid": d.status == api_application::CertificateStatus::Valid,
        "status": d.status.as_str(), "checked_at": iso_lima(d.checked_at),
    }})))
}
