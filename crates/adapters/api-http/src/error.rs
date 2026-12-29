//! Errors in FastAPI format: `{"detail": ...}` (plus `code` for a step-up or a certificate's key).

use api_application::SignError;
use api_domain::{DomainError, KeyRefusal, StepUpRequired};
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

/// `WWW-Authenticate` challenge an error carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Challenge {
    None,
    /// Plain `Bearer` (missing credential, like `HTTPBearer`).
    Bearer,
    /// RFC 9470 `insufficient_user_authentication`; also adds `code` to the body.
    StepUp(StepUpRequired),
    /// No challenge, only a `code`: the certificate's key is missing, wrong or locked.
    CertificateKey(KeyRefusal),
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub detail: Value,
    pub challenge: Challenge,
}

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Value::String(detail.into()),
            challenge: Challenge::None,
        }
    }

    /// No `Authorization: Bearer <credential>` header.
    pub fn not_authenticated() -> Self {
        Self {
            challenge: Challenge::Bearer,
            ..Self::new(StatusCode::UNAUTHORIZED, "Not authenticated")
        }
    }

    /// Pydantic-style validation errors (list of objects).
    pub fn validation(errors: Vec<Value>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            detail: Value::Array(errors),
            challenge: Challenge::None,
        }
    }

    /// 403 with an RFC 9470 challenge: the user must log in again (second factor, within `max_age`).
    pub fn step_up(s: StepUpRequired) -> Self {
        Self {
            challenge: Challenge::StepUp(s),
            ..Self::new(StatusCode::FORBIDDEN, s.reason.message())
        }
    }
}

fn certificate_key(refusal: KeyRefusal) -> ApiError {
    ApiError {
        challenge: Challenge::CertificateKey(refusal),
        ..ApiError::new(StatusCode::FORBIDDEN, refusal.to_string())
    }
}

/// `WWW-Authenticate` value of a step-up (RFC 9470 section 3).
fn step_up_header(s: StepUpRequired) -> String {
    format!(
        "Bearer error=\"insufficient_user_authentication\", error_description=\"{}\", max_age={}",
        header_text(s.reason.message()),
        s.max_age_secs
    )
}

/// RFC 6750 `error_description` text: ASCII only (accents dropped), quotes and backslashes escaped.
fn header_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let c = match c {
            'á' | 'à' | 'ä' => 'a',
            'é' | 'è' | 'ë' => 'e',
            'í' | 'ì' | 'ï' => 'i',
            'ó' | 'ò' | 'ö' => 'o',
            'ú' | 'ù' | 'ü' => 'u',
            'Á' => 'A',
            'É' => 'E',
            'Í' => 'I',
            'Ó' => 'O',
            'Ú' | 'Ü' => 'U',
            'ñ' => 'n',
            'Ñ' => 'N',
            c => c,
        };
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c);
        }
    }
    out
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (body, challenge) = match self.challenge {
            Challenge::None => (json!({ "detail": self.detail }), None),
            Challenge::Bearer => (
                json!({ "detail": self.detail }),
                Some(HeaderValue::from_static("Bearer")),
            ),
            Challenge::CertificateKey(k) => {
                (json!({ "detail": self.detail, "code": k.code() }), None)
            }
            Challenge::StepUp(s) => (
                json!({ "detail": self.detail, "code": s.reason.code() }),
                HeaderValue::from_str(&step_up_header(s)).ok(),
            ),
        };
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(challenge) = challenge {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        resp
    }
}

/// How each endpoint group maps domain errors (1.x wasn't uniform: in signing anything but auth was 500).
#[derive(Debug, Clone, Copy)]
pub enum Mapping {
    /// `/api/sign*`, `/api/signatures`, `/api/validate`: 401, 403 or 500.
    Signing,
    /// `/api/certificate-details`: additionally, invalid params → 400.
    Certificate,
    /// `/api/admin/*`: 401, 403, 404, 409, 422 or 500.
    Admin,
    /// `/api/admin/keys/{id}/logos*` (2.x): like Admin, but invalid input → 400.
    Logos,
    /// `/api/sign-sessions*` (2.x): like Admin, plus 503 when Redis or the network is unavailable.
    Sessions,
}

pub fn map(e: DomainError, mapping: Mapping) -> ApiError {
    let status = match (&e, mapping) {
        (DomainError::Unauthenticated(_), _) => StatusCode::UNAUTHORIZED,
        (DomainError::Forbidden(_), _) => StatusCode::FORBIDDEN,
        (DomainError::InvalidParams(_), Mapping::Certificate) => StatusCode::BAD_REQUEST,
        (DomainError::InvalidParams(_), Mapping::Admin) => StatusCode::UNPROCESSABLE_ENTITY,
        (DomainError::NotFound(_), Mapping::Admin) => StatusCode::NOT_FOUND,
        (DomainError::Conflict(_), Mapping::Admin) => StatusCode::CONFLICT,
        (DomainError::InvalidParams(_), Mapping::Logos) => StatusCode::BAD_REQUEST,
        (DomainError::NotFound(_), Mapping::Logos) => StatusCode::NOT_FOUND,
        (DomainError::Conflict(_), Mapping::Logos) => StatusCode::CONFLICT,
        (DomainError::InvalidParams(_), Mapping::Sessions) => StatusCode::UNPROCESSABLE_ENTITY,
        (DomainError::NotFound(_), Mapping::Sessions) => StatusCode::NOT_FOUND,
        (DomainError::Conflict(_), Mapping::Sessions) => StatusCode::CONFLICT,
        (DomainError::UnsupportedDocument(_), Mapping::Sessions) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        (DomainError::Unavailable(_), Mapping::Sessions) => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    if status == StatusCode::INTERNAL_SERVER_ERROR {
        tracing::warn!("{e}");
    }
    ApiError::new(status, e.to_string())
}

/// Signing errors: a step-up gets its challenge, everything else maps like [`Mapping::Signing`].
pub fn map_sign(e: SignError) -> ApiError {
    match e {
        SignError::StepUp(s) => ApiError::step_up(s),
        SignError::Key(k) => certificate_key(k),
        SignError::Domain(e) => map(e, Mapping::Signing),
    }
}

/// Test signatures: like [`Mapping::Admin`]. Asking for the key is not an attempt, so it isn't audited.
pub fn map_test_sign(e: SignError) -> ApiError {
    match e {
        SignError::Key(k) => {
            if k == KeyRefusal::Required {
                crate::audit_trail::recorded();
            }
            certificate_key(k)
        }
        e => map(e.into(), Mapping::Admin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_domain::StepUpReason;

    #[test]
    fn header_text_is_ascii_and_escaped() {
        assert_eq!(header_text("sesión \"ñ\" a\\b"), "sesion \\\"n\\\" a\\\\b");
    }

    #[test]
    fn step_up_challenge() {
        let s = StepUpRequired {
            reason: StepUpReason::ReauthRequired,
            max_age_secs: 600,
        };
        let resp = ApiError::step_up(s).into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap(),
            "Bearer error=\"insufficient_user_authentication\", error_description=\"El inicio de sesion es antiguo: vuelva a iniciar sesion para firmar\", max_age=600"
        );
    }
}
