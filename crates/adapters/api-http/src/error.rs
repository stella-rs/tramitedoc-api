//! Errors in FastAPI format: `{"detail": ...}`.

use api_domain::DomainError;
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub detail: Value,
    /// Adds `WWW-Authenticate: Bearer` (missing credential, like `HTTPBearer`).
    pub challenge: bool,
}

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Value::String(detail.into()),
            challenge: false,
        }
    }

    /// No `Authorization: Bearer <credential>` header.
    pub fn not_authenticated() -> Self {
        Self {
            challenge: true,
            ..Self::new(StatusCode::UNAUTHORIZED, "Not authenticated")
        }
    }

    /// Pydantic-style validation errors (list of objects).
    pub fn validation(errors: Vec<Value>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            detail: Value::Array(errors),
            challenge: false,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(json!({ "detail": self.detail }))).into_response();
        if self.challenge {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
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
