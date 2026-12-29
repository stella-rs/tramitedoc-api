//! CORS for browser clients (the admin console): only the configured origins; nothing is added when the list is empty.

use axum::http::{HeaderName, HeaderValue, Method, header};
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Headers a browser may read from responses (request id, download name and the signing `x-*` headers).
pub const EXPOSED: [&str; 4] = [
    "x-request-id",
    "content-disposition",
    "x-filename",
    "x-pages-stamped",
];

/// `None` when no valid origin is configured; `*` allows any origin (no credentials are used).
pub fn cors(origins: &[String]) -> Option<CorsLayer> {
    let origins: Vec<&str> = origins
        .iter()
        .map(|o| o.trim().trim_end_matches('/'))
        .filter(|o| !o.is_empty())
        .collect();
    if origins.is_empty() {
        return None;
    }
    let allow = if origins.contains(&"*") {
        AllowOrigin::any()
    } else {
        let list: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| match HeaderValue::from_str(o) {
                Ok(v) => Some(v),
                Err(_) => {
                    tracing::warn!(origin = %o, "Origen CORS inválido, se ignora");
                    None
                }
            })
            .collect();
        if list.is_empty() {
            return None;
        }
        AllowOrigin::list(list)
    };
    Some(
        CorsLayer::new()
            .allow_origin(allow)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                HeaderName::from_static(api_http::SIGNER_HEADER),
            ])
            .expose_headers(EXPOSED.map(HeaderName::from_static)),
    )
}

pub fn layer<S>(router: axum::Router<S>, origins: &[String]) -> axum::Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    match cors(origins) {
        Some(c) => router.layer(c),
        None => router,
    }
}
