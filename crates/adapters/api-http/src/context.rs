//! Who is behind a request: the `X-Signer-Token` user and the client IP (first `X-Forwarded-For`, `X-Real-IP` or the peer).

use std::convert::Infallible;
use std::net::SocketAddr;

use api_application::SignContext;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::error::{Mapping, map};
use crate::{Api, ApiResult};

pub const SIGNER_HEADER: &str = "x-signer-token";

/// Raw signer token and client IP; verified later, after the API key (same order as every endpoint).
pub(crate) struct Caller {
    pub signer_token: Option<String>,
    pub client_ip: Option<String>,
}

fn header(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let forwarded = header(parts, "x-forwarded-for")
            .and_then(|v| v.split(',').next().map(|s| s.trim().to_string()));
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string());
        Ok(Self {
            signer_token: header(parts, SIGNER_HEADER),
            client_ip: forwarded.or_else(|| header(parts, "x-real-ip")).or(peer),
        })
    }
}

impl Caller {
    /// Verifies the signer for `key` (required when the key has `require_signer`).
    pub(crate) async fn context(
        &self,
        api: &Api,
        key: &api_domain::ApiKey,
    ) -> ApiResult<SignContext> {
        let signer = api
            .server
            .authenticate_signer(key, self.signer_token.as_deref())
            .await
            .map_err(|e| map(e, Mapping::Signing))?;
        crate::audit_trail::signer(signer.as_ref());
        Ok(SignContext {
            signer,
            client_ip: self.client_ip.clone(),
            certificate_key: None,
        })
    }
}
