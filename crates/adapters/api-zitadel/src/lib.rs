//! Server-mode admins via Zitadel JWT (1.x `auth.py`): OIDC discovery, 1 h JWKS cache, `admin` role; closed without a project id (1.x fix).

use std::time::{Duration, Instant};

use api_domain::BoxFuture;
use api_domain::{Admin, AdminAuthenticator};
use api_domain::{DomainError, Result};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::{error, info};

const USER_AGENT: &str = concat!("tramitedoc-api/", env!("CARGO_PKG_VERSION"));

const JWKS_TTL: Duration = Duration::from_secs(3600);
/// JWKS reload for an unknown `kid`: at most once per minute.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
const ALGORITHMS: [Algorithm; 4] = [
    Algorithm::RS256,
    Algorithm::ES256,
    Algorithm::RS384,
    Algorithm::ES384,
];

#[derive(Debug, Clone, Default)]
pub struct ZitadelConfig {
    pub issuer: String,
    /// Expected `aud`; empty = not checked (like 1.x).
    pub client_id: String,
    pub project_id: String,
}

#[derive(Default)]
struct Cache {
    jwks_uri: Option<String>,
    keys: Option<(JwkSet, Instant)>,
}

pub struct ZitadelVerifier {
    cfg: ZitadelConfig,
    client: reqwest::Client,
    cache: Mutex<Cache>,
}

/// Same texts as PyJWT, which 1.x returned in `detail`.
fn pyjwt_message(kind: &ErrorKind) -> String {
    match kind {
        ErrorKind::InvalidSignature => "Signature verification failed".into(),
        ErrorKind::InvalidIssuer => "Invalid issuer".into(),
        ErrorKind::InvalidAudience => "Audience doesn't match".into(),
        ErrorKind::ImmatureSignature => "The token is not yet valid (nbf)".into(),
        ErrorKind::InvalidAlgorithm => "The specified alg value is not allowed".into(),
        ErrorKind::MissingRequiredClaim(c) => format!("Token is missing the \"{c}\" claim"),
        ErrorKind::InvalidToken
        | ErrorKind::Base64(_)
        | ErrorKind::Json(_)
        | ErrorKind::Utf8(_) => "Not enough segments".into(),
        other => format!("{other:?}"),
    }
}

fn invalid(kind: &ErrorKind) -> DomainError {
    match kind {
        ErrorKind::ExpiredSignature => DomainError::unauthenticated("Token expirado"),
        k => DomainError::unauthenticated(format!("Token inválido: {}", pyjwt_message(k))),
    }
}

/// Internal error (network, JWKS): generic message, details only in the log.
fn not_authorized(context: &str, e: impl std::fmt::Display) -> DomainError {
    error!("Error validando token Zitadel ({context}): {e}");
    DomainError::unauthenticated("No autorizado")
}

impl ZitadelVerifier {
    pub fn new(cfg: ZitadelConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| DomainError::internal(format!("cliente HTTP: {e}")))?;
        Ok(Self {
            cfg,
            client,
            cache: Mutex::default(),
        })
    }

    async fn get_json(&self, url: &str) -> std::result::Result<Value, String> {
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {} en {url}", resp.status().as_u16()));
        }
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// Key for `kid` (or the only one when the token has no `kid`).
    async fn key_for(&self, kid: Option<&str>) -> Result<DecodingKey> {
        let mut cache = self.cache.lock().await;
        if cache.jwks_uri.is_none() {
            let url = format!(
                "{}/.well-known/openid-configuration",
                self.cfg.issuer.trim_end_matches('/')
            );
            info!("Fetching OIDC config desde {url}");
            let conf = self
                .get_json(&url)
                .await
                .map_err(|e| not_authorized("OIDC", e))?;
            let uri = conf["jwks_uri"]
                .as_str()
                .ok_or_else(|| not_authorized("OIDC", "sin jwks_uri"))?;
            cache.jwks_uri = Some(uri.to_string());
        }
        let find = |set: &JwkSet| match kid {
            Some(k) => set.find(k).cloned(),
            None if set.keys.len() == 1 => set.keys.first().cloned(),
            None => None,
        };
        let fresh = cache
            .keys
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() < JWKS_TTL);
        let cached = cache
            .keys
            .as_ref()
            .filter(|_| fresh)
            .and_then(|(s, _)| find(s));
        let jwk = match cached {
            Some(jwk) => jwk,
            None => {
                let recent = cache
                    .keys
                    .as_ref()
                    .is_some_and(|(_, at)| at.elapsed() < JWKS_MIN_REFRESH);
                if recent {
                    return Err(not_authorized("JWKS", "kid desconocido"));
                }
                let uri = cache.jwks_uri.clone().unwrap_or_default();
                let set: JwkSet = serde_json::from_value(
                    self.get_json(&uri)
                        .await
                        .map_err(|e| not_authorized("JWKS", e))?,
                )
                .map_err(|e| not_authorized("JWKS", e))?;
                let jwk = find(&set);
                cache.keys = Some((set, Instant::now()));
                jwk.ok_or_else(|| not_authorized("JWKS", "kid desconocido"))?
            }
        };
        DecodingKey::from_jwk(&jwk).map_err(|e| not_authorized("JWK", e))
    }

    async fn verify(&self, token: &str) -> Result<Admin> {
        if self.cfg.issuer.is_empty() {
            return Err(DomainError::internal("ZITADEL_ISSUER no configurado"));
        }
        if self.cfg.project_id.is_empty() {
            return Err(DomainError::internal(
                "ZITADEL_PROJECT_ID no configurado: la administración está deshabilitada",
            ));
        }
        let header = decode_header(token).map_err(|e| invalid(e.kind()))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(invalid(&ErrorKind::InvalidAlgorithm));
        }
        let key = self.key_for(header.kid.as_deref()).await?;

        // jsonwebtoken requires every algorithm to match the key family; a mismatched JWKS key fails verification.
        let mut v = Validation::new(header.alg);
        v.algorithms = ALGORITHMS
            .into_iter()
            .filter(|a| a.family() == header.alg.family())
            .collect();
        v.leeway = 0;
        v.set_issuer(&[&self.cfg.issuer]);
        if self.cfg.client_id.is_empty() {
            v.validate_aud = false;
        } else {
            v.set_audience(&[&self.cfg.client_id]);
        }
        let claims = decode::<Value>(token, &key, &v)
            .map_err(|e| invalid(e.kind()))?
            .claims;

        let role_claim = format!("urn:zitadel:iam:org:project:{}:roles", self.cfg.project_id);
        if claims[&role_claim].get("admin").is_none() {
            return Err(DomainError::forbidden("Se requiere rol admin"));
        }
        Ok(Admin {
            subject: claims["sub"].as_str().unwrap_or_default().to_string(),
        })
    }
}

impl AdminAuthenticator for ZitadelVerifier {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Admin>> {
        Box::pin(self.verify(token))
    }
}
