//! Layered config: defaults < default.toml < {APP_ENV}.toml < local.toml < 1.x env < TRAMITEDOC__* < APP__*.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use config::{Config, ConfigError, Environment, File, Map, Source, Value, ValueKind};
use serde::Deserialize;

pub const DEFAULT_TSL_URL: &str = "http://iofe.indecopi.gob.pe/TSL/tsl-pe.xml";

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub server: Server,
    pub log: Log,
    pub database: Database,
    pub redis: Redis,
    pub certificates: Certificates,
    pub zitadel: Zitadel,
    pub signing: Signing,
    pub converter: Converter,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    /// Browser origins allowed by CORS (e.g. the admin console); empty = no CORS headers, `*` = any.
    pub cors_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Log {
    /// tracing filter: `info`, `debug`, or directives such as `info,api_http=debug`.
    pub level: String,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line (zerolog-like), for production and log collectors.
    Json,
    /// Human-readable lines, for development.
    Pretty,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Database {
    /// Required to serve; `postgres://user:pass@host:5432/db`.
    pub url: String,
    /// Apply the SQL schema files on startup.
    pub auto_migrate: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Redis {
    /// `redis://host:6379/0`; empty = DNIe sign sessions disabled.
    pub url: String,
    /// Lifetime of a pending DNIe sign session.
    pub session_ttl_secs: u64,
}

#[derive(Clone, Deserialize)]
pub struct Certificates {
    /// 32 bytes in base64 that seal the server certificates; empty = feature off. Env only (CERT_MASTER_KEY).
    pub master_key: String,
    /// Signing with a server certificate needs a second-factor login at most this old.
    pub max_auth_age_secs: u64,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates")
            .field(
                "master_key",
                &if self.master_key.is_empty() {
                    ""
                } else {
                    "***"
                },
            )
            .field("max_auth_age_secs", &self.max_auth_age_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Zitadel {
    pub issuer: String,
    pub client_id: String,
    /// Required for administration: without it /api/admin/* and AdminService stay closed.
    pub project_id: String,
    /// `aud` accepted in `X-Signer-Token` (system client ids or project ids); empty = `project_id`.
    pub signer_audiences: Vec<String>,
    /// User metadata key (or claim) with the signer's DNI.
    pub dni_claim: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Converter {
    /// Gotenberg base URL (DOCX → PDF); empty = templates can't be test-signed.
    pub url: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Signing {
    /// INDECOPI Trust Service List (trust roots).
    pub tsl_url: String,
    /// Default stamp logo when the request brings none.
    pub logo_url: String,
    /// Signature `/ContactInfo`; empty = omitted.
    pub contact_email: String,
    /// RFC 3161 timestamp authority (empty = PAdES-B-B).
    pub tsa_url: String,
    /// Installed `logo.png` / `logo-vb.png`.
    pub assets_path: PathBuf,
    /// Extra PEM/DER trust roots.
    pub trust_anchors: Vec<String>,
    /// PAdES-B-LT when there is a timestamp.
    pub ltv: bool,
    /// Online OCSP/CRL/AIA when validating.
    pub validation_online: bool,
}

impl Settings {
    pub fn listen(&self) -> Result<SocketAddr, String> {
        format!("{}:{}", self.server.host, self.server.port)
            .parse()
            .map_err(|_| format!("server.host inválido: {}", self.server.host))
    }

    /// Every layer, reading files from `APP_CONFIG_DIR` (default `./config`).
    pub fn load() -> Result<Self, ConfigError> {
        let dir = first_var(&["APP_CONFIG_DIR", "TRAMITEDOC_CONFIG_DIR"])
            .unwrap_or_else(|| "config".into());
        let env = first_var(&["APP_ENV", "TRAMITEDOC_ENV"]).unwrap_or_default();
        let mut builder = defaults(Config::builder())?
            .add_source(File::with_name(&format!("{dir}/default")).required(false));
        if !env.is_empty() {
            builder = builder.add_source(File::with_name(&format!("{dir}/{env}")).required(false));
        }
        builder
            .add_source(File::with_name(&format!("{dir}/local")).required(false))
            .add_source(LegacyEnv)
            .add_source(environment(LEGACY_PREFIX))
            .add_source(environment(PREFIX))
            .build()?
            .try_deserialize()
    }
}

/// `APP__SECTION__KEY`, e.g. `APP__SERVER__PORT=9000`.
pub const PREFIX: &str = "APP";
/// 2.0.0-beta.1 name, still accepted below `APP__`.
const LEGACY_PREFIX: &str = "TRAMITEDOC";

/// First non-empty variable among `names`.
fn first_var(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
}

/// `<PREFIX>__SECTION__KEY`; lists are comma-separated.
fn environment(prefix: &str) -> Environment {
    Environment::with_prefix(prefix)
        .prefix_separator("__")
        .separator("__")
        .list_separator(",")
        .with_list_parse_key("signing.trust_anchors")
        .with_list_parse_key("server.cors_origins")
        .with_list_parse_key("zitadel.signer_audiences")
        .try_parsing(true)
}

impl Default for Settings {
    /// Built-in defaults only (no files or environment): what tests start from.
    fn default() -> Self {
        defaults(Config::builder())
            .and_then(|b| b.build())
            .and_then(|c| c.try_deserialize())
            .expect("valores por defecto válidos")
    }
}

fn default_assets() -> String {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".config/tramitedoc/assets")
        .display()
        .to_string()
}

fn defaults(
    b: config::ConfigBuilder<config::builder::DefaultState>,
) -> Result<config::ConfigBuilder<config::builder::DefaultState>, ConfigError> {
    b.set_default("server.host", "0.0.0.0")?
        .set_default("server.port", 8000)?
        .set_default("server.cors_origins", Vec::<String>::new())?
        .set_default("log.level", "info")?
        .set_default("log.format", "json")?
        .set_default("database.url", "")?
        .set_default("database.auto_migrate", true)?
        .set_default("zitadel.issuer", "")?
        .set_default("zitadel.client_id", "")?
        .set_default("zitadel.project_id", "")?
        .set_default("zitadel.signer_audiences", Vec::<String>::new())?
        .set_default("zitadel.dni_claim", "dni")?
        .set_default("redis.url", "")?
        .set_default("redis.session_ttl_secs", 600)?
        .set_default("certificates.master_key", "")?
        .set_default("certificates.max_auth_age_secs", 3600)?
        .set_default("converter.url", "")?
        .set_default("converter.timeout_secs", 30)?
        .set_default("signing.tsl_url", DEFAULT_TSL_URL)?
        .set_default("signing.logo_url", "")?
        .set_default("signing.contact_email", "")?
        .set_default("signing.tsa_url", "")?
        .set_default("signing.assets_path", default_assets())?
        .set_default("signing.trust_anchors", Vec::<String>::new())?
        .set_default("signing.ltv", true)?
        .set_default("signing.validation_online", true)
}

/// 1.x variable names (Docker image, compose, production): DATABASE_URL, ZITADEL_*, TSL_URL, TRAMITEDOC_API_PORT, …
const LEGACY: &[(&str, &str)] = &[
    ("DATABASE_URL", "database.url"),
    ("TRAMITEDOC_AUTO_MIGRATE", "database.auto_migrate"),
    ("TRAMITEDOC_API_HOST", "server.host"),
    ("TRAMITEDOC_API_PORT", "server.port"),
    ("LOG_LEVEL", "log.level"),
    ("TRAMITEDOC_LOG_LEVEL", "log.level"),
    ("ZITADEL_ISSUER", "zitadel.issuer"),
    ("ZITADEL_CLIENT_ID", "zitadel.client_id"),
    ("ZITADEL_PROJECT_ID", "zitadel.project_id"),
    ("REDIS_URL", "redis.url"),
    ("CERT_MASTER_KEY", "certificates.master_key"),
    ("TSL_URL", "signing.tsl_url"),
    ("LOGO_URL", "signing.logo_url"),
    ("TSA_URL", "signing.tsa_url"),
    ("TRAMITEDOC_ASSETS_PATH", "signing.assets_path"),
    ("TRUST_ANCHORS", "signing.trust_anchors"),
    ("LTV", "signing.ltv"),
    ("VALIDATION_ONLINE", "signing.validation_online"),
];

const FLAGS: &[&str] = &[
    "database.auto_migrate",
    "signing.ltv",
    "signing.validation_online",
];

/// Reads the 1.x variables with their 1.x parsing (empty = unset, flags true only for 1/true/yes/on).
#[derive(Debug, Clone)]
struct LegacyEnv;

impl Source for LegacyEnv {
    fn clone_into_box(&self) -> Box<dyn Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(&self) -> Result<Map<String, Value>, ConfigError> {
        let origin = Some("1.x environment".to_string());
        let mut out = HashMap::new();
        for (var, key) in LEGACY {
            let Ok(raw) = std::env::var(var) else {
                continue;
            };
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let kind = if FLAGS.contains(key) {
                let on = matches!(
                    raw.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                );
                ValueKind::Boolean(on)
            } else if *key == "signing.trust_anchors" {
                let list = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::new(origin.as_ref(), s))
                    .collect();
                ValueKind::Array(list)
            } else {
                ValueKind::String(raw.to_string())
            };
            out.insert((*key).to_string(), Value::new(origin.as_ref(), kind));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_1x() {
        let s = Settings::default();
        assert_eq!(s.listen().unwrap().to_string(), "0.0.0.0:8000");
        assert_eq!(s.log.format, LogFormat::Json);
        assert_eq!(s.signing.tsl_url, DEFAULT_TSL_URL);
        assert!(s.database.auto_migrate && s.signing.ltv && s.signing.validation_online);
        assert!(s.signing.trust_anchors.is_empty());
        assert!(s.server.cors_origins.is_empty());
    }

    #[test]
    fn cors_origins_from_env_list() {
        let vars = HashMap::from([(
            "APP__SERVER__CORS_ORIGINS".to_string(),
            "https://console.test,http://localhost:5173".to_string(),
        )]);
        let s: Settings = defaults(Config::builder())
            .unwrap()
            .add_source(environment(PREFIX).source(Some(vars)))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(
            s.server.cors_origins,
            ["https://console.test", "http://localhost:5173"]
        );
    }

    #[test]
    fn app_prefix_wins_over_2_0_beta_prefix() {
        let vars = HashMap::from([
            ("APP__SERVER__PORT".to_string(), "9001".to_string()),
            ("TRAMITEDOC__SERVER__PORT".to_string(), "9000".to_string()),
            ("TRAMITEDOC__LOG__LEVEL".to_string(), "debug".to_string()),
        ]);
        let s: Settings = defaults(Config::builder())
            .unwrap()
            .add_source(environment(LEGACY_PREFIX).source(Some(vars.clone())))
            .add_source(environment(PREFIX).source(Some(vars)))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!((s.server.port, s.log.level.as_str()), (9001, "debug"));
    }
}
