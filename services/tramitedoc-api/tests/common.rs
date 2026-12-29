//! Test server: real use cases with in-memory repos, fake admins (capture tokens) and a local HTTP server for test PDFs/PFX.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use api_application::ServerUseCases;
use api_application::memory::{
    MemoryAudit, MemoryCertificates, MemoryDocTypeStamps, MemoryKeys, MemoryLogos, MemoryProfiles,
    MemorySamples, MemorySessions, MemorySgdStatus, MemorySgdTemplates, MemoryTenantLogos,
    MemoryTenantUsers, MemoryTenants, MemoryTypeTests, StaticConverter, StaticSigners,
};
use api_domain::{Admin, AdminAuthenticator, SignerIdentity};
use td_domain::model::{MachineInfo, TrustedIssuers};
use td_domain::ports::{BoxFuture, MachineInfoProvider, TrustList};
use td_domain::{DomainError, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tramitedoc_api::{ApiDeps, Settings};

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Tokens from `contracts/rest/session.json` (the capture's `_fake_jwt`).
pub struct FakeAdmins;

impl AdminAuthenticator for FakeAdmins {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Admin>> {
        Box::pin(async move {
            match token {
                "admin-token" => Ok(Admin {
                    subject: "admin-1".into(),
                    name: "Admin Uno".into(),
                    email: "admin@gra.pe".into(),
                }),
                "user-token" => Err(DomainError::forbidden("Se requiere rol admin")),
                "expired-token" => Err(DomainError::unauthenticated("Token expirado")),
                _ => Err(DomainError::unauthenticated(
                    "Token inválido: Not enough segments",
                )),
            }
        })
    }
}

pub struct NoTsl;

impl TrustList for NoTsl {
    fn trusted_issuers(&self) -> BoxFuture<'_, Arc<TrustedIssuers>> {
        Box::pin(async { Arc::new(TrustedIssuers::default()) })
    }
}

/// Fixed identity from the capture (goes into the PAdES "Ubicación").
pub struct CaptureMachine;

impl MachineInfoProvider for CaptureMachine {
    fn machine_info(&self) -> MachineInfo {
        MachineInfo {
            hostname: "td-capture".into(),
            username: "tester".into(),
            ip_address: "10.0.0.10".into(),
            ..Default::default()
        }
    }
}

/// Served directory: the test PDFs (`*.pdf`), `fir.pfx` and `signed/` (saved outputs).
pub struct Www {
    pub dir: tempfile::TempDir,
    pub base: String,
}

impl Www {
    pub fn signed(&self) -> PathBuf {
        self.dir.path().join("signed")
    }
}

pub async fn serve_www() -> Www {
    let dir = tempfile::tempdir().unwrap();
    let root = repo_root();
    std::fs::create_dir_all(dir.path().join("signed")).unwrap();
    for e in std::fs::read_dir(root.join("test/pdf")).unwrap().flatten() {
        std::fs::copy(e.path(), dir.path().join(e.file_name())).unwrap();
    }
    std::fs::copy(root.join("test/pki/fir.p12"), dir.path().join("fir.pfx")).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = dir.path().to_path_buf();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                continue;
            };
            let served = served.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .trim_start_matches('/');
                let file = (!path.contains(".."))
                    .then(|| served.join(path))
                    .filter(|p| p.is_file());
                // Same text as Python's `http.server`.
                let (head, body) = match file {
                    Some(p) => ("200 OK", std::fs::read(p).unwrap()),
                    None => ("404 File not found", b"not found".to_vec()),
                };
                let resp = format!(
                    "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });
    Www { dir, base }
}

/// Built-in defaults (no files or environment) with the capture's signing options.
pub fn test_config() -> Settings {
    let mut cfg = Settings::default();
    cfg.signing.tsa_url = String::new();
    cfg.signing.logo_url = String::new();
    cfg.signing.assets_path = repo_root().join("target/sin-assets");
    cfg.signing.ltv = false;
    cfg
}

/// Master key of the test vault (32 bytes 0..31).
pub const TEST_MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Signer users: `signer-juan` owns `fir.p12` (DNI 12345678); all have fresh 2FA except the `sin-*`/`viejo` ones.
pub fn test_signers() -> StaticSigners {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    let user = |sub: &str, name: &str, dni: &str| SignerIdentity {
        subject: sub.into(),
        name: name.into(),
        email: format!("{sub}@gra.test"),
        dni: dni.into(),
        mfa: true,
        auth_time: Some(now),
        tenant_id: None,
    };
    let no_2fa = SignerIdentity {
        mfa: false,
        ..user("u-juan", "Juan Prueba", "12345678")
    };
    let old = SignerIdentity {
        auth_time: Some(now - 86_400_000_000),
        ..user("u-juan", "Juan Prueba", "12345678")
    };
    let no_auth_time = SignerIdentity {
        auth_time: None,
        ..user("u-juan", "Juan Prueba", "12345678")
    };
    StaticSigners {
        users: [
            ("signer-juan", user("u-juan", "Juan Prueba", "12345678")),
            ("signer-otro", user("u-otro", "Otra Persona", "87654321")),
            ("signer-sin-dni", user("u-sin-dni", "Sin DNI", "")),
            ("signer-sin-2fa", no_2fa),
            ("signer-viejo", old),
            ("signer-sin-auth-time", no_auth_time),
        ]
        .into_iter()
        .map(|(t, u)| (t.to_string(), u))
        .collect(),
        issuers: Default::default(),
    }
}

/// Use cases matching the capture (1.x 1.1.8 on macOS).
pub fn test_server(keys: Arc<MemoryKeys>) -> ServerUseCases {
    let pem = std::fs::read(repo_root().join("test/pki/root-ca.pem")).unwrap();
    let deps = ApiDeps {
        audit: Arc::new(MemoryAudit::new(keys.clone())),
        keys,
        tenants: Arc::new(MemoryTenants::default()),
        profiles: Arc::new(MemoryProfiles::default()),
        logos: Arc::new(MemoryLogos::default()),
        tenant_logos: Arc::new(MemoryTenantLogos::default()),
        samples: Arc::new(MemorySamples::default()),
        sgd: Arc::new(MemorySgdStatus::default()),
        sgd_templates: Arc::new(MemorySgdTemplates::default()),
        stamps: Arc::new(MemoryDocTypeStamps::default()),
        tenant_users: Arc::new(MemoryTenantUsers::default()),
        type_tests: Arc::new(MemoryTypeTests::default()),
        converter: Arc::new(StaticConverter {
            pdf: std::fs::read(repo_root().join("test/pdf/a4-3p.pdf")).unwrap(),
            ..Default::default()
        }),
        admins: Arc::new(FakeAdmins),
        signers: Arc::new(test_signers()),
        sessions: Arc::new(MemorySessions::default()),
        certificates: Arc::new(MemoryCertificates::default()),
        vault: Arc::new(api_vault::Vault::from_base64(TEST_MASTER_KEY).unwrap()),
        downloader: Arc::new(td_net::HttpDownloader::new().unwrap()),
        trust: Arc::new(NoTsl),
        revocation: None,
        machine: Arc::new(CaptureMachine),
        clock: Arc::new(td_os::SystemClock),
        extra_anchors: td_pades::validate::certificates_from(&pem)
            .into_iter()
            .map(td_domain::model::CertificateDer)
            .collect(),
    };
    let mut server = tramitedoc_api::use_cases(&test_config(), deps, "1.1.8");
    server.signing.config.os_name = "macOS".into();
    server
}

/// Starts the app (REST + gRPC) on a free port.
pub async fn spawn(server: ServerUseCases) -> String {
    spawn_with_cors(server, &[]).await
}

/// Like [`spawn`], allowing `origins` by CORS.
pub async fn spawn_with_cors(server: ServerUseCases, origins: &[String]) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = tramitedoc_api::app(server, origins).await;
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    format!("http://{addr}")
}
