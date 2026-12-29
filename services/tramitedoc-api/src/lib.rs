//! Composition root: wires adapters into use cases; serves 1.x-compatible REST and gRPC on one port.

pub mod config;
pub mod cors;
pub mod telemetry;

use std::path::PathBuf;
use std::sync::Arc;

use api_application::ServerUseCases;
use api_domain::{
    AdminAuthenticator, ApiKeyRepository, AuditLog, DocTypeStampRepository, PdfConverter,
    SecretBox, ServerCertificateRepository, SgdStatusRepository, SgdTemplateRepository,
    SignSessionStore, SignerAuthenticator, SigningProfileRepository, SystemLogoRepository,
    TenantLogoRepository, TenantRepository, TenantSampleRepository, TenantUserRepository,
    TypeTestRepository,
};
use td_application::{
    CertificateUseCases, SigningConfig, SigningUseCases, Storage, ValidationUseCases,
};
use td_domain::model::CertificateDer;
use td_domain::ports::{
    Clock, Downloader, MachineInfoProvider, Pkcs12Opener, RevocationSource, TrustList,
};

pub use config::Settings;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ports replaceable in tests.
pub struct ApiDeps {
    pub keys: Arc<dyn ApiKeyRepository>,
    pub tenants: Arc<dyn TenantRepository>,
    pub audit: Arc<dyn AuditLog>,
    pub profiles: Arc<dyn SigningProfileRepository>,
    pub logos: Arc<dyn SystemLogoRepository>,
    pub tenant_logos: Arc<dyn TenantLogoRepository>,
    pub samples: Arc<dyn TenantSampleRepository>,
    pub sgd: Arc<dyn SgdStatusRepository>,
    pub sgd_templates: Arc<dyn SgdTemplateRepository>,
    pub stamps: Arc<dyn DocTypeStampRepository>,
    pub tenant_users: Arc<dyn TenantUserRepository>,
    pub type_tests: Arc<dyn TypeTestRepository>,
    pub converter: Arc<dyn PdfConverter>,
    pub admins: Arc<dyn AdminAuthenticator>,
    pub signers: Arc<dyn SignerAuthenticator>,
    pub sessions: Arc<dyn SignSessionStore>,
    pub certificates: Arc<dyn ServerCertificateRepository>,
    pub vault: Arc<dyn SecretBox>,
    pub downloader: Arc<dyn Downloader>,
    pub trust: Arc<dyn TrustList>,
    pub revocation: Option<Arc<dyn RevocationSource>>,
    pub machine: Arc<dyn MachineInfoProvider>,
    pub clock: Arc<dyn Clock>,
    pub extra_anchors: Vec<CertificateDer>,
}

/// "Windows" | "macOS" | "Linux" (for the PAdES audit "Ubicación").
pub fn os_name() -> &'static str {
    match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        _ => "Linux",
    }
}

/// PEM/DER certificates from `signing.trust_anchors`; unreadable ones are warned about.
pub fn load_anchors(paths: &[String]) -> Vec<CertificateDer> {
    paths
        .iter()
        .flat_map(|p| match std::fs::read(p) {
            Ok(bytes) => td_pades::validate::certificates_from(&bytes),
            Err(e) => {
                tracing::warn!(path = %p, error = %e, "No se pudo leer la raíz de confianza");
                Vec::new()
            }
        })
        .map(CertificateDer)
        .collect()
}

pub fn use_cases(settings: &Settings, deps: ApiDeps, agent_version: &str) -> ServerUseCases {
    let signing_cfg = &settings.signing;
    let validation = ValidationUseCases {
        files: Arc::new(td_os::LocalFileStore),
        downloader: deps.downloader.clone(),
        trust: deps.trust.clone(),
        extra_anchors: deps.extra_anchors,
        network: deps.revocation,
        clock: deps.clock.clone(),
        documents_path: PathBuf::new(),
    };
    let pkcs12: Arc<dyn Pkcs12Opener> = Arc::new(td_pkcs12::Pkcs12Files);
    let signing = SigningUseCases {
        files: Arc::new(td_os::LocalFileStore),
        downloader: deps.downloader.clone(),
        // No machine certificates: the server signs only with PKCS#12.
        certificates: CertificateUseCases::new(Vec::new(), deps.trust),
        pkcs12: pkcs12.clone(),
        timestampers: Arc::new(td_net::tsa::HttpTimestampers),
        machine: deps.machine,
        clock: deps.clock.clone(),
        config: SigningConfig {
            documents_path: PathBuf::new(),
            assets_dir: signing_cfg.assets_path.clone(),
            agent_version: agent_version.into(),
            os_name: os_name().into(),
            contact_info: signing_cfg.contact_email.clone(),
            default_logo_url: signing_cfg.logo_url.clone(),
            default_tsa_url: signing_cfg.tsa_url.clone(),
            storage: Storage::Memory,
        },
        ltv: signing_cfg.ltv.then(|| validation.clone()),
    };
    ServerUseCases {
        keys: deps.keys,
        tenants: deps.tenants,
        audit: deps.audit,
        profiles: deps.profiles,
        logos: deps.logos,
        tenant_logos: deps.tenant_logos,
        samples: deps.samples,
        sgd: deps.sgd,
        sgd_templates: deps.sgd_templates,
        stamps: deps.stamps,
        tenant_users: deps.tenant_users,
        type_tests: deps.type_tests,
        converter: deps.converter,
        admins: deps.admins,
        signers: deps.signers,
        sessions: deps.sessions,
        session_ttl_secs: settings.redis.session_ttl_secs,
        certificates: deps.certificates,
        vault: deps.vault,
        key_hasher: Arc::new(api_vault::Argon2Keys::default()),
        max_auth_age_secs: settings.certificates.max_auth_age_secs,
        signing,
        validation,
        downloader: deps.downloader,
        pkcs12,
        clock: deps.clock,
        random: Arc::new(td_os::OsRandom),
        test_ca: Arc::new(api_testca::TestCa),
    }
}

/// gRPC services mounted next to the REST API (`/{service}/{method}`).
pub const GRPC_SERVICES: [&str; 6] = [
    "tramitedoc.v1.SystemService",
    "tramitedoc.v1.SigningService",
    "tramitedoc.v1.DocumentService",
    "tramitedoc.v1.AdminService",
    "grpc.health.v1.Health",
    "grpc.reflection.v1.ServerReflection",
];

/// REST + gRPC mounted by service prefix (not `merge`) so other routes keep the REST JSON 404; CORS per config.
pub async fn app(server: ServerUseCases, cors_origins: &[String]) -> axum::Router {
    let grpc = api_grpc::api_routes(server.clone(), VERSION)
        .await
        .into_axum_router();
    let mut app = api_http::router(server, VERSION);
    for service in GRPC_SERVICES {
        app = app.route_service(
            &format!("/{service}/{{*method}}"),
            grpc.clone().into_service(),
        );
    }
    telemetry::layer(cors::layer(app, cors_origins))
}
