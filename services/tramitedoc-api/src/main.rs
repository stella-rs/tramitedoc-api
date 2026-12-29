//! `tramitedoc-api`: signing server binary (see `cli::USAGE`).

mod cli;

use std::process::ExitCode;
use std::sync::Arc;

use api_application::ServerUseCases;
use api_application::memory::{DisabledConverter, DisabledSessions};
use api_domain::{ApiKeyRepository, DomainError, PdfConverter, SignSessionStore};
use api_gotenberg::Gotenberg;
use api_postgres::Postgres;
use api_zitadel::{ZitadelConfig, ZitadelVerifier};
use cli::{Command, USAGE};
use td_os::{SystemClock, SystemMachineInfo};
use tramitedoc_api::{ApiDeps, Settings, VERSION, app, load_anchors, telemetry, use_cases};

async fn connect(settings: &Settings) -> Result<Postgres, String> {
    if settings.database.url.is_empty() {
        return Err("database.url (DATABASE_URL) es requerido".into());
    }
    Postgres::connect(&settings.database.url)
        .await
        .map_err(|e| e.to_string())
}

/// Redis for DNIe sign sessions; without `redis.url` they answer "disabled".
async fn sessions(settings: &Settings) -> Result<Arc<dyn SignSessionStore>, String> {
    if settings.redis.url.is_empty() {
        tracing::warn!(
            "redis.url (REDIS_URL) no configurado: la firma con DNIe (sign-sessions) queda deshabilitada"
        );
        return Ok(Arc::new(DisabledSessions));
    }
    let redis = api_redis::Redis::connect(&settings.redis.url)
        .await
        .map_err(|e| format!("No se pudo conectar a Redis: {e}"))?;
    Ok(Arc::new(redis))
}

/// Gotenberg for the test signatures of the templates; without `converter.url` they answer 503.
fn converter(settings: &Settings) -> Result<Arc<dyn PdfConverter>, String> {
    let c = &settings.converter;
    if c.url.trim().is_empty() {
        return Ok(Arc::new(DisabledConverter));
    }
    let timeout = std::time::Duration::from_secs(c.timeout_secs);
    Ok(Arc::new(
        Gotenberg::new(&c.url, timeout).map_err(|e| e.to_string())?,
    ))
}

fn server_use_cases(
    settings: &Settings,
    db: Postgres,
    sessions: Arc<dyn SignSessionStore>,
) -> Result<ServerUseCases, String> {
    let db = Arc::new(db);
    let e = |e: DomainError| e.to_string();
    let z = &settings.zitadel;
    let zitadel = Arc::new(
        ZitadelVerifier::new(ZitadelConfig {
            issuer: z.issuer.clone(),
            client_id: z.client_id.clone(),
            project_id: z.project_id.clone(),
            signer_audiences: z.signer_audiences.clone(),
            dni_claim: z.dni_claim.clone(),
        })
        .map_err(e)?,
    );
    let vault: Arc<dyn api_domain::SecretBox> = if settings.certificates.master_key.is_empty() {
        Arc::new(api_vault::NoVault)
    } else {
        Arc::new(api_vault::Vault::from_base64(&settings.certificates.master_key).map_err(e)?)
    };
    let deps = ApiDeps {
        keys: db.clone(),
        tenants: db.clone(),
        audit: db.clone(),
        certificates: db.clone(),
        vault,
        logos: db.clone(),
        tenant_logos: db.clone(),
        samples: db.clone(),
        sgd: db.clone(),
        sgd_templates: db.clone(),
        stamps: db.clone(),
        tenant_users: db.clone(),
        type_tests: db.clone(),
        converter: converter(settings)?,
        profiles: db,
        admins: zitadel.clone(),
        signers: zitadel,
        sessions,
        downloader: Arc::new(td_net::HttpDownloader::new().map_err(e)?),
        trust: Arc::new(td_net::tsl::TslClient::new(settings.signing.tsl_url.clone()).map_err(e)?),
        revocation: if settings.signing.validation_online {
            Some(Arc::new(
                td_net::revocation::HttpRevocation::new().map_err(e)?,
            ))
        } else {
            None
        },
        machine: Arc::new(SystemMachineInfo {
            agent_version: VERSION.into(),
            websocket_port: 0,
        }),
        clock: Arc::new(SystemClock),
        extra_anchors: load_anchors(&settings.signing.trust_anchors),
    };
    Ok(use_cases(settings, deps, VERSION))
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("Señal de apagado recibida");
}

async fn list_keys(db: &Postgres) -> Result<(), String> {
    let keys = db.list().await.map_err(|e| e.to_string())?;
    if keys.is_empty() {
        println!("No hay API keys registradas.");
        return Ok(());
    }
    println!("\n{:<38} {:<25} {:<8} Último uso", "ID", "Nombre", "Activa");
    println!("{}", "-".repeat(90));
    for k in keys {
        let last = k
            .last_used_at
            .and_then(|us| jiff::Timestamp::from_microsecond(us).ok())
            .map_or("nunca".into(), |t| t.strftime("%Y-%m-%d %H:%M").to_string());
        let active = if k.is_active { "sí" } else { "no" };
        println!("{:<38} {:<25} {active:<8} {last}", k.id, k.name);
    }
    println!();
    Ok(())
}

async fn serve(settings: &Settings, db: Postgres) -> Result<(), String> {
    if settings.database.auto_migrate {
        tracing::info!("Aplicando el esquema de la base de datos");
        db.migrate().await.map_err(|e| e.to_string())?;
    }
    if settings.certificates.master_key.is_empty() {
        tracing::warn!(
            "CERT_MASTER_KEY no configurado: los certificados en servidor quedan deshabilitados"
        );
    }
    if settings.converter.url.trim().is_empty() {
        tracing::warn!(
            "converter.url (APP__CONVERTER__URL) no configurado: las plantillas no se pueden probar con firma"
        );
    }
    if settings.zitadel.project_id.is_empty() {
        tracing::warn!(
            "zitadel.project_id (ZITADEL_PROJECT_ID) no configurado: la administración queda cerrada"
        );
    }
    let listen = settings.listen()?;
    let server = server_use_cases(settings, db.clone(), sessions(settings).await?)?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("No se pudo escuchar en {listen}: {e}"))?;
    tracing::info!(version = VERSION, %listen, "Tramitedoc API iniciada (REST + gRPC)");
    let app = app(server, &settings.server.cors_origins).await;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await
    .map_err(|e| e.to_string())?;
    db.close().await;
    tracing::info!("Servidor detenido");
    Ok(())
}

async fn run(cmd: Command, settings: Settings) -> Result<(), String> {
    let db = connect(&settings).await?;
    match cmd {
        Command::Serve => serve(&settings, db).await?,
        Command::Migrate => {
            db.migrate().await.map_err(|e| e.to_string())?;
            println!("Migraciones completadas.");
        }
        Command::ListKeys => list_keys(&db).await?,
        Command::CreateKey {
            name,
            check_domains,
            require_signer,
            expires_at,
            tenant,
        } => {
            let expires_at = match expires_at {
                None => None,
                Some(s) => Some(
                    api_http::format::parse_iso(&s)
                        .ok_or_else(|| format!("--expires-at debe ser ISO 8601: {s}"))?,
                ),
            };
            let server = server_use_cases(&settings, db, Arc::new(DisabledSessions))?;
            let (raw, _) = server
                .create_key(
                    &name,
                    check_domains,
                    require_signer,
                    expires_at,
                    tenant.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;
            println!("\nAPI Key creada para '{name}':\n  {raw}");
            println!("\nGuarda esta clave en un lugar seguro, no podrás verla de nuevo.\n");
        }
        Command::Version | Command::Help => {
            unreachable!("handled before loading the configuration")
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match cli::parse(&args) {
        Ok(Command::Version) => {
            println!("tramitedoc-api {VERSION}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let _ = dotenvy::dotenv();
    let settings = match Settings::load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error de configuración: {e}");
            return ExitCode::FAILURE;
        }
    };
    telemetry::init(&settings.log);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime de tokio");
    match rt.block_on(run(cmd, settings)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "tramitedoc-api terminó con error");
            ExitCode::FAILURE
        }
    }
}
