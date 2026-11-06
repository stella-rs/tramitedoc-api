//! `tramitedoc-api`: signing server binary (see `cli::USAGE`).

mod cli;

use std::process::ExitCode;
use std::sync::Arc;

use api_application::ServerUseCases;
use api_domain::{ApiKeyRepository, DomainError};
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

fn server_use_cases(settings: &Settings, db: Postgres) -> Result<ServerUseCases, String> {
    let db = Arc::new(db);
    let e = |e: DomainError| e.to_string();
    let z = &settings.zitadel;
    let deps = ApiDeps {
        keys: db.clone(),
        audit: db,
        // Stored in PostgreSQL in the next step.
        profiles: Arc::new(api_application::memory::MemoryProfiles::default()),
        admins: Arc::new(
            ZitadelVerifier::new(ZitadelConfig {
                issuer: z.issuer.clone(),
                client_id: z.client_id.clone(),
                project_id: z.project_id.clone(),
            })
            .map_err(e)?,
        ),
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
            .and_then(chrono::DateTime::from_timestamp_micros)
            .map_or("nunca".into(), |t| t.format("%Y-%m-%d %H:%M").to_string());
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
    if settings.zitadel.project_id.is_empty() {
        tracing::warn!(
            "zitadel.project_id (ZITADEL_PROJECT_ID) no configurado: la administración queda cerrada"
        );
    }
    let listen = settings.listen()?;
    let server = server_use_cases(settings, db.clone())?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("No se pudo escuchar en {listen}: {e}"))?;
    tracing::info!(version = VERSION, %listen, "Tramitedoc API iniciada (REST + gRPC)");
    axum::serve(listener, app(server).await)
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
            expires_at,
        } => {
            let expires_at = match expires_at {
                None => None,
                Some(s) => Some(
                    api_http::format::parse_iso(&s)
                        .ok_or_else(|| format!("--expires-at debe ser ISO 8601: {s}"))?,
                ),
            };
            let server = server_use_cases(&settings, db)?;
            let (raw, _) = server
                .create_key(&name, check_domains, expires_at)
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
