//! 2.x tables on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

use api_domain::*;
use api_postgres::Postgres;
use sqlx::Executor;
use tokio::sync::{Mutex, MutexGuard};

/// Every test wipes the same database: they take turns (cargo runs a file's tests in parallel).
static DATABASE: Mutex<()> = Mutex::const_new(());

async fn fresh() -> Option<(MutexGuard<'static, ()>, Postgres)> {
    let turn = DATABASE.lock().await;
    let Ok(url) = std::env::var("TD_TEST_DATABASE_URL") else {
        eprintln!("TD_TEST_DATABASE_URL no definida: se omiten las pruebas de PostgreSQL");
        return None;
    };
    let pg = Postgres::connect(&url).await.expect("conexión");
    pg.pool()
        .execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .unwrap();
    pg.migrate().await.unwrap();
    Some((turn, pg))
}

#[tokio::test]
async fn postgres_2x() {
    let Some((_turn, pg)) = fresh().await else {
        return;
    };
    let k = ApiKeyRepository::insert(
        &pg,
        NewApiKey {
            name: "SGD".into(),
            slug: "sgd2xslug000000001".into(),
            key_hash: "h".repeat(64),
            check_domains: false,
            require_signer: true,
            tenant_id: None,
            expires_at: None,
        },
    )
    .await
    .unwrap();
    assert!(k.require_signer);
    let off = ApiKeyUpdate {
        require_signer: Some(false),
        ..Default::default()
    };
    ApiKeyRepository::update(&pg, &k.id, &off).await.unwrap();
    assert!(
        !ApiKeyRepository::get(&pg, &k.id)
            .await
            .unwrap()
            .unwrap()
            .require_signer
    );

    let signer = SignerIdentity {
        subject: "u-1".into(),
        name: "Juan".into(),
        email: "j@gra.pe".into(),
        dni: "12345678".into(),
        mfa: true,
        auth_time: None,
        tenant_id: None,
    };
    pg.record(NewAuditEntry {
        api_key_id: Some(k.id.clone()),
        action: AuditAction::SignSession,
        pfx_domain: None,
        pdf_hash: None,
        pages_stamped: 1,
        success: true,
        error: None,
        details: AuditDetails {
            signer: Some(signer.clone()),
            cert_subject: Some("CN=JUAN".into()),
            cert_serial: Some("4097".into()),
            client_ip: Some("10.0.0.1".into()),
            session_id: Some("6f1c0000-0000-4000-a000-000000000001".into()),
        },
    })
    .await
    .unwrap();
    let row = &AuditLog::list(&pg, &AuditFilter::default(), 1, 0)
        .await
        .unwrap()[0];
    assert_eq!(row.action, "sign_session");
    assert_eq!(row.details.signer.as_ref().unwrap().dni, "12345678");
    assert_eq!(row.details.cert_serial.as_deref(), Some("4097"));

    let new = NewServerCertificate {
        name: "Firma de Juan".into(),
        subject: "CN=JUAN".into(),
        issuer: "CN=CA".into(),
        serial: "4097".into(),
        dni: "12345678".into(),
        not_before: 1_700_000_000_000_000,
        not_after: 2_000_000_000_000_000,
        allowed_subjects: vec!["u-2".into()],
        tenant_id: None,
        is_test: false,
        key_hash: None,
        sealed: vec![1, 2, 3],
    };
    let c = ServerCertificateRepository::insert(&pg, new.clone())
        .await
        .unwrap();
    let who = |sub: &str, dni: &str| SignerIdentity {
        subject: sub.into(),
        dni: dni.into(),
        ..Default::default()
    };
    assert!(c.is_active && c.usable_by(&who("u-x", "12345678")) && c.usable_by(&who("u-2", "")));
    let dup = ServerCertificateRepository::insert(&pg, new)
        .await
        .unwrap_err();
    assert!(matches!(dup, DomainError::Conflict(_)), "{dup}");
    assert_eq!(pg.sealed(&c.id).await.unwrap().unwrap(), vec![1, 2, 3]);
    // Its key: without one nothing is asked; attempts in parallel never get more than five.
    assert!(!c.has_key && pg.key_state(&c.id).await.unwrap().is_none());
    assert_eq!(pg.settle_key(&c.id, false, 0).await.unwrap(), Ok(()));
    let set_key = |hash: &str| ServerCertificateUpdate {
        key_hash: Some(hash.into()),
        ..Default::default()
    };
    let protected = ServerCertificateRepository::update(&pg, &c.id, &set_key("h1"))
        .await
        .unwrap()
        .unwrap();
    assert!(protected.has_key);
    let now = 1_800_000_000_000_000;
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (pg, id) = (pg.clone(), c.id.clone());
        attempts.spawn(async move { pg.settle_key(&id, false, now).await.unwrap() });
    }
    let results = attempts.join_all().await;
    let wrong =
        |r: &&std::result::Result<(), KeyRefusal>| matches!(r, Err(KeyRefusal::Wrong { .. }));
    assert_eq!(results.iter().filter(wrong).count(), 4, "{results:?}");
    let locked = Err(KeyRefusal::Locked { minutes: 15 });
    assert_eq!(pg.settle_key(&c.id, true, now).await.unwrap(), locked);
    ServerCertificateRepository::update(&pg, &c.id, &set_key("h2"))
        .await
        .unwrap();
    let state = pg.key_state(&c.id).await.unwrap().unwrap();
    assert!(state == CertificateKeyState::new("h2".into()));
    assert_eq!(pg.settle_key(&c.id, true, now).await.unwrap(), Ok(()));
    let update = ServerCertificateUpdate {
        is_active: Some(false),
        allowed_subjects: Some(vec![]),
        ..Default::default()
    };
    let c2 = ServerCertificateRepository::update(&pg, &c.id, &update)
        .await
        .unwrap()
        .unwrap();
    assert!(!c2.is_active && c2.allowed_subjects.is_empty() && c2.name == "Firma de Juan");
    ServerCertificateRepository::touch(&pg, &c.id)
        .await
        .unwrap();
    assert_eq!(
        ServerCertificateRepository::list(&pg).await.unwrap().len(),
        1
    );
    assert!(
        ServerCertificateRepository::delete(&pg, &c.id)
            .await
            .unwrap()
    );
    assert!(
        ServerCertificateRepository::get(&pg, &c.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn postgres_tenants() {
    let Some((_turn, pg)) = fresh().await else {
        return;
    };
    let t = TenantRepository::insert(
        &pg,
        NewTenant {
            slug: "entidadslug0000001".into(),
            name: "GORE Ayacucho".into(),
            issuer: "https://auth.gra.test".into(),
            audiences: vec!["sgd-client".into()],
            dni_claim: "dni".into(),
        },
    )
    .await
    .unwrap();
    assert!(t.is_active);
    assert_eq!(
        TenantRepository::find_by_slug(&pg, &t.slug).await.unwrap(),
        Some(t.clone())
    );
    let dup = TenantRepository::insert(
        &pg,
        NewTenant {
            slug: "entidadslug0000002".into(),
            ..NewTenant {
                slug: String::new(),
                name: t.name.clone(),
                issuer: t.issuer.clone(),
                audiences: t.audiences.clone(),
                dni_claim: "dni".into(),
            }
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(dup, DomainError::Conflict(_)), "{dup}");

    // Key and certificate attached to the entity.
    let k = ApiKeyRepository::insert(
        &pg,
        NewApiKey {
            name: "SGD GRA".into(),
            slug: "sgdgraslug00000001".into(),
            key_hash: "t".repeat(64),
            check_domains: false,
            require_signer: true,
            tenant_id: Some(t.id.clone()),
            expires_at: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(k.tenant_id.as_deref(), Some(t.id.as_str()));
    let c = ServerCertificateRepository::insert(
        &pg,
        NewServerCertificate {
            name: "Firma".into(),
            subject: "CN=X".into(),
            issuer: "CN=CA".into(),
            serial: "1".into(),
            dni: "1".into(),
            not_before: 0,
            not_after: 1,
            allowed_subjects: vec![],
            tenant_id: Some(t.id.clone()),
            is_test: false,
            key_hash: None,
            sealed: vec![1],
        },
    )
    .await
    .unwrap();
    assert_eq!(c.tenant_id.as_deref(), Some(t.id.as_str()));

    // The database refuses to delete an entity in use.
    let in_use = TenantRepository::delete(&pg, &t.id).await.unwrap_err();
    assert!(matches!(in_use, DomainError::Conflict(_)), "{in_use}");

    // Detach both, update the entity, then delete it.
    let detach = ApiKeyUpdate {
        tenant_id: Some(None),
        ..Default::default()
    };
    ApiKeyRepository::update(&pg, &k.id, &detach).await.unwrap();
    assert_eq!(
        ApiKeyRepository::get(&pg, &k.id)
            .await
            .unwrap()
            .unwrap()
            .tenant_id,
        None
    );
    let c2 = ServerCertificateRepository::update(
        &pg,
        &c.id,
        &ServerCertificateUpdate {
            tenant_id: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c2.tenant_id, None);
    let t2 = TenantRepository::update(
        &pg,
        &t.id,
        &TenantUpdate {
            audiences: Some(vec!["a".into(), "b".into()]),
            is_active: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!t2.is_active && t2.audiences == ["a", "b"] && t2.updated_at >= t.updated_at);
    assert!(TenantRepository::delete(&pg, &t.id).await.unwrap());
    assert!(TenantRepository::get(&pg, &t.id).await.unwrap().is_none());
}
