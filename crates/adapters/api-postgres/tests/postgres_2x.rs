//! 2.x tables on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, wiped first): require_signer, signer audit and server certificates.

use api_domain::*;
use api_postgres::Postgres;
use sqlx::Executor;

async fn fresh() -> Option<Postgres> {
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
    Some(pg)
}

#[tokio::test]
async fn postgres_2x() {
    let Some(pg) = fresh().await else { return };
    let k = ApiKeyRepository::insert(
        &pg,
        NewApiKey {
            name: "SGD".into(),
            slug: "sgd2xslug000000001".into(),
            key_hash: "h".repeat(64),
            check_domains: false,
            require_signer: true,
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
    let row = &AuditLog::list(&pg, 1, 0).await.unwrap()[0];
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
        sealed: vec![1, 2, 3],
    };
    let c = ServerCertificateRepository::insert(&pg, new.clone())
        .await
        .unwrap();
    assert!(c.is_active && c.usable_by("u-x", "12345678") && c.usable_by("u-2", ""));
    let dup = ServerCertificateRepository::insert(&pg, new)
        .await
        .unwrap_err();
    assert!(matches!(dup, DomainError::Conflict(_)), "{dup}");
    assert_eq!(pg.sealed(&c.id).await.unwrap().unwrap(), vec![1, 2, 3]);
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
