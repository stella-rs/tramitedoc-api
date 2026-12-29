//! Audit events and filters on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

use api_domain::*;
use api_postgres::Postgres;
use sqlx::Executor;

#[tokio::test]
async fn audit_events_and_filters() {
    let Ok(url) = std::env::var("TD_TEST_DATABASE_URL") else {
        eprintln!("TD_TEST_DATABASE_URL no definida: se omiten las pruebas de PostgreSQL");
        return;
    };
    let pg = Postgres::connect(&url).await.expect("conexión");
    pg.pool()
        .execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .unwrap();
    pg.migrate().await.unwrap();
    let tenant = TenantRepository::insert(
        &pg,
        NewTenant {
            slug: "gore00000000000001".into(),
            name: "Gore Ñandú".into(),
            issuer: "https://auth.test".into(),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        },
    )
    .await
    .unwrap();
    let key = ApiKeyRepository::insert(
        &pg,
        NewApiKey {
            name: "SGD".into(),
            slug: "sgd2xslug000000001".into(),
            key_hash: "h".repeat(64),
            check_domains: false,
            require_signer: false,
            tenant_id: Some(tenant.id.clone()),
            expires_at: None,
        },
    )
    .await
    .unwrap();
    pg.record(NewAuditEntry {
        api_key_id: Some(key.id.clone()),
        action: AuditAction::SignDocument,
        pfx_domain: None,
        pdf_hash: Some("abc".into()),
        pages_stamped: 1,
        success: true,
        error: None,
        details: AuditDetails::default(),
    })
    .await
    .unwrap();
    let event = NewAuditEvent {
        action: "certificate.delete".into(),
        event: AuditEvent {
            actor: Some(AuditActor::Admin),
            target: Some(AuditTarget {
                kind: "certificate".into(),
                id: Some("c-1".into()),
                name: Some("Firma de JUAN".into()),
            }),
            detail: Some("100%".into()),
            fields: Some("name".into()),
        },
        who: Some(SignerIdentity {
            subject: "adm".into(),
            name: "Ana".into(),
            ..Default::default()
        }),
        tenant_id: Some(tenant.id.clone()),
        success: false,
        error: Some("no".into()),
        client_ip: Some("10.0.0.1".into()),
        ..Default::default()
    };
    pg.record_event(event.clone()).await.unwrap();
    // Without an entity of its own it takes the key's.
    pg.record_event(NewAuditEvent {
        action: "users.sync".into(),
        api_key_id: Some(key.id.clone()),
        success: true,
        ..Default::default()
    })
    .await
    .unwrap();

    let all = AuditFilter {
        kind: AuditKind::All,
        ..Default::default()
    };
    let rows = AuditLog::list(&pg, &all, 10, 0).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|r| r.tenant_name.as_deref() == Some("Gore Ñandú"))
    );
    assert_eq!(rows[1].event, Some(event.event));
    assert_eq!(rows[1].details.signer.as_ref().unwrap().name, "Ana");
    assert!(rows[2].event.is_none());

    let count = |f: AuditFilter| {
        let pg = &pg;
        async move { AuditLog::count(pg, &f).await.unwrap() }
    };
    let with = |f: fn(&mut AuditFilter)| {
        let mut x = all.clone();
        f(&mut x);
        x
    };
    assert_eq!(count(AuditFilter::default()).await, 1);
    assert_eq!(count(with(|f| f.kind = AuditKind::Events)).await, 2);
    assert_eq!(count(with(|f| f.success = Some(false))).await, 1);
    assert_eq!(
        count(with(|f| f.action = Some("users.sync".into()))).await,
        1
    );
    assert_eq!(
        count(with(|f| f.text = Some("firma de juan".into()))).await,
        1
    );
    // `%` is text, not a wildcard.
    assert_eq!(count(with(|f| f.text = Some("%".into()))).await, 1);
    let other = Some("6f1c0000-0000-4000-a000-000000000001".to_string());
    let mut elsewhere = all.clone();
    elsewhere.tenant_id = other;
    assert_eq!(count(elsewhere).await, 0);
}
