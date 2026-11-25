//! SGD status on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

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

async fn key(pg: &Postgres, n: u8) -> ApiKey {
    ApiKeyRepository::insert(
        pg,
        NewApiKey {
            name: format!("SGD {n}"),
            slug: format!("sgdsyncslug0000{n:03}"),
            key_hash: format!("{n}").repeat(64),
            check_domains: false,
            require_signer: false,
            tenant_id: None,
            expires_at: None,
        },
    )
    .await
    .unwrap()
}

fn status(key: &ApiKey, version: &str, checks: &str) -> NewSgdStatus {
    NewSgdStatus {
        api_key_id: key.id.clone(),
        version: version.into(),
        app_url: "https://sgd.test".into(),
        checks: checks.into(),
        remote_ip: Some("10.0.0.7".into()),
    }
}

#[tokio::test]
async fn postgres_sgd_status() {
    let Some(pg) = fresh().await else { return };
    let a = key(&pg, 1).await;
    let b = key(&pg, 2).await;

    let first = SgdStatusRepository::upsert(&pg, status(&a, "1.0", r#"{"db": "ok"}"#))
        .await
        .unwrap();
    assert_eq!(first.checks, r#"{"db": "ok"}"#);
    SgdStatusRepository::upsert(&pg, status(&b, "2.0", "{}"))
        .await
        .unwrap();
    let again = SgdStatusRepository::upsert(
        &pg,
        NewSgdStatus {
            remote_ip: None,
            ..status(&a, "1.1", r#"{"db":{"ok":true}}"#)
        },
    )
    .await
    .unwrap();
    assert!(again.reported_at >= first.reported_at);
    assert_eq!(
        (again.version.as_str(), again.remote_ip.as_deref()),
        ("1.1", None)
    );

    let ids = vec![a.id.clone(), b.id.clone()];
    let list = pg.list_for_keys(&ids).await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].api_key_id, a.id, "el más reciente primero");
    assert_eq!(list[0].checks, r#"{"db": {"ok": true}}"#);
    assert!(pg.list_for_keys(&[]).await.unwrap().is_empty());

    // Unknown key → NotFound; invalid JSON → InvalidParams.
    let ghost = ApiKey {
        id: "00000000-0000-4000-8000-000000000000".into(),
        ..a.clone()
    };
    assert!(matches!(
        SgdStatusRepository::upsert(&pg, status(&ghost, "1", "{}")).await,
        Err(DomainError::NotFound(_))
    ));
    assert!(matches!(
        SgdStatusRepository::upsert(&pg, status(&a, "1", "{no json")).await,
        Err(DomainError::InvalidParams(_))
    ));

    // Deleted with the key.
    sqlx::query("DELETE FROM api_keys WHERE id = $1::uuid")
        .bind(&b.id)
        .execute(pg.pool())
        .await
        .unwrap();
    assert_eq!(pg.list_for_keys(&ids).await.unwrap().len(), 1);
}
