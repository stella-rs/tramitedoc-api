//! Stamp position per document type on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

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

fn stamp(tenant_id: &str, style: &str, x: f64) -> NewDocTypeStamp {
    NewDocTypeStamp {
        tenant_id: tenant_id.into(),
        doc_type_code: "OFI".into(),
        stamp_style: style.into(),
        page_mode: "list".into(),
        pages: vec![1, 3],
        stamp_x: x,
        stamp_y: 0.1,
        locked: false,
        updated_by: "sgd:k1".into(),
    }
}

#[tokio::test]
async fn postgres_doc_type_stamps() {
    let Some(pg) = fresh().await else { return };
    let t = TenantRepository::insert(
        &pg,
        NewTenant {
            slug: "stmslug00000000001".into(),
            name: "GORE".into(),
            issuer: "https://auth.test".into(),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        },
    )
    .await
    .unwrap();
    let repo: &dyn DocTypeStampRepository = &pg;

    // Insert (version 1), overwrite (2), versioned update (3), stale version (None).
    let v1 = repo
        .save(stamp(&t.id, "firma", 0.5), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((v1.version, v1.pages.clone()), (1, vec![1, 3]));
    let v2 = repo
        .save(stamp(&t.id, "firma", 0.6), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v2.version, 2);
    let v3 = repo
        .save(stamp(&t.id, "firma", 0.7), Some(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((v3.version, v3.stamp_x), (3, 0.7));
    assert!(
        repo.save(stamp(&t.id, "firma", 0.1), Some(2))
            .await
            .unwrap()
            .is_none()
    );
    // A version for a stamp that does not exist: nothing is created.
    assert!(
        repo.save(stamp(&t.id, "visto_bueno", 0.1), Some(1))
            .await
            .unwrap()
            .is_none()
    );

    repo.save(stamp(&t.id, "visto_bueno", 0.01), None)
        .await
        .unwrap();
    let styles: Vec<String> = repo
        .list(&t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.stamp_style)
        .collect();
    assert_eq!(styles, ["firma", "visto_bueno"]);
    assert_eq!(
        repo.get(&t.id, "OFI", "firma")
            .await
            .unwrap()
            .unwrap()
            .stamp_x,
        0.7
    );

    // Unknown entity → NotFound; delete; cascade with the entity.
    let missing = stamp("00000000-0000-4000-8000-000000000000", "firma", 0.5);
    assert!(matches!(
        repo.save(missing, None).await,
        Err(DomainError::NotFound(_))
    ));
    assert!(repo.delete(&t.id, "OFI", "firma").await.unwrap());
    assert!(!repo.delete(&t.id, "OFI", "firma").await.unwrap());
    TenantRepository::delete(&pg, &t.id).await.unwrap();
    assert!(repo.list(&t.id).await.unwrap().is_empty());
}
