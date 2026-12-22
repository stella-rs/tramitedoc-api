//! SGD catalog and templates on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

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

async fn tenant(pg: &Postgres, n: u8) -> Tenant {
    TenantRepository::insert(
        pg,
        NewTenant {
            slug: format!("tplslug00000000{n:03}"),
            name: format!("GORE {n}"),
            issuer: format!("https://auth{n}.test"),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        },
    )
    .await
    .unwrap()
}

fn ty(code: &str, sha: Option<&str>) -> NewSgdDocumentType {
    NewSgdDocumentType {
        code: code.into(),
        name: format!("Tipo {code}"),
        group_code: "G".into(),
        active: code != "OLD",
        sgd_template_sha256: sha.map(Into::into),
    }
}

fn tpl(tenant: &Tenant, code: &str, docx: &[u8], source: &str) -> NewTenantTemplate {
    NewTenantTemplate {
        tenant_id: tenant.id.clone(),
        doc_type_code: code.into(),
        filename: format!("{code}.docx"),
        docx: docx.to_vec(),
        sha256: format!("sha-{}", docx.len()),
        source: source.into(),
    }
}

fn sample(tenant: &Tenant, name: &str, code: Option<&str>) -> NewTenantSample {
    NewTenantSample {
        tenant_id: tenant.id.clone(),
        name: name.into(),
        description: String::new(),
        filename: format!("{name}.pdf"),
        pdf: b"%PDF-1.4 ...".to_vec(),
        pages: 1,
        sha256: "abc".into(),
        profile_id: None,
        stamp_style: None,
        doc_type_code: code.map(Into::into),
    }
}

fn codes(v: &[SgdDocumentType]) -> Vec<&str> {
    v.iter().map(|d| d.code.as_str()).collect()
}

#[tokio::test]
async fn postgres_sgd_templates() {
    let Some(pg) = fresh().await else { return };
    let (a, b) = (tenant(&pg, 1).await, tenant(&pg, 2).await);
    let sha = "a".repeat(64);

    // Catalog: replace upserts listed, deletes unlisted, per entity, ordered by code.
    let first = pg
        .replace_catalog(
            &a.id,
            vec![ty("OFI", Some(&sha)), ty("MEM", None), ty("OLD", None)],
        )
        .await
        .unwrap();
    assert_eq!(codes(&first), ["MEM", "OFI", "OLD"]);
    pg.replace_catalog(&b.id, vec![ty("OFI", None)])
        .await
        .unwrap();
    let second = pg
        .replace_catalog(
            &a.id,
            vec![
                NewSgdDocumentType {
                    name: "Oficio múltiple".into(),
                    ..ty("OFI", None)
                },
                ty("CAR", Some(&sha)),
            ],
        )
        .await
        .unwrap();
    assert_eq!(codes(&second), ["CAR", "OFI"]);
    let ofi = pg.get_type(&a.id, "OFI").await.unwrap().unwrap();
    assert_eq!(
        (ofi.name.as_str(), ofi.sgd_template_sha256.as_deref()),
        ("Oficio múltiple", None)
    );
    assert!(ofi.updated_at >= first[1].updated_at);
    assert_eq!(codes(&pg.catalog(&a.id).await.unwrap()), ["CAR", "OFI"]);
    assert_eq!(codes(&pg.catalog(&b.id).await.unwrap()), ["OFI"]);
    assert!(pg.get_type(&a.id, "MEM").await.unwrap().is_none());
    // Empty catalog clears it.
    pg.replace_catalog(&b.id, vec![]).await.unwrap();
    assert!(pg.catalog(&b.id).await.unwrap().is_empty());

    // Templates: insert only when missing, upsert replaces, bytes, CHECK of source, no FK to the catalog.
    let imported = pg
        .insert_template(tpl(&a, "OFI", b"v1", "sgd"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((imported.size_bytes, imported.source.as_str()), (2, "sgd"));
    assert!(
        pg.insert_template(tpl(&a, "OFI", b"v2", "sgd"))
            .await
            .unwrap()
            .is_none()
    );
    let replaced = pg
        .upsert_template(tpl(&a, "OFI", b"v333", "console"))
        .await
        .unwrap();
    assert_eq!(
        (replaced.size_bytes, replaced.source.as_str()),
        (4, "console")
    );
    let (meta, bytes) = pg.get_template(&a.id, "OFI").await.unwrap().unwrap();
    assert_eq!(
        (meta.sha256.as_str(), bytes.as_slice()),
        ("sha-4", &b"v333"[..])
    );
    // Versioned replace: only while the stored SHA is the expected one.
    assert!(
        pg.replace_template(tpl(&a, "OFI", b"v55555", "sgd"), "sha-2".into())
            .await
            .unwrap()
            .is_none()
    );
    let swapped = pg
        .replace_template(tpl(&a, "OFI", b"v55555", "sgd"), "sha-4".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (swapped.sha256.as_str(), swapped.source.as_str()),
        ("sha-6", "sgd")
    );
    assert!(
        pg.replace_template(tpl(&a, "NONE", b"x", "sgd"), "sha-1".into())
            .await
            .unwrap()
            .is_none()
    );
    pg.replace_template(tpl(&a, "OFI", b"v333", "console"), "sha-6".into())
        .await
        .unwrap()
        .unwrap();
    pg.upsert_template(tpl(&a, "GONE", b"x", "console"))
        .await
        .unwrap();
    let listed: Vec<String> = pg
        .list_templates(&a.id)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.doc_type_code)
        .collect();
    assert_eq!(listed, ["GONE", "OFI"]);
    assert!(
        pg.upsert_template(tpl(&a, "X", b"x", "otro"))
            .await
            .is_err()
    );
    let ghost = Tenant {
        id: "00000000-0000-4000-8000-000000000000".into(),
        ..a.clone()
    };
    assert!(matches!(
        pg.upsert_template(tpl(&ghost, "X", b"x", "console")).await,
        Err(DomainError::NotFound(_))
    ));
    assert!(pg.delete_template(&a.id, "GONE").await.unwrap());
    assert!(!pg.delete_template(&a.id, "GONE").await.unwrap());

    // Samples: one per document type and entity; any number unlinked; PATCH sets and clears.
    let s1 = TenantSampleRepository::insert(&pg, sample(&a, "Oficio", Some("OFI")))
        .await
        .unwrap();
    assert_eq!(s1.doc_type_code.as_deref(), Some("OFI"));
    match TenantSampleRepository::insert(&pg, sample(&a, "Otro", Some("OFI"))).await {
        Err(DomainError::Conflict(m)) => assert_eq!(m, DOC_TYPE_TAKEN),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
    TenantSampleRepository::insert(&pg, sample(&b, "Oficio", Some("OFI")))
        .await
        .unwrap();
    let s2 = TenantSampleRepository::insert(&pg, sample(&a, "Libre", None))
        .await
        .unwrap();
    TenantSampleRepository::insert(&pg, sample(&a, "Libre 2", None))
        .await
        .unwrap();
    let link = |code: Option<&str>| TenantSampleUpdate {
        doc_type_code: Some(code.map(Into::into)),
        ..Default::default()
    };
    assert!(matches!(
        TenantSampleRepository::update(&pg, &a.id, &s2.id, &link(Some("OFI"))).await,
        Err(DomainError::Conflict(_))
    ));
    let cleared = TenantSampleRepository::update(&pg, &a.id, &s1.id, &link(None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cleared.doc_type_code, None);
    let moved = TenantSampleRepository::update(&pg, &a.id, &s2.id, &link(Some("OFI")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(moved.doc_type_code.as_deref(), Some("OFI"));
    // A name-only PATCH keeps the link.
    let renamed = TenantSampleRepository::update(
        &pg,
        &a.id,
        &s2.id,
        &TenantSampleUpdate {
            name: Some("Oficio 2".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(renamed.doc_type_code.as_deref(), Some("OFI"));

    // Deleted with the entity.
    sqlx::query("DELETE FROM tenants WHERE id = $1::uuid")
        .bind(&a.id)
        .execute(pg.pool())
        .await
        .unwrap();
    assert!(pg.catalog(&a.id).await.unwrap().is_empty());
    assert!(pg.list_templates(&a.id).await.unwrap().is_empty());
}
