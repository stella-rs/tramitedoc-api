//! Entity assets on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first): logos, samples, test certs.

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

fn logo(tenant: &str, kind: &str, png: &[u8]) -> NewTenantLogo {
    NewTenantLogo {
        tenant_id: tenant.into(),
        kind: kind.into(),
        png: png.to_vec(),
        sha256: format!("sha-{kind}"),
        width: 10,
        height: 5,
    }
}

fn sample(tenant: &str, name: &str, profile: Option<&str>) -> NewTenantSample {
    NewTenantSample {
        tenant_id: tenant.into(),
        name: name.into(),
        description: "Oficio del SGD".into(),
        filename: format!("{name}.pdf"),
        pdf: b"%PDF-1.4 ...".to_vec(),
        pages: 2,
        sha256: "abc".into(),
        profile_id: profile.map(Into::into),
        stamp_style: Some("recibido".into()),
        doc_type_code: None,
    }
}

#[tokio::test]
async fn postgres_tenant_assets() {
    let Some(pg) = fresh().await else { return };
    let t = TenantRepository::insert(
        &pg,
        NewTenant {
            slug: "assetsslug00000001".into(),
            name: "GORE".into(),
            issuer: "https://auth.gore.test".into(),
            audiences: vec!["sgd".into()],
            dni_claim: "dni".into(),
        },
    )
    .await
    .unwrap();

    // One logo for every kind, over an older one; the label option.
    TenantLogoRepository::upsert(&pg, logo(&t.id, "recibido", b"viejo"))
        .await
        .unwrap();
    let all = pg.upsert_all(logo(&t.id, "", b"uno")).await.unwrap();
    assert_eq!(
        all.iter().map(|l| l.kind.as_str()).collect::<Vec<_>>(),
        LOGO_KINDS
    );
    let (_, png) = TenantLogoRepository::get(&pg, &t.id, "recibido")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(png, b"uno");
    assert!(pg.delete_all(&t.id).await.unwrap());
    assert!(!pg.delete_all(&t.id).await.unwrap());
    assert!(!t.logo_label);
    let update = TenantUpdate {
        logo_label: Some(true),
        ..Default::default()
    };
    let labelled = TenantRepository::update(&pg, &t.id, &update).await.unwrap();
    assert!(labelled.unwrap().logo_label);

    // Logos: upsert replaces, kind order, bytes, delete, unknown entity, CHECK of kind.
    TenantLogoRepository::upsert(&pg, logo(&t.id, "membrete", b"m"))
        .await
        .unwrap();
    TenantLogoRepository::upsert(&pg, logo(&t.id, "firma", b"f1"))
        .await
        .unwrap();
    let f = TenantLogoRepository::upsert(&pg, logo(&t.id, "firma", b"f22"))
        .await
        .unwrap();
    assert_eq!((f.size_bytes, f.width, f.height), (3, 10, 5));
    let kinds: Vec<String> = TenantLogoRepository::list(&pg, &t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.kind)
        .collect();
    assert_eq!(kinds, ["firma", "membrete"]);
    let (meta, png) = TenantLogoRepository::get(&pg, &t.id, "firma")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((meta, png.as_slice()), (f, &b"f22"[..]));
    assert!(
        TenantLogoRepository::delete(&pg, &t.id, "membrete")
            .await
            .unwrap()
    );
    assert!(
        !TenantLogoRepository::delete(&pg, &t.id, "membrete")
            .await
            .unwrap()
    );
    let missing = TenantLogoRepository::upsert(
        &pg,
        logo("00000000-0000-0000-0000-000000000000", "firma", b"x"),
    )
    .await;
    assert!(
        matches!(missing, Err(DomainError::NotFound(_))),
        "{missing:?}"
    );
    assert!(
        TenantLogoRepository::upsert(&pg, logo(&t.id, "otro", b"x"))
            .await
            .is_err()
    );

    // Samples: insert, unique name per entity, list by name, get with bytes, partial update and clearing.
    let p = SigningProfileRepository::insert(
        &pg,
        NewSigningProfile {
            api_key_id: None,
            name: "Global".into(),
            signature_level: "B".into(),
            tsa_url: String::new(),
            reason: String::new(),
            cargo: String::new(),
            lugar: String::new(),
            page_mode: "all".into(),
            pages: vec![],
            stamp_x: 0.0,
            stamp_y: 0.0,
            visto_bueno: false,
            stamp_style: "firma".into(),
            logo_url: String::new(),
        },
    )
    .await
    .unwrap();
    let s = TenantSampleRepository::insert(&pg, sample(&t.id, "Oficio", Some(&p.id)))
        .await
        .unwrap();
    assert_eq!((s.pages, s.size_bytes), (2, 12));
    assert_eq!(s.profile_id.as_deref(), Some(p.id.as_str()));
    let dup = TenantSampleRepository::insert(&pg, sample(&t.id, "Oficio", None))
        .await
        .unwrap_err();
    assert!(matches!(dup, DomainError::Conflict(_)), "{dup}");
    let bad_profile = TenantSampleRepository::insert(
        &pg,
        sample(&t.id, "Otro", Some("00000000-0000-0000-0000-000000000000")),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(bad_profile, DomainError::InvalidParams(_)),
        "{bad_profile}"
    );
    TenantSampleRepository::insert(&pg, sample(&t.id, "Carta", None))
        .await
        .unwrap();
    let names: Vec<String> = TenantSampleRepository::list(&pg, &t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["Carta", "Oficio"]);
    let (got, pdf) = TenantSampleRepository::get(&pg, &t.id, &s.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((got, pdf.as_slice()), (s.clone(), &b"%PDF-1.4 ..."[..]));
    let u = TenantSampleRepository::update(
        &pg,
        &t.id,
        &s.id,
        &TenantSampleUpdate {
            description: Some("Nuevo".into()),
            stamp_style: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        (
            u.description.as_str(),
            u.stamp_style,
            u.profile_id.as_deref()
        ),
        ("Nuevo", None, Some(p.id.as_str()))
    );
    let renamed = TenantSampleRepository::update(
        &pg,
        &t.id,
        &s.id,
        &TenantSampleUpdate {
            name: Some("Carta".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(renamed, DomainError::Conflict(_)), "{renamed}");
    // Deleting the profile only unlinks it.
    SigningProfileRepository::delete(&pg, &p.id).await.unwrap();
    let (unlinked, _) = TenantSampleRepository::get(&pg, &t.id, &s.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unlinked.profile_id, None);
    assert!(
        TenantSampleRepository::delete(&pg, &t.id, &s.id)
            .await
            .unwrap()
    );
    assert!(
        TenantSampleRepository::get(&pg, &t.id, &s.id)
            .await
            .unwrap()
            .is_none()
    );

    // Test certificate flag round-trips and can be changed.
    let c = ServerCertificateRepository::insert(
        &pg,
        NewServerCertificate {
            name: "Prueba".into(),
            subject: "CN=PRUEBA".into(),
            issuer: "CN=TEST CA".into(),
            serial: "7".into(),
            dni: String::new(),
            not_before: 0,
            not_after: 1,
            allowed_subjects: vec![],
            tenant_id: Some(t.id.clone()),
            is_test: true,
            key_hash: None,
            sealed: vec![1],
        },
    )
    .await
    .unwrap();
    assert!(c.is_test);
    let real = ServerCertificateRepository::update(
        &pg,
        &c.id,
        &ServerCertificateUpdate {
            is_test: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!real.is_test);
    ServerCertificateRepository::delete(&pg, &c.id)
        .await
        .unwrap();

    // Logos and samples go with the entity.
    assert!(TenantRepository::delete(&pg, &t.id).await.unwrap());
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM tenant_logos) + (SELECT COUNT(*) FROM tenant_samples)",
    )
    .fetch_one(pg.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
}
