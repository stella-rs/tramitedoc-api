//! Entity assets with the memory repos: test certificates, sample profiles and how a test run picks its guide and cert.

use api_domain::*;
use td_application::{SignKind, SignOptions};

use super::server_certs::TEST_CERT_FORBIDDEN;
use super::test_fixtures::{NOW, cert, forbidden, invalid, key, profile, sample, server, tenant};
use super::*;

#[tokio::test]
async fn test_certificate_never_signs_for_real() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    let test = cert(&s, &t, "1", true).await;
    let real = cert(&s, &t, "2", false).await;
    let signer = SignerIdentity {
        subject: "u-juan".into(),
        dni: "12345678".into(),
        mfa: true,
        auth_time: Some(NOW * 1_000_000),
        tenant_id: Some(t.id.clone()),
        ..Default::default()
    };
    // Same entity and DNI, recent second factor: still refused before opening the .pfx.
    let opts = SignOptions {
        certificate_id: test.id.clone(),
        filename: "a.pdf".into(),
        ..Default::default()
    };
    let ctx = SignContext {
        signer: Some(signer.clone()),
        ..Default::default()
    };
    match s
        .sign_with_profile(&k, SignKind::Document, &opts, None, &ctx)
        .await
    {
        Err(SignError::Domain(DomainError::Forbidden(m))) => assert_eq!(m, TEST_CERT_FORBIDDEN),
        other => panic!("se esperaba Forbidden: {other:?}"),
    }
    // Never listed for the user, nor `usable_by`.
    let mine: Vec<String> = s
        .certificates_for(&signer)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(mine, std::slice::from_ref(&real.id));
    assert!(!test.usable_by(&signer) && real.usable_by(&signer));
    // Admin filter.
    let only_test = s.list_certificates(None, Some(true)).await.unwrap();
    assert_eq!(only_test.len(), 1);
    assert!(only_test[0].is_test);
    // A test certificate needs an entity, on upload and on PATCH.
    let upload = UploadCertificate {
        name: "Prueba".into(),
        pfx: vec![],
        password: String::new(),
        allowed_subjects: vec![],
        tenant: None,
        is_test: true,
        key: None,
    };
    assert!(invalid(s.upload_certificate(upload).await).contains("entidad"));
    let detach = ServerCertificateUpdate {
        tenant_id: Some(None),
        ..Default::default()
    };
    assert!(invalid(s.update_certificate(&test.id, detach).await).contains("entidad"));
}

#[tokio::test]
async fn sample_profile_must_belong_to_the_entity() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let (ka, kb, legacy) = (
        key(&s, Some(&a)).await,
        key(&s, Some(&b)).await,
        key(&s, None).await,
    );
    let global = profile(&s, None, "Global").await;
    let own = profile(&s, Some(&ka), "De A").await;
    let foreign = profile(&s, Some(&kb), "De B").await;
    let orphan = profile(&s, Some(&legacy), "Legacy").await;

    let g = s
        .create_sample(&a.slug, sample("Global", Some(&global), None))
        .await
        .unwrap();
    assert_eq!(
        (g.pages, g.filename.as_str(), g.profile_id.as_deref()),
        (3, "Global.pdf", Some(global.id.as_str()))
    );
    s.create_sample(&a.id, sample("Propio", Some(&own), Some("RECIBIDO")))
        .await
        .unwrap();
    for p in [&foreign, &orphan] {
        let m = invalid(s.create_sample(&a.id, sample("Ajeno", Some(p), None)).await);
        assert!(m.contains("entidad"), "{m}");
    }
    let missing = SigningProfile {
        id: "00000000-0000-4000-8000-000000000000".into(),
        ..own.clone()
    };
    assert!(
        invalid(
            s.create_sample(&a.id, sample("X", Some(&missing), None))
                .await
        )
        .contains("no existe")
    );
    assert!(
        invalid(
            s.create_sample(&a.id, sample("X", None, Some("sello")))
                .await
        )
        .contains("stamp_style")
    );
    let not_pdf = NewSample {
        pdf: b"hola".to_vec(),
        ..sample("X", None, None)
    };
    assert!(invalid(s.create_sample(&a.id, not_pdf).await).contains("PDF"));
    assert!(matches!(
        s.create_sample(&a.id, sample("Global", None, None)).await,
        Err(DomainError::Conflict(_))
    ));
    // Listing by name; the same name is fine in another entity.
    let names: Vec<String> = s
        .list_samples(&a.id)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.name)
        .collect();
    assert_eq!(names, ["Global", "Propio"]);
    s.create_sample(&b.id, sample("Global", Some(&foreign), None))
        .await
        .unwrap();
    // PATCH: a foreign profile is refused, null clears.
    let to_foreign = TenantSampleUpdate {
        profile_id: Some(Some(foreign.id.clone())),
        ..Default::default()
    };
    invalid(s.update_sample(&a.id, &g.id, to_foreign).await);
    let clear = TenantSampleUpdate {
        profile_id: Some(None),
        stamp_style: Some(Some("solo_logo".into())),
        ..Default::default()
    };
    let cleared = s.update_sample(&a.id, &g.id, clear).await.unwrap();
    assert_eq!(
        (cleared.profile_id, cleared.stamp_style.as_deref()),
        (None, Some("solo_logo"))
    );
    // Another entity's sample is not found through this one.
    assert!(matches!(
        s.get_sample(&b.id, &g.id).await,
        Err(DomainError::NotFound(_))
    ));
}

#[tokio::test]
async fn test_run_picks_sample_guide_and_entity_cert() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let (ka, kb, legacy) = (
        key(&s, Some(&a)).await,
        key(&s, Some(&b)).await,
        key(&s, None).await,
    );
    let global = profile(&s, None, "Global").await;
    let own = profile(&s, Some(&ka), "De A").await;
    let foreign = profile(&s, Some(&kb), "De B").await;
    let with_profile = s
        .create_sample(&a.id, sample("Oficio", Some(&own), Some("recibido")))
        .await
        .unwrap();
    let styled = s
        .create_sample(&a.id, sample("Carta", None, Some("recibido")))
        .await
        .unwrap();

    // Samples only through a key of their entity.
    s.sample_for_key(&ka, &with_profile.id).await.unwrap();
    for other in [&kb, &legacy] {
        assert!(matches!(
            s.sample_for_key(other, &with_profile.id).await,
            Err(DomainError::NotFound(_))
        ));
    }

    // Guide: the request's profile > the sample's; without either, the request's style > the sample's.
    let g = s
        .test_guide(&ka, None, None, Some(&(&with_profile).into()))
        .await
        .unwrap();
    assert_eq!(g.profile.map(|p| p.id), Some(own.id.clone()));
    let g = s
        .test_guide(
            &ka,
            Some(&global.id),
            Some("solo_logo"),
            Some(&(&with_profile).into()),
        )
        .await
        .unwrap();
    assert_eq!(
        (g.profile.map(|p| p.id), g.stamp_style.as_str()),
        (Some(global.id.clone()), "")
    );
    let g = s
        .test_guide(&ka, None, None, Some(&(&styled).into()))
        .await
        .unwrap();
    assert_eq!(
        (g.profile.is_none(), g.stamp_style.as_str()),
        (true, "recibido")
    );
    let g = s
        .test_guide(&ka, None, Some("solo_logo"), Some(&(&styled).into()))
        .await
        .unwrap();
    assert_eq!(g.stamp_style, "solo_logo");
    forbidden(s.test_guide(&ka, Some(&foreign.id), None, None).await);

    // Certificate: the entity's newest active test cert, unsealed; never a real or foreign one.
    let older = cert(&s, &a, "10", true).await;
    let newest = cert(&s, &a, "11", true).await;
    let real = cert(&s, &a, "12", false).await;
    let other = cert(&s, &b, "13", true).await;
    let builtin: (&[u8], &str) = (b"builtin", "x");
    let c = s.test_certificate(&ka, None, None, builtin).await.unwrap();
    assert_eq!(
        (c.id.as_deref(), c.pfx.as_slice(), c.password.as_str()),
        (Some(newest.id.as_str()), &b"11"[..], "clave-11")
    );
    let c = s
        .test_certificate(&ka, Some(&older.id), None, builtin)
        .await
        .unwrap();
    assert_eq!(c.id, Some(older.id.clone()));
    forbidden(
        s.test_certificate(&ka, Some(&real.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    forbidden(
        s.test_certificate(&ka, Some(&other.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    forbidden(
        s.test_certificate(&legacy, Some(&older.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    invalid(
        s.test_certificate(&ka, Some("nope"), None, builtin)
            .await
            .map_err(Into::into),
    );
    let off = ServerCertificateUpdate {
        is_active: Some(false),
        ..Default::default()
    };
    s.update_certificate(&newest.id, off).await.unwrap();
    let c = s.test_certificate(&ka, None, None, builtin).await.unwrap();
    assert_eq!(c.id, Some(older.id.clone()));
    forbidden(
        s.test_certificate(&ka, Some(&newest.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    let listed: Vec<String> = s
        .test_certificates_of(&a.slug)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(listed, [older.id]);
}
