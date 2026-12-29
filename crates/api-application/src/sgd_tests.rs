//! SGD sync with the memory repos: status upsert and summary, effective logos, certificate scoping.

use api_domain::*;

use super::server_certs::pack;
use super::test_fixtures::{cert, forbidden, invalid, key, server, tenant};
use super::*;

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn not_found<T: std::fmt::Debug>(r: Result<T>) -> String {
    match r {
        Err(DomainError::NotFound(m)) => m,
        other => panic!("se esperaba NotFound: {other:?}"),
    }
}

async fn real_cert(
    s: &ServerUseCases,
    t: &Tenant,
    serial: &str,
    days_left: i64,
) -> ServerCertificate {
    s.certificates
        .insert(NewServerCertificate {
            name: format!("Cert {serial}"),
            subject: format!("CN=FIRMA {serial}"),
            issuer: "CN=CA".into(),
            serial: serial.into(),
            dni: "12345678".into(),
            not_before: 0,
            not_after: (NOW + days_left * DAY) * 1_000_000,
            allowed_subjects: vec![],
            tenant_id: Some(t.id.clone()),
            is_test: false,
            key_hash: None,
            sealed: pack("x", serial.as_bytes()),
        })
        .await
        .unwrap()
}

fn report(version: &str) -> SgdReport {
    SgdReport {
        version: version.into(),
        app_url: "https://sgd.gore.gob.pe".into(),
        checks: r#"{"db":"ok"}"#.into(),
        remote_ip: Some("10.0.0.7".into()),
    }
}

#[tokio::test]
async fn status_upsert_and_summary() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let other = tenant(&s, "OTRA").await;
    let k = key(&s, Some(&t)).await;
    // Expiring soon (active), far (active), expiring but inactive, already expired, test and another entity's.
    real_cert(&s, &t, "1", 10).await;
    real_cert(&s, &t, "2", 200).await;
    let off = real_cert(&s, &t, "3", 5).await;
    s.certificates
        .update(
            &off.id,
            &ServerCertificateUpdate {
                is_active: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    real_cert(&s, &t, "4", -1).await;
    cert(&s, &t, "5", true).await;
    real_cert(&s, &other, "6", 10).await;
    // Own `firma` wins over the entity's; `membrete` is inherited.
    for kind in ["firma", "membrete"] {
        s.tenant_logos
            .upsert(NewTenantLogo {
                tenant_id: t.id.clone(),
                kind: kind.into(),
                png: vec![1],
                sha256: "t".into(),
                width: 1,
                height: 1,
            })
            .await
            .unwrap();
    }
    s.logos
        .upsert(NewSystemLogo {
            api_key_id: k.id.clone(),
            kind: "firma".into(),
            png: vec![2],
            sha256: "s".into(),
            width: 1,
            height: 1,
        })
        .await
        .unwrap();

    let sync = s.report_sgd_status(&k, report("2.3.0")).await.unwrap();
    assert_eq!(
        (sync.tenant.id.as_str(), sync.key.id.as_str()),
        (t.id.as_str(), k.id.as_str())
    );
    assert_eq!(
        sync.logos,
        [
            ("firma", LogoSource::System),
            ("membrete", LogoSource::Tenant)
        ]
    );
    assert_eq!(
        sync.certificates,
        CertificateCounts {
            total: 4,
            active: 3,
            expiring_30d: 1
        }
    );
    assert_eq!(sync.server_time, NOW * 1_000_000);
    assert_eq!(sync.status.checks, r#"{"db":"ok"}"#);

    // A second report replaces the first (one row per key).
    let mut again = report("2.4.0");
    again.checks = String::new();
    again.app_url = String::new();
    s.report_sgd_status(&k, again).await.unwrap();
    let systems = s.sgd_systems(&t.slug).await.unwrap();
    assert_eq!(systems.len(), 1);
    let st = &systems[0].status;
    assert_eq!(
        (st.version.as_str(), st.app_url.as_str(), st.checks.as_str()),
        ("2.4.0", "", "{}")
    );
    assert_eq!(systems[0].key_name, "SGD");
    assert_eq!(st.remote_ip.as_deref(), Some("10.0.0.7"));

    let mut bad = report("1");
    bad.app_url = "ftp://sgd".into();
    assert!(invalid(s.report_sgd_status(&k, bad).await).contains("app_url"));
    let mut big = report("1");
    big.checks = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_SGD_CHECKS_BYTES));
    assert!(invalid(s.report_sgd_status(&k, big).await).contains("16 KB"));
}

#[tokio::test]
async fn systems_newest_first_and_empty() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let quiet = tenant(&s, "QUIETA").await;
    let a = key(&s, Some(&t)).await;
    let b = s
        .keys
        .insert(NewApiKey {
            name: "SGD 2".into(),
            slug: String::new(),
            key_hash: "b".into(),
            check_domains: false,
            require_signer: false,
            tenant_id: Some(t.id.clone()),
            expires_at: None,
        })
        .await
        .unwrap();
    key(&s, Some(&quiet)).await;
    s.report_sgd_status(&a, report("1")).await.unwrap();
    s.report_sgd_status(&b, report("2")).await.unwrap();
    let names: Vec<String> = s
        .sgd_systems(&t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.key_name)
        .collect();
    assert_eq!(names, ["SGD 2", "SGD"]);
    assert!(s.sgd_systems(&quiet.id).await.unwrap().is_empty());
    s.report_sgd_status(&a, report("3")).await.unwrap();
    assert_eq!(s.sgd_systems(&t.id).await.unwrap()[0].key_name, "SGD");
}

#[tokio::test]
async fn key_without_tenant_or_inactive_tenant_is_forbidden() {
    let s = server();
    let legacy = key(&s, None).await;
    assert_eq!(
        forbidden(s.report_sgd_status(&legacy, report("1")).await),
        SGD_NO_TENANT
    );
    assert_eq!(forbidden(s.sgd_certificates(&legacy).await), SGD_NO_TENANT);
    let req = SgdCertificate {
        name: "x".into(),
        pfx: vec![],
        password: String::new(),
        allowed_subjects: vec![],
        key: None,
    };
    assert_eq!(
        forbidden(s.sgd_upload_certificate(&legacy, req).await),
        SGD_NO_TENANT
    );
    assert_eq!(
        forbidden(s.sgd_delete_certificate(&legacy, "x").await),
        SGD_NO_TENANT
    );

    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.tenants
        .update(
            &t.id,
            &TenantUpdate {
                is_active: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(forbidden(s.sgd_certificates(&k).await).contains("desactivada"));
    assert!(forbidden(s.report_sgd_status(&k, report("1")).await).contains("desactivada"));
}

#[tokio::test]
async fn certificates_are_scoped_to_the_entity() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let other = tenant(&s, "OTRA").await;
    let k = key(&s, Some(&t)).await;
    let mine = real_cert(&s, &t, "1", 100).await;
    let test = cert(&s, &t, "2", true).await;
    let theirs = real_cert(&s, &other, "3", 100).await;

    let ids: Vec<String> = s
        .sgd_certificates(&k)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, std::slice::from_ref(&mine.id));

    for id in [&test.id, &theirs.id, &"no-uuid".to_string()] {
        let upd = ServerCertificateUpdate {
            is_active: Some(false),
            ..Default::default()
        };
        assert_eq!(
            not_found(s.sgd_update_certificate(&k, id, upd).await),
            "Certificado no encontrado"
        );
        assert_eq!(
            not_found(s.sgd_delete_certificate(&k, id).await),
            "Certificado no encontrado"
        );
    }
    assert!(
        s.certificates
            .get(&theirs.id)
            .await
            .unwrap()
            .unwrap()
            .is_active
    );

    // Entity and kind can't change through the SGD, even if the update carries them.
    let upd = ServerCertificateUpdate {
        name: Some(" Firma del Gerente ".into()),
        is_active: Some(false),
        allowed_subjects: Some(vec![" u-1 ".into(), "u-1".into()]),
        tenant_id: Some(Some(other.id.clone())),
        is_test: Some(true),
        key_hash: None,
    };
    let c = s.sgd_update_certificate(&k, &mine.id, upd).await.unwrap();
    assert_eq!(c.allowed_subjects, ["u-1"]);
    assert!(!c.is_active && !c.is_test);
    assert_eq!(c.tenant_id.as_deref(), Some(t.id.as_str()));

    s.sgd_delete_certificate(&k, &mine.id).await.unwrap();
    assert!(s.certificates.get(&mine.id).await.unwrap().is_none());
    assert!(s.sgd_certificates(&k).await.unwrap().is_empty());
}
