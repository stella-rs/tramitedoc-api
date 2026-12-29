//! Type guides and generated PDFs on real PostgreSQL (only with `TD_TEST_DATABASE_URL`, which is wiped first).

use api_domain::*;
use api_postgres::{MIGRATOR, Postgres};
use sqlx::{Executor, migrate::Migrator};

const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const PROFILE: &str = "22222222-2222-4222-8222-222222222222";

fn guide(code: &str, profile: Option<&str>, style: Option<&str>) -> DocTypeGuide {
    DocTypeGuide {
        tenant_id: TENANT.into(),
        doc_type_code: code.into(),
        profile_id: profile.map(Into::into),
        stamp_style: style.map(Into::into),
    }
}

fn template(docx: &[u8], sha: &str) -> NewTenantTemplate {
    NewTenantTemplate {
        tenant_id: TENANT.into(),
        doc_type_code: "OFI".into(),
        filename: "OFI.docx".into(),
        docx: docx.to_vec(),
        sha256: sha.into(),
        source: "console".into(),
    }
}

/// Migrated up to 0012 with two linked samples and a free one, then the rest: 0013 moves their guides.
async fn migrated() -> Option<Postgres> {
    let Ok(url) = std::env::var("TD_TEST_DATABASE_URL") else {
        eprintln!("TD_TEST_DATABASE_URL no definida: se omiten las pruebas de PostgreSQL");
        return None;
    };
    let pg = Postgres::connect(&url).await.expect("conexión");
    pg.pool()
        .execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .unwrap();
    let before = Migrator {
        migrations: MIGRATOR
            .iter()
            .filter(|m| m.version <= 12)
            .cloned()
            .collect(),
        ..Migrator::DEFAULT
    };
    before.run(pg.pool()).await.unwrap();
    let seed = format!(
        "INSERT INTO tenants (id, slug, name, issuer, audiences, dni_claim)
           VALUES ('{TENANT}', 'guiasslug000000001', 'GORE', 'https://auth.test', '{{sgd}}', 'dni');
         INSERT INTO signing_profiles (id, name) VALUES ('{PROFILE}', 'Oficios');
         INSERT INTO tenant_samples (tenant_id, name, filename, pdf, pages, size_bytes, sha256, profile_id, stamp_style, doc_type_code)
           VALUES ('{TENANT}', 'Oficio', 'o.pdf', 'x', 1, 1, 'a', '{PROFILE}', 'recibido', 'OFI'),
                  ('{TENANT}', 'Carta', 'c.pdf', 'x', 1, 1, 'a', NULL, NULL, 'CAR'),
                  ('{TENANT}', 'Libre', 'l.pdf', 'x', 1, 1, 'a', NULL, 'firma', NULL);"
    );
    pg.pool().execute(seed.as_str()).await.unwrap();
    pg.migrate().await.unwrap();
    Some(pg)
}

#[tokio::test]
async fn postgres_type_tests() {
    let Some(pg) = migrated().await else { return };
    let ofi = guide("OFI", Some(PROFILE), Some("recibido"));
    assert_eq!(pg.guides(TENANT).await.unwrap(), std::slice::from_ref(&ofi));
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenant_samples")
        .fetch_one(pg.pool())
        .await
        .unwrap();
    assert_eq!(kept, 3);

    // Upsert, both empty clear it, unknown styles are refused, a deleted profile leaves the style.
    pg.set_guide(guide("CAR", None, Some("firma")))
        .await
        .unwrap();
    pg.set_guide(guide("CAR", None, Some("solo_logo")))
        .await
        .unwrap();
    assert_eq!(
        pg.guides(TENANT).await.unwrap(),
        [guide("CAR", None, Some("solo_logo")), ofi]
    );
    assert!(pg.set_guide(guide("CAR", None, Some("x"))).await.is_err());
    pg.set_guide(guide("CAR", None, None)).await.unwrap();
    sqlx::query("DELETE FROM signing_profiles")
        .execute(pg.pool())
        .await
        .unwrap();
    assert_eq!(
        pg.guides(TENANT).await.unwrap(),
        [guide("OFI", None, Some("recibido"))]
    );

    // The PDF only counts for the template version it was made from.
    pg.save_template_pdf(TENANT, "OFI", "v1", b"sin plantilla")
        .await
        .unwrap();
    pg.upsert_template(template(b"uno", "v1")).await.unwrap();
    let pdf = |sha: &'static str| pg.template_pdf(TENANT, "OFI", sha);
    assert_eq!(pdf("v1").await.unwrap(), None);
    pg.save_template_pdf(TENANT, "OFI", "v1", b"pdf 1")
        .await
        .unwrap();
    assert_eq!(pdf("v1").await.unwrap().as_deref(), Some(&b"pdf 1"[..]));
    pg.upsert_template(template(b"dos", "v2")).await.unwrap();
    assert_eq!(pdf("v2").await.unwrap(), None);
    // A late conversion of the previous version saves nothing.
    pg.save_template_pdf(TENANT, "OFI", "v1", b"tarde")
        .await
        .unwrap();
    pg.save_template_pdf(TENANT, "OFI", "v2", b"pdf 2")
        .await
        .unwrap();
    assert_eq!(pdf("v2").await.unwrap().as_deref(), Some(&b"pdf 2"[..]));
    assert!(pg.delete_template(TENANT, "OFI").await.unwrap());
    assert_eq!(pdf("v2").await.unwrap(), None);
    replacing_the_type_pdf(&pg).await;
}

async fn replacing_the_type_pdf(pg: &Postgres) {
    let new = |name: &str, pdf: &[u8]| NewTenantSample {
        tenant_id: TENANT.into(),
        name: name.into(),
        description: String::new(),
        filename: "o.pdf".into(),
        pdf: pdf.to_vec(),
        pages: 1,
        sha256: "b".into(),
        profile_id: None,
        stamp_style: None,
        doc_type_code: Some("OFI".into()),
    };
    let of_type = || async {
        let all = TenantSampleRepository::list(pg, TENANT).await.unwrap();
        let mut own = all
            .into_iter()
            .filter(|s| s.doc_type_code.as_deref() == Some("OFI"));
        let first = own.next().unwrap();
        assert!(own.next().is_none());
        first
    };
    for name in ["OFICIO (OFI)", "OFICIO (OFI)"] {
        let s = pg.replace_for_type(new(name, b"nuevo")).await.unwrap();
        assert_eq!(s, of_type().await);
    }
    // The name of a free sample: nothing changes, the previous PDF is kept.
    assert!(matches!(
        pg.replace_for_type(new("Libre", b"otro")).await,
        Err(DomainError::Conflict(_))
    ));
    let kept = of_type().await;
    let (_, pdf) = TenantSampleRepository::get(pg, TENANT, &kept.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (kept.name.as_str(), pdf),
        ("OFICIO (OFI)", b"nuevo".to_vec())
    );
}
