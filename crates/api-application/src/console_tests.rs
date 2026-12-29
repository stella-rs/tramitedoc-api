//! Console "Firmar": logo precedence (upload > entity > default), certificate choice and input checks before signing.

use api_domain::*;
use td_application::SignOptions;

use super::test_fixtures::{A4, cert, forbidden, invalid, key, profile, server, tenant};
use super::test_sign::LogoOwner;
use super::*;

async fn tenant_logo(s: &ServerUseCases, tenant: &Tenant, kind: &str, png: &[u8]) {
    s.tenant_logos
        .upsert(NewTenantLogo {
            tenant_id: tenant.id.clone(),
            kind: kind.into(),
            sha256: String::new(),
            width: 1,
            height: 1,
            png: png.to_vec(),
        })
        .await
        .unwrap();
}

async fn pick(
    s: &ServerUseCases,
    mut opts: SignOptions,
    owner: LogoOwner<'_>,
    upload: Option<&[u8]>,
) -> (&'static str, Option<Vec<u8>>) {
    let source = s.test_logo(&mut opts, owner, upload).await;
    (source, opts.logo_content)
}

fn style(s: &str) -> SignOptions {
    SignOptions {
        stamp_style: s.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn logo_upload_then_tenant_then_default() {
    let s = server();
    let a = tenant(&s, "GOREA").await;
    tenant_logo(&s, &a, "firma", b"entidad-firma").await;
    let ka = key(&s, Some(&a)).await;
    s.logos
        .upsert(NewSystemLogo {
            api_key_id: ka.id.clone(),
            kind: "recibido".into(),
            sha256: String::new(),
            width: 1,
            height: 1,
            png: b"sistema-recibido".to_vec(),
        })
        .await
        .unwrap();
    let entity = LogoOwner::Tenant(&a.id);

    // The upload beats the entity's logo of the same kind, and a profile's URL.
    let with_url = SignOptions {
        logo_url: "https://logo.test/a.png".into(),
        ..style("firma")
    };
    assert_eq!(
        pick(&s, with_url.clone(), entity, Some(b"subido")).await,
        ("upload", Some(b"subido".to_vec()))
    );
    // Without upload, the profile's URL stays (engine downloads it).
    assert_eq!(pick(&s, with_url, entity, None).await, ("profile", None));
    // The entity's logo of the effective kind ("" = firma).
    assert_eq!(
        pick(&s, style(""), entity, None).await,
        ("tenant", Some(b"entidad-firma".to_vec()))
    );
    // None of that kind, or no entity: server default.
    assert_eq!(
        pick(&s, style("recibido"), entity, None).await,
        ("default", None)
    );
    assert_eq!(
        pick(&s, style("firma"), LogoOwner::Default, None).await,
        ("default", None)
    );
    // An entity run never picks a system's own logo; the key path still does, before the entity's.
    assert_eq!(
        pick(&s, style("recibido"), LogoOwner::Key(&ka), None).await,
        ("system", Some(b"sistema-recibido".to_vec()))
    );
    assert_eq!(
        pick(&s, style("firma"), LogoOwner::Key(&ka), None).await,
        ("tenant", Some(b"entidad-firma".to_vec()))
    );
}

#[tokio::test]
async fn certificate_choice_for_an_entity() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let older = cert(&s, &a, "20", true).await;
    let newest = cert(&s, &a, "21", true).await;
    let real = cert(&s, &a, "22", false).await;
    let foreign = cert(&s, &b, "23", true).await;
    let builtin: (&[u8], &str) = (b"builtin", "x");
    let t = Some(a.id.as_str());

    // No certificate_id: the entity's newest active test cert.
    let c = s.test_certificate_in(t, None, None, builtin).await.unwrap();
    assert_eq!(
        (c.id.as_deref(), c.pfx.as_slice(), c.password.as_str()),
        (Some(newest.id.as_str()), &b"21"[..], "clave-21")
    );
    let c = s
        .test_certificate_in(t, Some(&older.id), None, builtin)
        .await
        .unwrap();
    assert_eq!(c.id, Some(older.id.clone()));
    // Never a real, foreign or entity-less one.
    forbidden(
        s.test_certificate_in(t, Some(&real.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    forbidden(
        s.test_certificate_in(t, Some(&foreign.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    forbidden(
        s.test_certificate_in(None, Some(&older.id), None, builtin)
            .await
            .map_err(Into::into),
    );
    invalid(
        s.test_certificate_in(t, Some("nope"), None, builtin)
            .await
            .map_err(Into::into),
    );
}

#[tokio::test]
async fn console_sign_rejects_bad_input_before_signing() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let kb = key(&s, Some(&b)).await;
    let foreign = profile(&s, Some(&kb), "De B").await;
    let c = cert(&s, &a, "30", true).await;
    let builtin: (&[u8], &str) = (b"builtin", "x");
    let base = || ConsoleSign {
        pdf: A4.to_vec(),
        tenant: Some(a.slug.clone()),
        ..Default::default()
    };
    let run = |req: ConsoleSign| {
        let s = &s;
        async move {
            s.console_test_sign(req, builtin)
                .await
                .map(|r| r.filename)
                .map_err(DomainError::from)
        }
    };

    assert!(
        invalid(
            run(ConsoleSign {
                pdf: b"hola".to_vec(),
                ..base()
            })
            .await
        )
        .contains("PDF")
    );
    let mut big = b"%PDF-1.7\n".to_vec();
    big.resize(MAX_CONSOLE_PDF_BYTES + 1, b' ');
    assert!(invalid(run(ConsoleSign { pdf: big, ..base() }).await).contains("20 MB"));
    let bad_logo = ConsoleSign {
        logo_png: Some(b"GIF89a".to_vec()),
        ..base()
    };
    assert!(invalid(run(bad_logo).await).contains("PNG"));
    let no_tenant = ConsoleSign {
        tenant: None,
        certificate_id: Some(c.id.clone()),
        ..base()
    };
    assert!(invalid(run(no_tenant).await).contains("tenant"));
    let unknown = ConsoleSign {
        tenant: Some("zzzzzzzzzzzzzzzzzz".into()),
        ..base()
    };
    assert!(matches!(run(unknown).await, Err(DomainError::NotFound(_))));
    let foreign_profile = ConsoleSign {
        profile_id: Some(foreign.id.clone()),
        ..base()
    };
    forbidden(run(foreign_profile).await);
    let bad_style = ConsoleSign {
        stamp_style: Some("sello".into()),
        ..base()
    };
    invalid(run(bad_style).await);
    let bad_mode = ConsoleSign {
        layout: TestLayout {
            page_mode: Some("todas".into()),
            ..Default::default()
        },
        ..base()
    };
    assert!(invalid(run(bad_mode).await).contains("page_mode"));
    // The same profile is fine for its own entity.
    s.console_profile(Some(&b.id), &foreign.id).await.unwrap();
    let global = profile(&s, None, "Global").await;
    s.console_profile(None, &global.id).await.unwrap();
    forbidden(s.console_profile(None, &foreign.id).await);
}
