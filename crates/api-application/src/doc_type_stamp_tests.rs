//! Stamp position per document type with the memory repos: validation, versions, who may edit, and
//! how it merges into a signing request.

use api_domain::*;
use td_application::{SignKind, SignOptions};

use super::test_fixtures::{forbidden, invalid, key, server, tenant};
use super::*;

fn input(x: f64, y: f64) -> StampInput {
    StampInput {
        page_mode: "last".into(),
        pages: vec![],
        stamp_x: x,
        stamp_y: y,
        locked: false,
        version: None,
    }
}

fn catalog_type(code: &str) -> SgdTypeInput {
    SgdTypeInput {
        code: code.into(),
        name: format!("Tipo {code}"),
        group: "G1".into(),
        active: true,
        template_sha256: None,
    }
}

fn conflict<T: std::fmt::Debug>(r: Result<T>) {
    match r {
        Err(DomainError::Conflict(m)) => assert_eq!(m, STAMP_VERSION_CONFLICT),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
}

fn not_found<T: std::fmt::Debug>(r: Result<T>) {
    assert!(matches!(r, Err(DomainError::NotFound(_))), "{r:?}");
}

#[tokio::test]
async fn edited_from_both_sides_with_versions() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![catalog_type("OFI")])
        .await
        .unwrap();

    // Only catalog types.
    not_found(s.sgd_put_stamp(&k, "XYZ", "firma", input(0.6, 0.1)).await);

    // The SGD creates it (version 1), the console changes it with the version it read (2).
    let v1 = s
        .sgd_put_stamp(&k, " OFI ", "FIRMA", input(0.6, 0.1))
        .await
        .unwrap();
    assert_eq!((v1.version, v1.stamp_style.as_str()), (1, "firma"));
    assert_eq!(v1.updated_by, format!("sgd:{}", k.id));
    let v2 = s
        .put_tenant_stamp(
            &t.slug,
            "OFI",
            "firma",
            StampInput {
                version: Some(1),
                locked: true,
                ..input(0.7, 0.2)
            },
            "admin-1",
        )
        .await
        .unwrap();
    assert_eq!((v2.version, v2.locked), (2, true));
    assert_eq!(v2.updated_by, "console:admin-1");

    // The SGD still holds version 1: refused, nothing changes.
    conflict(
        s.sgd_put_stamp(
            &k,
            "OFI",
            "firma",
            StampInput {
                version: Some(1),
                ..input(0.1, 0.1)
            },
        )
        .await,
    );
    // A version for a stamp that does not exist yet is a conflict too.
    conflict(
        s.sgd_put_stamp(
            &k,
            "OFI",
            "visto_bueno",
            StampInput {
                version: Some(3),
                ..input(0.1, 0.1)
            },
        )
        .await,
    );
    let list = s.sgd_stamps(&k).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].stamp_x, list[0].version), (0.7, 2));
    assert_eq!(s.tenant_stamps(&t.id).await.unwrap(), list);

    // Delete from the SGD; a second time is NotFound.
    s.sgd_delete_stamp(&k, "OFI", "firma").await.unwrap();
    not_found(s.delete_tenant_stamp(&t.slug, "OFI", "firma").await);

    // A key without an entity cannot edit.
    let legacy = key(&s, None).await;
    forbidden(
        s.sgd_put_stamp(&legacy, "OFI", "firma", input(0.5, 0.5))
            .await,
    );
}

#[tokio::test]
async fn input_rules() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![catalog_type("OFI")])
        .await
        .unwrap();
    let put = |i: StampInput, style: &'static str| {
        let s = s.clone();
        let k = k.clone();
        async move { s.sgd_put_stamp(&k, "OFI", style, i).await }
    };
    assert!(invalid(put(input(1.5, 0.1), "firma").await).contains("stamp_x"));
    assert!(invalid(put(input(0.1, -0.1), "firma").await).contains("stamp_y"));
    assert!(invalid(put(input(0.1, 0.1), "sello").await).contains("stamp_style"));
    let bad_mode = StampInput {
        page_mode: "some".into(),
        ..input(0.1, 0.1)
    };
    assert!(invalid(put(bad_mode, "firma").await).contains("page_mode"));
    let empty_list = StampInput {
        page_mode: "list".into(),
        ..input(0.1, 0.1)
    };
    assert!(invalid(put(empty_list, "firma").await).contains("al menos una"));
    let zero_page = StampInput {
        page_mode: "list".into(),
        pages: vec![0, 1],
        ..input(0.1, 0.1)
    };
    invalid(put(zero_page, "firma").await);

    // Pages are kept only for "list", sorted and without repeats.
    let listed = StampInput {
        page_mode: " LIST ".into(),
        pages: vec![3, 1, 3],
        ..input(0.1, 0.1)
    };
    let saved = put(listed, "visto_bueno").await.unwrap();
    assert_eq!(
        (saved.page_mode.as_str(), saved.pages),
        ("list", vec![1, 3])
    );
    let first = StampInput {
        page_mode: "first".into(),
        pages: vec![2],
        ..input(0.1, 0.1)
    };
    assert!(put(first, "visto_bueno").await.unwrap().pages.is_empty());
}

fn stamp(locked: bool) -> DocTypeStamp {
    DocTypeStamp {
        tenant_id: "t".into(),
        doc_type_code: "OFI".into(),
        stamp_style: "firma".into(),
        page_mode: "last".into(),
        pages: vec![],
        stamp_x: 0.6,
        stamp_y: 0.1,
        locked,
        version: 1,
        updated_by: String::new(),
        updated_at: 0,
    }
}

#[test]
fn merge_into_request() {
    // Unset request: takes the type's position and pages.
    let mut o = SignOptions::default();
    apply_doc_type_stamp(&mut o, SignKind::Document, &stamp(false));
    assert_eq!(
        (o.stamp_x, o.stamp_y, o.page_mode.as_str()),
        (0.6, 0.1, "last")
    );

    // Unlocked: the request's own position and pages win.
    let mut o = SignOptions {
        stamp_x: 0.2,
        stamp_y: 0.3,
        page_mode: "list".into(),
        pages: vec![2],
        ..Default::default()
    };
    apply_doc_type_stamp(&mut o, SignKind::Document, &stamp(false));
    assert_eq!(
        (o.stamp_x, o.page_mode.as_str(), o.pages.clone()),
        (0.2, "list", vec![2])
    );

    // Locked: the type wins.
    apply_doc_type_stamp(&mut o, SignKind::Document, &stamp(true));
    assert_eq!(
        (o.stamp_x, o.stamp_y, o.page_mode.as_str()),
        (0.6, 0.1, "last")
    );
    assert!(o.pages.is_empty());

    // The letterhead has no position.
    let mut m = SignOptions::default();
    apply_doc_type_stamp(&mut m, SignKind::Membrete, &stamp(true));
    assert_eq!((m.stamp_x, m.page_mode.as_str()), (0.0, ""));

    // Defaults when there is no profile.
    let mut d = SignOptions::default();
    fill_sign_defaults(&mut d);
    assert_eq!(
        (d.motivo.as_str(), d.page_mode.as_str()),
        ("Firma Digital", "all")
    );
}

#[tokio::test]
async fn lookup_by_request_style() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![catalog_type("OFI")])
        .await
        .unwrap();
    s.sgd_put_stamp(&k, "OFI", "visto_bueno", input(0.01, 0.8))
        .await
        .unwrap();

    let vb = SignOptions {
        visto_bueno: true,
        ..Default::default()
    };
    let found = s.stamp_for(&k, "OFI", &vb).await.unwrap().unwrap();
    assert_eq!(found.stamp_style, "visto_bueno");
    // Firma has no position configured; another type neither.
    assert!(
        s.stamp_for(&k, "OFI", &SignOptions::default())
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.stamp_for(&k, "MEM", &vb).await.unwrap().is_none());
    // An explicit style wins over the visto bueno flag.
    let styled = SignOptions {
        stamp_style: "Firma".into(),
        visto_bueno: true,
        ..Default::default()
    };
    assert_eq!(effective_style(&styled), "firma");

    let legacy = key(&s, None).await;
    assert!(invalid(s.stamp_for(&legacy, "OFI", &vb).await).contains("entidad"));
    invalid(s.stamp_for(&k, "A/B", &vb).await);
}
