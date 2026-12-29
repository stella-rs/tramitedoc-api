//! One sample PDF per catalog type.

use super::*;

#[tokio::test]
async fn one_sample_per_type() {
    let s = server();
    let (a, b) = (tenant(&s, "GOREA").await, tenant(&s, "GOREB").await);
    let (ka, kb) = (key(&s, Some(&a)).await, key(&s, Some(&b)).await);
    s.sgd_replace_catalog(&ka, vec![ty("OFI", None), ty("MEM", None)])
        .await
        .unwrap();
    s.sgd_replace_catalog(&kb, vec![ty("OFI", None)])
        .await
        .unwrap();
    let typed = |name: &str, code: &str| NewSample {
        doc_type_code: Some(code.into()),
        ..sample(name, None, Some("firma"))
    };

    let first = s
        .create_sample(&a.id, typed("Oficio", "OFI"))
        .await
        .unwrap();
    assert_eq!(first.doc_type_code.as_deref(), Some("OFI"));
    match s.create_sample(&a.id, typed("Otro", "OFI")).await {
        Err(DomainError::Conflict(m)) => assert_eq!(m, DOC_TYPE_TAKEN),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
    assert_eq!(
        invalid(s.create_sample(&a.id, typed("X", "NOPE")).await),
        TYPE_NOT_IN_CATALOG
    );
    // Same type in another entity is fine.
    s.create_sample(&b.id, typed("Oficio", "OFI"))
        .await
        .unwrap();

    let second = s
        .create_sample(&a.id, sample("Memo", None, None))
        .await
        .unwrap();
    assert_eq!(second.doc_type_code, None);
    let link = |code: Option<&str>| TenantSampleUpdate {
        doc_type_code: Some(code.map(Into::into)),
        ..Default::default()
    };
    assert!(matches!(
        s.update_sample(&a.id, &second.id, link(Some("OFI"))).await,
        Err(DomainError::Conflict(_))
    ));
    // Re-linking a sample to its own type is not a conflict.
    s.update_sample(&a.id, &first.id, link(Some("OFI")))
        .await
        .unwrap();
    invalid(s.update_sample(&a.id, &second.id, link(Some("NOPE"))).await);
    // null unlinks, freeing the type.
    let unlinked = s.update_sample(&a.id, &first.id, link(None)).await.unwrap();
    assert_eq!(unlinked.doc_type_code, None);
    let moved = s
        .update_sample(&a.id, &second.id, link(Some("OFI")))
        .await
        .unwrap();
    assert_eq!(moved.doc_type_code.as_deref(), Some("OFI"));
}
