//! One sample PDF per catalog type and the guide the preview signs it with.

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

#[tokio::test]
async fn preview_uses_sample_guide() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    let own = profile(&s, Some(&k), "Oficios").await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None), ty("CAR", None), ty("MEM", None)])
        .await
        .unwrap();
    for code in ["OFI", "CAR", "MEM"] {
        s.put_tenant_template(&t.id, code, DOCX.to_vec(), None)
            .await
            .unwrap();
    }
    s.create_sample(
        &t.id,
        NewSample {
            doc_type_code: Some("OFI".into()),
            ..sample("Oficio", Some(&own), Some("recibido"))
        },
    )
    .await
    .unwrap();
    s.create_sample(
        &t.id,
        NewSample {
            doc_type_code: Some("CAR".into()),
            ..sample("Carta", None, Some("solo_logo"))
        },
    )
    .await
    .unwrap();

    // The profile wins over the sample's style; without a profile, its style.
    let (sample_ofi, pdf, guide) = s.preview_input(&t.id, "OFI").await.unwrap();
    assert_eq!(
        (
            sample_ofi.name.as_str(),
            pdf.as_slice() == A4,
            guide.profile.map(|p| p.id),
            guide.stamp_style.as_str()
        ),
        ("Oficio", true, Some(own.id.clone()), "")
    );
    let (_, _, guide) = s.preview_input(&t.id, "CAR").await.unwrap();
    assert_eq!(
        (guide.profile.is_none(), guide.stamp_style.as_str()),
        (true, "solo_logo")
    );
    match s.preview_input(&t.id, "MEM").await {
        Err(DomainError::NotFound(m)) => assert_eq!(m, "Sin PDF de prueba para este tipo"),
        other => panic!("se esperaba NotFound: {other:?}"),
    }
    // What the SGD sees: the guide and whether there is a sample.
    let list = s.sgd_template_list(&k).await.unwrap();
    let summary: Vec<(&str, bool, Option<TypeGuide>)> = list
        .iter()
        .map(|i| {
            (
                i.template.doc_type_code.as_str(),
                i.has_sample,
                i.guide.clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "CAR",
                true,
                Some(TypeGuide {
                    profile_id: None,
                    profile_name: None,
                    stamp_style: Some("solo_logo".into())
                })
            ),
            ("MEM", false, None),
            (
                "OFI",
                true,
                Some(TypeGuide {
                    profile_id: Some(own.id.clone()),
                    profile_name: Some("Oficios".into()),
                    stamp_style: Some("recibido".into())
                })
            ),
        ]
    );
    // A deleted profile is skipped: back to the sample's style.
    s.profiles.delete(&own.id).await.unwrap();
    let (_, _, guide) = s.preview_input(&t.id, "OFI").await.unwrap();
    assert_eq!(
        (guide.profile.is_none(), guide.stamp_style.as_str()),
        (true, "recibido")
    );
}
