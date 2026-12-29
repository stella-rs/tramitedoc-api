//! Type guides and the PDF generated from each template.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;
use crate::memory::StaticConverter;

fn with_converter(pdf: &[u8]) -> (ServerUseCases, Arc<StaticConverter>) {
    let converter = Arc::new(StaticConverter {
        pdf: pdf.to_vec(),
        ..Default::default()
    });
    let mut s = server();
    s.converter = converter.clone();
    (s, converter)
}

#[tokio::test]
async fn pdf_is_converted_once_per_template_version() {
    let (s, converter) = with_converter(A4);
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None), ty("MEM", None)])
        .await
        .unwrap();
    let upload =
        |docx: Vec<u8>| s.put_tenant_template(&t.id, "OFI", docx, Some("Oficio.docx".into()));
    upload(DOCX.to_vec()).await.unwrap();

    let doc = s.template_pdf(&t.slug, " OFI ").await.unwrap();
    assert_eq!(
        (doc.filename.as_str(), doc.pages, doc.pdf.as_slice() == A4),
        ("Oficio.pdf", 3, true)
    );
    s.template_pdf(&t.id, "OFI").await.unwrap();
    assert_eq!(converter.calls.load(Ordering::SeqCst), 1);

    // Another DOCX (a ZIP comment changes its SHA): converted again.
    let mut other = DOCX.to_vec();
    let n = other.len();
    other[n - 2] = 1;
    other.push(b'x');
    upload(other).await.unwrap();
    s.template_pdf(&t.id, "OFI").await.unwrap();
    assert_eq!(converter.calls.load(Ordering::SeqCst), 2);

    match s.template_pdf(&t.id, "MEM").await {
        Err(DomainError::NotFound(m)) => assert_eq!(m, "Plantilla no encontrada"),
        other => panic!("se esperaba NotFound: {other:?}"),
    }
}

#[tokio::test]
async fn converter_problems_are_not_stored() {
    let (mut s, _) = with_converter(b"esto no es un PDF");
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None)])
        .await
        .unwrap();
    s.put_tenant_template(&t.id, "OFI", DOCX.to_vec(), None)
        .await
        .unwrap();
    assert!(matches!(
        s.template_pdf(&t.id, "OFI").await,
        Err(DomainError::UnsupportedDocument(_))
    ));
    assert!(s.sgd_template_list(&k).await.unwrap()[0].has_sample);

    // Without a converter: nothing to preview, and it says what is missing.
    s.converter = Arc::new(crate::memory::DisabledConverter);
    match s.template_pdf(&t.id, "OFI").await {
        Err(DomainError::Unavailable(m)) => assert!(m.contains("APP__CONVERTER__URL")),
        other => panic!("se esperaba Unavailable: {other:?}"),
    }
    assert!(!s.sgd_template_list(&k).await.unwrap()[0].has_sample);
}

#[tokio::test]
async fn preview_uses_the_type_stamp_and_its_position() {
    let (s, _) = with_converter(A4);
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    // `ty` names it "Tipo OFI": a profile with that name no longer applies.
    let named = profile(&s, None, "SGD · Tipo Ofi").await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None), ty("CAR", None)])
        .await
        .unwrap();
    for code in ["OFI", "CAR"] {
        s.put_tenant_template(&t.id, code, DOCX.to_vec(), None)
            .await
            .unwrap();
    }
    let set = |code: &'static str, style: Option<&'static str>| {
        let (s, id) = (s.clone(), t.id.clone());
        async move { s.set_type_guide(&id, code, None, style).await }
    };
    let place = |style: &'static str, x: f64, pages: Vec<i64>| {
        let (s, id) = (s.clone(), t.id.clone());
        async move {
            let input = crate::StampInput {
                page_mode: if pages.is_empty() { "last" } else { "list" }.into(),
                pages,
                stamp_x: x,
                stamp_y: 0.2,
                locked: false,
                version: None,
            };
            s.put_tenant_stamp(&id, "OFI", style, input, "admin")
                .await
                .unwrap();
        }
    };
    let shown = |code: &'static str| {
        let (s, k) = (s.clone(), k.clone());
        async move {
            let (_, g) = s.preview_input(&k, code).await.unwrap();
            assert!(g.profile.is_none());
            let l = g.layout;
            (g.stamp_style, l.stamp_x, l.page_mode, l.pages)
        }
    };

    // No guide, no position: firma where the engine puts it.
    assert_eq!(shown("OFI").await, (String::new(), 0.0, None, vec![]));
    place("firma", 0.6, vec![]).await;
    place("visto_bueno", 0.1, vec![1, 3]).await;
    assert_eq!(
        shown("OFI").await,
        (String::new(), 0.6, Some("last".into()), vec![])
    );
    // Another stamp takes its own position; another type is not affected.
    let g = set("OFI", Some("visto_bueno")).await.unwrap().unwrap();
    assert_eq!(g.stamp_style, "visto_bueno");
    assert_eq!(
        shown("OFI").await,
        ("visto_bueno".into(), 0.1, Some("list".into()), vec![1, 3])
    );
    assert_eq!(shown("CAR").await, (String::new(), 0.0, None, vec![]));
    // The style a test asks for brings its position.
    let (_, linked) = s.type_test_for_key(&k, "OFI").await.unwrap();
    let g = s.test_guide(&k, None, Some("firma"), Some(&linked)).await;
    assert_eq!(g.unwrap().layout.stamp_x, 0.6);

    // The guide shows up for the SGD and survives the type leaving the catalog and coming back.
    let guides = |s: ServerUseCases, k: ApiKey| async move {
        let list = s.sgd_template_list(&k).await.unwrap();
        list.into_iter()
            .map(|i| i.guide.map(|g| g.stamp_style))
            .collect::<Vec<_>>()
    };
    let expected = [None, Some("visto_bueno".to_string())];
    assert_eq!(guides(s.clone(), k.clone()).await, expected);
    for types in [
        vec![ty("CAR", None)],
        vec![ty("CAR", None), ty("OFI", None)],
    ] {
        s.sgd_replace_catalog(&k, types).await.unwrap();
    }
    assert_eq!(guides(s.clone(), k.clone()).await, expected);

    assert_eq!(set("OFI", Some(" ")).await.unwrap(), None);
    invalid(set("CAR", Some("sello")).await);
    invalid(s.set_type_guide(&t.id, "CAR", Some(&named.id), None).await);
    assert!(matches!(
        set("NOPE", Some("firma")).await,
        Err(DomainError::NotFound(_))
    ));
}

#[tokio::test]
async fn uploaded_pdf_replaces_the_generated_one() {
    let (mut s, converter) = with_converter(A4);
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None), ty("MEM", None)])
        .await
        .unwrap();
    s.put_tenant_template(&t.id, "OFI", DOCX.to_vec(), Some("Oficio.docx".into()))
        .await
        .unwrap();
    for name in ["Oficio guías.pdf", "Oficio v2"] {
        let up = s.put_type_pdf(&t.id, "OFI", A4.to_vec(), Some(name)).await;
        assert_eq!(up.unwrap().doc_type_code.as_deref(), Some("OFI"));
    }
    assert_eq!(s.list_samples(&t.id).await.unwrap().len(), 1);
    let doc = s.template_pdf(&t.id, "OFI").await.unwrap();
    assert_eq!(
        (doc.filename.as_str(), doc.docx_sha256, doc.pages),
        ("Oficio v2.pdf", None, 3)
    );
    assert_eq!(converter.calls.load(Ordering::SeqCst), 0);
    // It needs neither a converter nor a DOCX.
    s.put_type_pdf(&t.id, "MEM", A4.to_vec(), None)
        .await
        .unwrap();
    assert!(s.template_pdf(&t.id, "MEM").await.is_ok());
    s.converter = Arc::new(crate::memory::DisabledConverter);
    assert!(s.sgd_template_list(&k).await.unwrap()[0].has_sample);
    s.converter = converter.clone();

    invalid(s.put_type_pdf(&t.id, "OFI", b"no".to_vec(), None).await);
    assert!(matches!(
        s.put_type_pdf(&t.id, "NOPE", A4.to_vec(), None).await,
        Err(DomainError::NotFound(_))
    ));
    s.delete_type_pdf(&t.id, "OFI").await.unwrap();
    assert!(matches!(
        s.delete_type_pdf(&t.id, "OFI").await,
        Err(DomainError::NotFound(_))
    ));
    let doc = s.template_pdf(&t.id, "OFI").await.unwrap();
    assert_eq!(doc.filename, "Oficio.pdf");
}
