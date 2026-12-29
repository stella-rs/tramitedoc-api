//! SGD templates with the memory repos: catalog push, bootstrap import, sync state, one sample per type, preview guide.

use api_domain::*;

use super::test_fixtures::{A4, forbidden, invalid, key, profile, sample, server, tenant};
use super::*;

mod samples;
mod testing;

pub(crate) const DOCX: &[u8] = include_bytes!("../../../test/docx/minimal.docx");
const NOT_WORD: &[u8] = include_bytes!("../../../test/docx/not-word.zip");

fn ty(code: &str, sha: Option<&str>) -> SgdTypeInput {
    SgdTypeInput {
        code: code.into(),
        name: format!("Tipo {code}"),
        group: "G1".into(),
        active: true,
        template_sha256: sha.map(Into::into),
    }
}

fn sha_of(bytes: &[u8]) -> String {
    use sha2::Digest;
    super::keys::hex(&sha2::Sha256::digest(bytes))
}

fn codes(v: &[TenantTemplate]) -> Vec<&str> {
    v.iter().map(|t| t.doc_type_code.as_str()).collect()
}

#[test]
fn docx_validation() {
    validate_docx(DOCX).unwrap();
    assert!(invalid(validate_docx(NOT_WORD)).contains("word/document.xml"));
    assert!(invalid(validate_docx(A4)).contains("Word"));
    assert!(invalid(validate_docx(&DOCX[..DOCX.len() - 10])).contains("ilegible"));
    let mut big = DOCX.to_vec();
    big.resize(MAX_TEMPLATE_BYTES + 1, 0);
    assert!(invalid(validate_docx(&big)).contains("10 MB"));
}

#[tokio::test]
async fn catalog_replace_and_import_list() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    let legacy = key(&s, None).await;
    let sha = "a".repeat(64);
    forbidden(s.sgd_replace_catalog(&legacy, vec![]).await);

    // Both reported templates are missing in tramitedoc: import candidates, by code.
    let first = s
        .sgd_replace_catalog(
            &k,
            vec![
                ty("OFI", Some(&sha)),
                ty("MEM", Some(&sha)),
                ty("CAR", None),
            ],
        )
        .await
        .unwrap();
    assert!(first.templates.is_empty());
    assert_eq!(first.import, ["MEM", "OFI"]);

    s.put_tenant_template(&t.slug, "OFI", DOCX.to_vec(), None)
        .await
        .unwrap();
    // MEM is dropped (unlisted), CAR now reports one; OFI is served from tramitedoc.
    let second = s
        .sgd_replace_catalog(&k, vec![ty(" OFI ", Some(&sha)), ty("CAR", Some(&sha))])
        .await
        .unwrap();
    assert_eq!(codes(&second.templates), ["OFI"]);
    assert_eq!(second.import, ["CAR"]);
    let catalog: Vec<String> = s
        .sgd_templates
        .catalog(&t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.code)
        .collect();
    assert_eq!(catalog, ["CAR", "OFI"]);

    // Input rules.
    let too_many = (0..=MAX_SGD_TYPES)
        .map(|i| ty(&format!("T{i}"), None))
        .collect();
    assert!(invalid(s.sgd_replace_catalog(&k, too_many).await).contains("500"));
    assert!(
        invalid(
            s.sgd_replace_catalog(&k, vec![ty("A", None), ty("A ", None)])
                .await
        )
        .contains("duplicado")
    );
    invalid(s.sgd_replace_catalog(&k, vec![ty("", None)]).await);
    invalid(s.sgd_replace_catalog(&k, vec![ty("X", Some("zz"))]).await);
    let long_name = SgdTypeInput {
        name: "n".repeat(201),
        ..ty("X", None)
    };
    invalid(s.sgd_replace_catalog(&k, vec![long_name]).await);
    // A failed push leaves the catalog untouched.
    assert_eq!(s.sgd_templates.catalog(&t.id).await.unwrap().len(), 2);
    // Empty name falls back to the code.
    let unnamed = SgdTypeInput {
        name: " ".into(),
        ..ty("SIN", None)
    };
    s.sgd_replace_catalog(&k, vec![unnamed]).await.unwrap();
    assert_eq!(
        s.sgd_templates
            .get_type(&t.id, "SIN")
            .await
            .unwrap()
            .unwrap()
            .name,
        "SIN"
    );
}

#[tokio::test]
async fn bootstrap_import_only_when_missing() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    s.sgd_replace_catalog(&k, vec![ty("OFI", None), ty("MEM", None)])
        .await
        .unwrap();

    match s
        .sgd_import_template(&k, "NOPE", DOCX.to_vec(), None, None)
        .await
    {
        Err(DomainError::NotFound(m)) => assert_eq!(m, TYPE_NOT_IN_CATALOG),
        other => panic!("se esperaba NotFound: {other:?}"),
    }
    invalid(
        s.sgd_import_template(&k, "OFI", NOT_WORD.to_vec(), None, None)
            .await,
    );
    let imported = s
        .sgd_import_template(&k, "OFI", DOCX.to_vec(), Some("Oficio".into()), None)
        .await
        .unwrap();
    assert!(imported.1);
    let imported = imported.0;
    assert_eq!(
        (
            imported.source.as_str(),
            imported.filename.as_str(),
            imported.sha256.clone()
        ),
        ("sgd", "Oficio.docx", sha_of(DOCX))
    );
    match s
        .sgd_import_template(&k, "OFI", DOCX.to_vec(), None, None)
        .await
    {
        Err(DomainError::Conflict(m)) => assert_eq!(m, TEMPLATE_EXISTS),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
    // The SGD updates it with the version it downloaded; a stale or malformed base is refused.
    let v2 = [DOCX, b"\n"].concat();
    let (updated, created) = s
        .sgd_import_template(
            &k,
            "OFI",
            v2.clone(),
            None,
            Some(sha_of(DOCX).to_uppercase()),
        )
        .await
        .unwrap();
    assert!(!created);
    assert_eq!(updated.sha256, sha_of(&v2));
    match s
        .sgd_import_template(&k, "OFI", DOCX.to_vec(), None, Some(sha_of(DOCX)))
        .await
    {
        Err(DomainError::Conflict(m)) => assert_eq!(m, TEMPLATE_CHANGED),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
    assert!(
        invalid(
            s.sgd_import_template(&k, "OFI", DOCX.to_vec(), None, Some("abc".into()))
                .await
        )
        .contains("base_sha256")
    );
    // A base for a type tramitedoc has no template for is a conflict too (nothing is created).
    match s
        .sgd_import_template(&k, "MEM", DOCX.to_vec(), None, Some(sha_of(DOCX)))
        .await
    {
        Err(DomainError::Conflict(m)) => assert_eq!(m, TEMPLATE_CHANGED),
        other => panic!("se esperaba Conflict: {other:?}"),
    }
    assert!(s.sgd_template(&k, "MEM").await.is_err());
    // The console can replace it too: an admin upload sets source "console".
    let replaced = s
        .put_tenant_template(&t.id, "OFI", DOCX.to_vec(), None)
        .await
        .unwrap();
    assert_eq!(
        (replaced.source.as_str(), replaced.filename.as_str()),
        ("console", "OFI.docx")
    );
    // Admin uploads also need the type in the catalog.
    match s
        .put_tenant_template(&t.id, "NOPE", DOCX.to_vec(), None)
        .await
    {
        Err(DomainError::NotFound(m)) => assert_eq!(m, TYPE_NOT_IN_CATALOG),
        other => panic!("se esperaba NotFound: {other:?}"),
    }
    let (meta, bytes) = s.sgd_template(&k, "OFI").await.unwrap();
    assert_eq!((meta.source.as_str(), bytes.as_slice()), ("console", DOCX));
    assert!(matches!(
        s.sgd_template(&k, "MEM").await,
        Err(DomainError::NotFound(_))
    ));
}

#[tokio::test]
async fn in_sync_and_orphans() {
    let s = server();
    let t = tenant(&s, "GORE").await;
    let k = key(&s, Some(&t)).await;
    let docx_sha = sha_of(DOCX);
    s.sgd_replace_catalog(
        &k,
        vec![
            ty("OFI", Some(&docx_sha)),
            ty("CAR", Some(&"b".repeat(64))),
            ty("MEM", None),
            ty("INF", None),
            ty("OLD", None),
        ],
    )
    .await
    .unwrap();
    for code in ["OFI", "CAR", "MEM", "OLD"] {
        s.put_tenant_template(&t.id, code, DOCX.to_vec(), None)
            .await
            .unwrap();
    }
    // OLD disappears from the SGD: its template stays as an orphan.
    s.sgd_replace_catalog(
        &k,
        vec![
            ty("OFI", Some(&docx_sha)),
            ty("CAR", Some(&"b".repeat(64))),
            ty("MEM", None),
            ty("INF", None),
        ],
    )
    .await
    .unwrap();
    let view = s.tenant_document_types(&t.slug).await.unwrap();
    let sync: Vec<(&str, bool, bool)> = view
        .types
        .iter()
        .map(|v| (v.doc_type.code.as_str(), v.template.is_some(), v.in_sync))
        .collect();
    assert_eq!(
        sync,
        [
            ("CAR", true, false),
            ("INF", false, false),
            ("MEM", true, false),
            ("OFI", true, true),
        ]
    );
    assert_eq!(codes(&view.orphans), ["OLD"]);
    assert!(view.catalog_updated_at.is_some());
    // Orphans can still be deleted; a second delete is NotFound.
    s.delete_tenant_template(&t.id, "OLD").await.unwrap();
    assert!(matches!(
        s.delete_tenant_template(&t.id, "OLD").await,
        Err(DomainError::NotFound(_))
    ));
    // The SGD pulls only catalog types.
    let pulled: Vec<String> = s
        .sgd_template_list(&k)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.template.doc_type_code)
        .collect();
    assert_eq!(pulled, ["CAR", "MEM", "OFI"]);
}
