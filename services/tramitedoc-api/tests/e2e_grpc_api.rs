//! End-to-end server gRPC on the same port as the REST API.

mod common;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use td_proto::v1::admin_service_client::AdminServiceClient;
use td_proto::v1::document_service_client::DocumentServiceClient;
use td_proto::v1::signing_service_client::SigningServiceClient;
use td_proto::v1::system_service_client::SystemServiceClient;
use td_proto::v1::*;
use tonic::{Code, Request};

const ADMIN: &str = "admin-token";

fn with<T>(token: &str, msg: T) -> Request<T> {
    let mut r = Request::new(msg);
    r.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    r
}

fn pdf(name: &str) -> Vec<u8> {
    std::fs::read(common::repo_root().join("testdata/pdf").join(name)).unwrap()
}

fn sign_request(document: document_source::Source, pfx: Vec<u8>) -> SignDocumentRequest {
    SignDocumentRequest {
        document: Some(DocumentSource {
            source: Some(document),
            filename: "oficio.pdf".into(),
        }),
        signer: Some(SignerRef {
            signer: Some(signer_ref::Signer::Pkcs12(Pkcs12Signer {
                source: Some(pkcs12_signer::Source::Content(pfx)),
                password: "prueba123".into(),
            })),
        }),
        appearance: Some(sign_document_request::Appearance::Standard(
            StandardAppearance {
                position: None,
                pages: Some(PageSelection {
                    mode: PageMode::First.into(),
                    pages: vec![],
                }),
            },
        )),
        position_title: "Gerente General".into(),
        reason: "Aprobación".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn grpc_on_the_api_port() {
    let www = common::serve_www().await;
    let base = common::spawn(common::test_server(Arc::new(MemoryKeys::default()))).await;
    let pfx = std::fs::read(common::repo_root().join("testdata/pki/fir.p12")).unwrap();

    // No credential: service info.
    let info = SystemServiceClient::connect(base.clone())
        .await
        .unwrap()
        .get_info(GetInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.mode, "api");
    assert!(info.documents_path.is_empty());

    // Administration: admin JWT.
    let mut admin = AdminServiceClient::connect(base.clone()).await.unwrap();
    let err = admin
        .create_api_key(CreateApiKeyRequest {
            name: "SGD".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    let err = admin
        .list_api_keys(with("user-token", ListApiKeysRequest {}))
        .await
        .unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (Code::PermissionDenied, "Se requiere rol admin")
    );
    let created = admin
        .create_api_key(with(
            ADMIN,
            CreateApiKeyRequest {
                name: "SGD Backend".into(),
                check_domains: false,
                expires_at: None,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let key = created.secret.clone();
    let key_id = created.api_key.unwrap().id;
    assert!(key.starts_with("tda_") && key.len() == 68);

    // Signing: document and PFX as bytes (previously URL only).
    let mut signing = SigningServiceClient::connect(base.clone()).await.unwrap();
    let req = sign_request(
        document_source::Source::Content(pdf("a4-1p.pdf")),
        pfx.clone(),
    );
    let err = signing
        .sign_document(with("tda_nope", req.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (Code::Unauthenticated, "API key inválida o inactiva")
    );
    let signed = signing
        .sign_document(with(&key, req.clone()))
        .await
        .unwrap()
        .into_inner();
    let doc = signed.document.clone().unwrap();
    assert!(doc.content.starts_with(b"%PDF"));
    assert_eq!(doc.filename, "oficio[F].pdf");
    assert!(doc.path.is_empty(), "el servidor no guarda archivos");
    assert_eq!(signed.field_names, ["FirmaDigital1"]);
    assert_eq!(signed.level(), PadesLevel::BB);

    // By URL too.
    let by_url = signing
        .sign_document(with(
            &key,
            sign_request(
                document_source::Source::Url(format!("{}/a4-3p.pdf", www.base)),
                pfx.clone(),
            ),
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(by_url.pages_stamped, 1);

    // Desktop-only features are rejected.
    let mut local = req.clone();
    local.document.as_mut().unwrap().source =
        Some(document_source::Source::LocalPath("/etc/passwd".into()));
    let err = signing.sign_document(with(&key, local)).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let mut cert = req.clone();
    cert.signer = Some(SignerRef {
        signer: Some(signer_ref::Signer::Certificate(CertificateSigner {
            certificate_id: "dnie".into(),
            pin: "1234".into(),
        })),
    });
    assert_eq!(
        signing
            .sign_document(with(&key, cert))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Validation of the signed PDF.
    let mut documents = DocumentServiceClient::connect(base.clone()).await.unwrap();
    let v = documents
        .validate_document(with(
            &key,
            ValidateDocumentRequest {
                document: Some(DocumentSource {
                    source: Some(document_source::Source::Content(doc.content.clone())),
                    filename: String::new(),
                }),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(v.valid);
    assert!(v.signatures[0].intact && v.signatures[0].trusted);
    let list = documents
        .list_signatures(with(
            &key,
            ListSignaturesRequest {
                document: Some(DocumentSource {
                    source: Some(document_source::Source::Content(doc.content)),
                    filename: String::new(),
                }),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.signatures[0].dni, "12345678");

    // With check_domains, a PFX given as bytes has no domain: rejected.
    admin
        .update_api_key(with(
            ADMIN,
            UpdateApiKeyRequest {
                id: key_id.clone(),
                check_domains: Some(true),
                ..Default::default()
            },
        ))
        .await
        .unwrap();
    let err = signing
        .sign_document(with(&key, req.clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    admin
        .add_allowed_domain(with(
            ADMIN,
            AddAllowedDomainRequest {
                api_key_id: key_id.clone(),
                domain: "Files.Example.PE".into(),
            },
        ))
        .await
        .unwrap();
    let got = admin
        .get_api_key(with(ADMIN, GetApiKeyRequest { id: key_id.clone() }))
        .await
        .unwrap()
        .into_inner()
        .api_key
        .unwrap();
    assert_eq!(got.allowed_domains, ["files.example.pe"]);
    assert!(got.last_used_at.is_some());

    // Paginated audit: two successful signatures; the domain-rule rejection isn't logged (as in 1.x).
    let page = admin
        .list_audit_entries(with(
            ADMIN,
            ListAuditEntriesRequest {
                page_size: 1,
                page_token: String::new(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.next_page_token, "1");
    let rest = admin
        .list_audit_entries(with(
            ADMIN,
            ListAuditEntriesRequest {
                page_size: 10,
                page_token: page.next_page_token,
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rest.entries.len(), 1);
    assert!(rest.next_page_token.is_empty());
    assert!(
        page.entries
            .iter()
            .chain(&rest.entries)
            .all(|e| e.success && e.api_key_name == "SGD Backend" && e.pdf_sha256.len() == 64)
    );

    // Revoked: no longer valid.
    admin
        .revoke_api_key(with(ADMIN, RevokeApiKeyRequest { id: key_id.clone() }))
        .await
        .unwrap();
    let err = admin
        .revoke_api_key(with(ADMIN, RevokeApiKeyRequest { id: key_id }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(
        signing
            .sign_document(with(&key, req))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );

    // Standard health and unknown REST routes on the same port.
    let channel = tonic::transport::Endpoint::from_shared(base.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut health = tonic_health::pb::health_client::HealthClient::new(channel);
    let status = health
        .check(tonic_health::pb::HealthCheckRequest {
            service: "tramitedoc.v1.SigningService".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .status;
    assert_eq!(
        status,
        tonic_health::pb::health_check_response::ServingStatus::Serving as i32
    );
    let resp = reqwest::get(format!("{base}/api/no-existe")).await.unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text().await.unwrap(), r#"{"detail":"Not Found"}"#);
}
