//! `POST /api/sign-receipts`: a system without Zitadel reports a PDF signed with the agent; the API checks it and audits the declared user.

mod common;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use td_application::{SignKind, SignOptions};

async fn post(base: &str, path: &str, token: &str, body: Value) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn receipts_are_checked_and_audited_with_the_declared_user() {
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let engine = server.signing.clone();
    let base = common::spawn(server).await;
    let (_, created) = post(
        &base,
        "/api/admin/keys",
        "admin-token",
        json!({"name": "Mesa de partes"}),
    )
    .await;
    let key = created["key"].as_str().unwrap().to_string();

    let root = common::repo_root();
    let original = std::fs::read(root.join("testdata/pdf/a4-1p.pdf")).unwrap();
    let opts = SignOptions {
        filename: "a4-1p.pdf".into(),
        content: Some(original.clone()),
        pfx_content: Some(std::fs::read(root.join("testdata/pki/fir.p12")).unwrap()),
        pfx_password: "prueba123".into(),
        ..Default::default()
    };
    let signed = engine.sign(SignKind::Document, &opts).await.unwrap().bytes;
    let receipt = |dni: &str| json!({"content": STANDARD.encode(&signed), "user": {"id": "u7", "name": "Juan", "dni": dni}});

    let (s, v) = post(&base, "/api/sign-receipts", &key, receipt("12345678")).await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(
        (
            v["valid"].clone(),
            v["trusted"].clone(),
            v["dni_matches"].clone()
        ),
        (json!(true), json!(true), json!(true))
    );
    assert_eq!(v["signer"]["dni"], "12345678");

    let (s, v) = post(&base, "/api/sign-receipts", &key, receipt("87654321")).await;
    assert_eq!((s, v["dni_matches"].clone()), (201, json!(false)));

    let (s, _) = post(
        &base,
        "/api/sign-receipts",
        &key,
        json!({"content": STANDARD.encode(&original)}),
    )
    .await;
    assert_eq!(s, 422);

    let bytes = reqwest::Client::new()
        .get(format!("{base}/api/admin/audit"))
        .bearer_auth("admin-token")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let audit: Value = serde_json::from_slice(&bytes).unwrap();
    let rows = audit["audit"].as_array().unwrap();
    assert_eq!(rows[0]["action"], "agent_receipt");
    assert_eq!(rows[0]["success"], false);
    assert!(
        rows[0]["error"]
            .as_str()
            .unwrap()
            .contains("no es el del usuario")
    );
    assert_eq!(rows[1]["success"], true);
    assert_eq!(rows[1]["signer"]["sub"], "declarado:u7");
}
