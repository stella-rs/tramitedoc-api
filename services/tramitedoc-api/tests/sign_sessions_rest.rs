//! DNIe sign sessions over REST: the system creates one for a Zitadel user, a simulated agent signs it with `fir.p12` and the API verifies it.

mod common;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::{Value, json};
use td_application::{SignKind, SignOptions, SigningUseCases};

struct Env {
    base: String,
    http: reqwest::Client,
    www: common::Www,
    /// Engine standing in for the user's agent.
    agent: SigningUseCases,
}

impl Env {
    async fn new() -> Self {
        let www = common::serve_www().await;
        let server = common::test_server(Arc::new(MemoryKeys::default()));
        let agent = server.signing.clone();
        Self {
            base: common::spawn(server).await,
            http: reqwest::Client::new(),
            www,
            agent,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        signer: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value, Vec<u8>) {
        let mut rb = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(s) = signer {
            rb = rb.header("x-signer-token", s);
        }
        if let Some(b) = body {
            rb = rb
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        let resp = rb.send().await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.unwrap().to_vec();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            bytes,
        )
    }

    async fn key(&self, body: Value) -> String {
        let (s, v, _) = self
            .call(
                Method::POST,
                "/api/admin/keys",
                "admin-token",
                None,
                Some(body),
            )
            .await;
        assert_eq!(s, 201, "{v}");
        v["key"].as_str().unwrap().to_string()
    }

    async fn session(&self, key: &str, signer: &str, doc: &str) -> (u16, Value) {
        let body = json!({"url": format!("{}/{doc}", self.www.base), "filename": doc, "motivo": "Aprobación"});
        let (s, v, _) = self
            .call(
                Method::POST,
                "/api/sign-sessions",
                key,
                Some(signer),
                Some(body),
            )
            .await;
        (s, v)
    }

    /// What the agent does: fetch with the ticket, sign with `fir.p12` and return the PDF.
    async fn agent_signs(&self, id: &str, ticket: &str, tamper: bool) -> (u16, Value) {
        let path = format!("/api/sign-sessions/{id}/document");
        let (s, doc, _) = self.call(Method::GET, &path, ticket, None, None).await;
        assert_eq!(s, 200, "{doc}");
        let o = &doc["options"];
        let opts = SignOptions {
            filename: doc["filename"].as_str().unwrap().into(),
            content: Some(STANDARD.decode(doc["content"].as_str().unwrap()).unwrap()),
            pfx_content: Some(
                std::fs::read(common::repo_root().join("testdata/pki/fir.p12")).unwrap(),
            ),
            pfx_password: "prueba123".into(),
            motivo: o["motivo"].as_str().unwrap().into(),
            page_mode: o["page_mode"].as_str().unwrap().into(),
            ..Default::default()
        };
        let mut signed = self
            .agent
            .sign(SignKind::Document, &opts)
            .await
            .unwrap()
            .bytes;
        if tamper {
            signed[10] ^= 1;
        }
        let path = format!("/api/sign-sessions/{id}/complete");
        let body = json!({"content": STANDARD.encode(&signed)});
        let (s, v, _) = self
            .call(Method::POST, &path, ticket, None, Some(body))
            .await;
        (s, v)
    }
}

fn ids(v: &Value) -> (String, String) {
    (
        v["session_id"].as_str().unwrap().into(),
        v["ticket"].as_str().unwrap().into(),
    )
}

#[tokio::test]
async fn dnie_session_signed_by_the_user_is_accepted() {
    let env = Env::new().await;
    let key = env.key(json!({"name": "SGD"})).await;
    let (s, created) = env.session(&key, "signer-juan", "a4-3p.pdf").await;
    assert_eq!(s, 201, "{created}");
    assert_eq!(created["status"], "pending");
    assert_eq!(created["expected_signatures"], 3);
    assert_eq!(created["signer"]["dni"], "12345678");
    let (id, ticket) = ids(&created);

    let (s, done) = env.agent_signs(&id, &ticket, false).await;
    assert_eq!(s, 200, "{done}");
    assert_eq!(done["status"], "signed");

    let status_path = format!("/api/sign-sessions/{id}");
    let (s, st, _) = env.call(Method::GET, &status_path, &key, None, None).await;
    assert_eq!((s, st["status"].as_str()), (200, Some("signed")));
    let (s, _, pdf) = env
        .call(
            Method::GET,
            &format!("{status_path}/result"),
            &key,
            None,
            None,
        )
        .await;
    assert_eq!(s, 200);
    assert!(pdf.starts_with(b"%PDF"));

    // The ticket is one-time: the session is no longer pending.
    let (s, again) = env.agent_signs_conflict(&id, &ticket).await;
    assert_eq!(s, 409, "{again}");

    // Another key can't see the session; the audit records the signer and the session.
    let other = env.key(json!({"name": "Otro"})).await;
    let (s, _, _) = env
        .call(Method::GET, &status_path, &other, None, None)
        .await;
    assert_eq!(s, 404);
    let (_, audit, _) = env
        .call(Method::GET, "/api/admin/audit", "admin-token", None, None)
        .await;
    let row = &audit["audit"][0];
    assert_eq!(row["action"], "sign_session");
    assert_eq!(row["signer"]["dni"], "12345678");
    assert_eq!(row["session_id"], id.as_str());
    assert!(row["cert_subject"].as_str().unwrap().contains("12345678"));
}

impl Env {
    async fn agent_signs_conflict(&self, id: &str, ticket: &str) -> (u16, Value) {
        let path = format!("/api/sign-sessions/{id}/document");
        let (s, v, _) = self.call(Method::GET, &path, ticket, None, None).await;
        (s, v)
    }
}

#[tokio::test]
async fn certificate_of_another_dni_is_rejected() {
    let env = Env::new().await;
    let key = env.key(json!({"name": "SGD"})).await;
    let (_, created) = env.session(&key, "signer-otro", "a4-1p.pdf").await;
    let (id, ticket) = ids(&created);
    let (s, v) = env.agent_signs(&id, &ticket, false).await;
    assert_eq!(s, 403, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("DNI 12345678"),
        "{v}"
    );
    let (_, st, _) = env
        .call(
            Method::GET,
            &format!("/api/sign-sessions/{id}"),
            &key,
            None,
            None,
        )
        .await;
    assert_eq!(st["status"], "failed");
}

#[tokio::test]
async fn altered_original_is_rejected() {
    let env = Env::new().await;
    let key = env.key(json!({"name": "SGD"})).await;
    let (_, created) = env.session(&key, "signer-juan", "a4-1p.pdf").await;
    let (id, ticket) = ids(&created);
    let (s, v) = env.agent_signs(&id, &ticket, true).await;
    assert_eq!(s, 403, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("original"), "{v}");
}

#[tokio::test]
async fn sessions_need_a_user_with_dni_and_a_valid_ticket() {
    let env = Env::new().await;
    let key = env.key(json!({"name": "SGD"})).await;
    let (s, v) = env.session(&key, "signer-sin-dni", "a4-1p.pdf").await;
    assert_eq!(s, 403, "{v}");
    let (s, _) = env.session(&key, "token-falso", "a4-1p.pdf").await;
    assert_eq!(s, 401);
    let (_, created) = env.session(&key, "signer-juan", "a4-1p.pdf").await;
    let (id, _) = ids(&created);
    let path = format!("/api/sign-sessions/{id}/document");
    let (s, _, _) = env.call(Method::GET, &path, "tds_falso", None, None).await;
    assert_eq!(s, 401);
    let (s, _, _) = env.call(Method::GET, &path, &key, None, None).await;
    assert_eq!(s, 401);
}

#[tokio::test]
async fn require_signer_key_refuses_anonymous_signing() {
    let env = Env::new().await;
    let key = env
        .key(json!({"name": "SGD", "require_signer": true}))
        .await;
    let body = json!({
        "url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf",
        "pfx_url": format!("{}/fir.pfx", env.www.base), "pfx_password": "prueba123",
    });
    let (s, v, _) = env
        .call(Method::POST, "/api/sign", &key, None, Some(body.clone()))
        .await;
    assert_eq!(s, 401, "{v}");
    let (s, _, pdf) = env
        .call(
            Method::POST,
            "/api/sign",
            &key,
            Some("signer-juan"),
            Some(body),
        )
        .await;
    assert_eq!(s, 200);
    assert!(pdf.starts_with(b"%PDF"));
    let (_, keys, _) = env
        .call(Method::GET, "/api/admin/keys", "admin-token", None, None)
        .await;
    assert_eq!(keys["keys"][0]["require_signer"], true);
}
