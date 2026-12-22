//! Sign sessions of protocol 2 over REST: the letterhead and several positions, signed by a simulated
//! up-to-date agent; an agent that does not declare protocol 2 gets 409 instead of signing them wrong.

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
    agent: SigningUseCases,
    key: String,
}

impl Env {
    async fn new() -> Self {
        let www = common::serve_www().await;
        let server = common::test_server(Arc::new(MemoryKeys::default()));
        let agent = server.signing.clone();
        let mut env = Self {
            base: common::spawn(server).await,
            http: reqwest::Client::new(),
            www,
            agent,
            key: String::new(),
        };
        let (s, v) = env
            .call(
                Method::POST,
                "/api/admin/keys",
                "admin-token",
                &[],
                Some(json!({"name": "SGD"})),
            )
            .await;
        assert_eq!(s, 201, "{v}");
        env.key = v["key"].as_str().unwrap().into();
        env
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut rb = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        for (k, v) in headers {
            rb = rb.header(*k, *v);
        }
        if let Some(b) = body {
            rb = rb
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        let resp = rb.send().await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn session(&self, extra: Value) -> Value {
        let mut body =
            json!({"url": format!("{}/a4-3p.pdf", self.www.base), "filename": "a4-3p.pdf"});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (s, v) = self
            .call(
                Method::POST,
                "/api/sign-sessions",
                &self.key,
                &[("x-signer-token", "signer-juan")],
                Some(body),
            )
            .await;
        assert_eq!(s, 201, "{v}");
        v
    }

    async fn fetch(&self, created: &Value, protocol: Option<&str>) -> (u16, Value) {
        let path = format!(
            "/api/sign-sessions/{}/document",
            created["session_id"].as_str().unwrap()
        );
        let headers: Vec<(&str, &str)> = protocol
            .map(|p| vec![("x-tramitedoc-session-protocol", p)])
            .unwrap_or_default();
        self.call(
            Method::GET,
            &path,
            created["ticket"].as_str().unwrap(),
            &headers,
            None,
        )
        .await
    }

    /// What an up-to-date agent does: the letterhead, or each position in turn on the previous output.
    async fn sign_and_complete(&self, created: &Value, doc: &Value) -> (u16, Value) {
        let o = &doc["options"];
        let base = SignOptions {
            filename: doc["filename"].as_str().unwrap().into(),
            pfx_content: Some(std::fs::read(common::repo_root().join("test/pki/fir.p12")).unwrap()),
            pfx_password: "prueba123".into(),
            motivo: o["motivo"].as_str().unwrap().into(),
            ..Default::default()
        };
        let mut pdf = STANDARD.decode(doc["content"].as_str().unwrap()).unwrap();
        if o["kind"] == "membrete" {
            let opts = SignOptions {
                content: Some(pdf),
                lugar_y_fecha: o["lugar_y_fecha"].as_str().unwrap().into(),
                nombre_doc: o["nombre_doc"].as_str().unwrap().into(),
                ..base
            };
            pdf = self
                .agent
                .sign(SignKind::Membrete, &opts)
                .await
                .unwrap()
                .bytes;
        } else {
            for p in o["placements"].as_array().unwrap() {
                let opts = SignOptions {
                    content: Some(pdf),
                    page_mode: p["page_mode"].as_str().unwrap().into(),
                    pages: p["pages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(Value::as_i64)
                        .collect(),
                    stamp_x: p["stamp_x"].as_f64().unwrap(),
                    stamp_y: p["stamp_y"].as_f64().unwrap(),
                    ..base.clone()
                };
                pdf = self
                    .agent
                    .sign(SignKind::Document, &opts)
                    .await
                    .unwrap()
                    .bytes;
            }
        }
        let path = format!(
            "/api/sign-sessions/{}/complete",
            created["session_id"].as_str().unwrap()
        );
        let body = json!({"content": STANDARD.encode(&pdf)});
        self.call(
            Method::POST,
            &path,
            created["ticket"].as_str().unwrap(),
            &[],
            Some(body),
        )
        .await
    }
}

#[tokio::test]
async fn letterhead_session() {
    let env = Env::new().await;
    let created = env
        .session(json!({"kind": "membrete", "lugar_y_fecha": "Ayacucho, 21 de diciembre del 2026", "nombre_doc": "OFICIO N° 000123-2026-GRA/GG"}))
        .await;
    assert_eq!(created["expected_signatures"], 1);

    // An agent without protocol 2 would stamp it as a plain signature: refused.
    let (s, v) = env.fetch(&created, None).await;
    assert_eq!(s, 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("actualiza el agente"),
        "{v}"
    );

    let (s, doc) = env.fetch(&created, Some("2")).await;
    assert_eq!(s, 200, "{doc}");
    assert_eq!(doc["options"]["kind"], "membrete");
    let (s, done) = env.sign_and_complete(&created, &doc).await;
    assert_eq!(s, 200, "{done}");
    assert_eq!(done["status"], "signed");
}

#[tokio::test]
async fn several_positions_session() {
    let env = Env::new().await;
    let created = env
        .session(json!({"placements": [
            {"pages": [1, 2], "stamp_x": 0.05, "stamp_y": 0.8},
            {"page_mode": "last", "stamp_x": 0.6, "stamp_y": 0.1},
        ]}))
        .await;
    assert_eq!(created["expected_signatures"], 3);
    let (s, _) = env.fetch(&created, Some("1")).await;
    assert_eq!(s, 409);
    let (s, doc) = env.fetch(&created, Some("2")).await;
    assert_eq!(s, 200, "{doc}");
    assert_eq!(doc["options"]["placements"][0]["page_mode"], "list");
    let (s, done) = env.sign_and_complete(&created, &doc).await;
    assert_eq!(s, 200, "{done}");
    assert_eq!(done["status"], "signed");
}

#[tokio::test]
async fn plain_sessions_stay_protocol_1_and_bad_input_is_422() {
    let env = Env::new().await;
    // No letterhead, no positions: old agents keep working and see no new keys.
    let created = env.session(json!({"page_mode": "first"})).await;
    let (s, doc) = env.fetch(&created, None).await;
    assert_eq!(s, 200, "{doc}");
    assert!(doc["options"].get("kind").is_none() && doc["options"].get("placements").is_none());

    for bad in [
        json!({"kind": "carta"}),
        json!({"kind": "membrete"}),
        json!({"kind": "membrete", "lugar_y_fecha": "A", "nombre_doc": "B", "placements": [{"page_mode": "first"}]}),
        json!({"placements": [{"page_mode": "list"}]}),
        json!({"placements": [{"pages": [9]}]}),
    ] {
        let mut body =
            json!({"url": format!("{}/a4-3p.pdf", env.www.base), "filename": "a4-3p.pdf"});
        for (k, v) in bad.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (s, v) = env
            .call(
                Method::POST,
                "/api/sign-sessions",
                &env.key,
                &[("x-signer-token", "signer-juan")],
                Some(body),
            )
            .await;
        assert_eq!(s, 422, "{bad} → {v}");
    }
}
