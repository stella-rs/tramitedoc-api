//! Entity assets over REST: entity logos (inherited by its systems), sample PDFs, test certificates and test-sign with them.

mod audit;
#[path = "../common.rs"]
mod common;
mod generated;
mod logos;
mod samples;

use std::sync::Arc;

use api_application::memory::{MemoryKeys, StaticSigners};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::{Value, json};

const ISSUER_A: &str = "https://auth.entidad-a.test";

struct Env {
    base: String,
    http: reqwest::Client,
    www: common::Www,
}

/// Global users plus `a-juan` (Zitadel of entity A, DNI of `fir.p12`).
fn signers() -> StaticSigners {
    let mut s = common::test_signers();
    let juan = s.users["signer-juan"].clone();
    s.users.insert("a-juan".into(), juan);
    s.issuers.insert("a-juan".into(), ISSUER_A.into());
    s
}

impl Env {
    async fn new() -> Self {
        let www = common::serve_www().await;
        let mut server = common::test_server(Arc::new(MemoryKeys::default()));
        server.signers = Arc::new(signers());
        Self {
            base: common::spawn(server).await,
            http: reqwest::Client::new(),
            www,
        }
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        token: &str,
        signer: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Vec<u8>) {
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
        (status, resp.bytes().await.unwrap().to_vec())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        signer: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (s, bytes) = self.raw(method, path, token, signer, body).await;
        (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, "admin-token", None, body).await
    }

    async fn tenant(&self, name: &str, issuer: &str) -> Value {
        let body = json!({"name": name, "issuer": issuer, "audiences": ["sgd-client"]});
        let (s, v) = self
            .admin(Method::POST, "/api/admin/tenants", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        v
    }

    /// (id, raw key) of a system of `tenant`.
    async fn key(&self, name: &str, tenant: &str) -> (String, String) {
        let body = json!({"name": name, "require_signer": true, "tenant_id": tenant});
        let (s, v) = self
            .admin(Method::POST, "/api/admin/keys", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        (
            v["id"].as_str().unwrap().to_string(),
            v["key"].as_str().unwrap().to_string(),
        )
    }
}

fn png_of(w: u32, h: u32, fill: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    let mut wr = enc.write_header().unwrap();
    wr.write_image_data(&vec![fill; (w * h * 4) as usize])
        .unwrap();
    wr.finish().unwrap();
    out
}

fn fields(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

fn detail(v: &Value) -> &str {
    v["detail"].as_str().unwrap_or_default()
}
