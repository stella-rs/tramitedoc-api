//! SGD ↔ tramitedoc sync over REST: the system key reports its status and manages its entity's certificates.

mod certificates;
#[path = "../common.rs"]
mod common;
mod status;
mod test_certificates;
mod users;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::{Value, json};

struct Env {
    base: String,
    http: reqwest::Client,
}

impl Env {
    async fn new() -> Self {
        let server = common::test_server(Arc::new(MemoryKeys::default()));
        Self {
            base: common::spawn(server).await,
            http: reqwest::Client::new(),
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut rb = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token)
            .header("x-forwarded-for", "203.0.113.9, 10.0.0.1");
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

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, "admin-token", body).await
    }

    async fn tenant(&self, name: &str) -> Value {
        let body = json!({"name": name, "issuer": format!("https://auth.{}.test", name.to_lowercase()), "audiences": ["sgd"]});
        let (s, v) = self
            .admin(Method::POST, "/api/admin/tenants", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        v
    }

    /// (id, raw key); `tenant` None = legacy key.
    async fn key(&self, name: &str, tenant: Option<&str>) -> (String, String) {
        let mut body = json!({"name": name});
        if let Some(t) = tenant {
            body["tenant_id"] = json!(t);
        }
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

fn png_of(w: u32, h: u32) -> String {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    let mut wr = enc.write_header().unwrap();
    wr.write_image_data(&vec![200; (w * h * 4) as usize])
        .unwrap();
    wr.finish().unwrap();
    STANDARD.encode(out)
}

fn fir_p12() -> String {
    STANDARD.encode(std::fs::read(common::repo_root().join("test/pki/fir.p12")).unwrap())
}

fn keys_of(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}
