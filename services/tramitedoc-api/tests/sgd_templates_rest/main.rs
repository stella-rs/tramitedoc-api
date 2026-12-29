//! SGD templates over REST: catalog push, pull, bootstrap import, preview (system key) and the console's admin routes.

#[path = "../common.rs"]
mod common;
mod console;
mod placing;
mod push;
mod samples;
mod templates;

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
            .bearer_auth(token);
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

    /// Raw key; `tenant` None = legacy key.
    async fn key(&self, name: &str, tenant: Option<&str>) -> String {
        let mut body = json!({"name": name});
        if let Some(t) = tenant {
            body["tenant_id"] = json!(t);
        }
        let (s, v) = self
            .admin(Method::POST, "/api/admin/keys", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        v["key"].as_str().unwrap().to_string()
    }
}

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(common::repo_root().join("test").join(path)).unwrap()
}

fn keys_of(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

const META: [&str; 6] = [
    "code",
    "sha256",
    "size_bytes",
    "filename",
    "source",
    "updated_at",
];

/// What the steps of the flow share: the entity's keys, the DOCX and the catalog its SGD pushes.
struct Flow {
    env: Env,
    tid: String,
    tslug: String,
    key: String,
    other: String,
    legacy: String,
    docx: Vec<u8>,
    docx_b64: String,
    catalog: Value,
}

#[tokio::test]
async fn sgd_templates_flow() {
    let env = Env::new().await;
    let a = env.tenant("GORE").await;
    let b = env.tenant("OTRA").await;
    let (tid, tslug) = (a["id"].as_str().unwrap(), a["slug"].as_str().unwrap());
    let key = env.key("SGD GORE", Some(tid)).await;
    let other = env.key("SGD OTRA", Some(b["id"].as_str().unwrap())).await;
    let legacy = env.key("Antiguo", None).await;
    let docx = fixture("docx/minimal.docx");
    let docx_b64 = STANDARD.encode(&docx);
    // OFI's reported SHA becomes the real one once tramitedoc stores the DOCX (see `templates::admin_upload`).
    let sgd_sha = "c".repeat(64);
    let catalog = json!({"types": [
        {"code": "OFI", "name": "Oficio", "group": "SAL", "template_sha256": "d".repeat(64)},
        {"code": "MEM", "name": "Memorándum", "template_sha256": sgd_sha},
        {"code": "CAR", "name": "Carta", "active": false, "template_sha256": null},
        {"code": "INF", "name": "Informe"},
    ]});
    let mut f = Flow {
        tid: tid.to_string(),
        tslug: tslug.to_string(),
        env,
        key,
        other,
        legacy,
        docx,
        docx_b64,
        catalog,
    };

    push::first_push(&f).await;
    templates::admin_upload(&mut f).await;
    templates::bootstrap_import(&f).await;
    push::second_push(&f).await;
    samples::link_samples(&f).await;
    samples::pull(&f).await;
    samples::preview(&f).await;
    samples::test_sign(&f).await;
    samples::type_pdf(&f).await;
    placing::type_pdf(&f).await;
    console::document_types(&f).await;
    console::delete(&f).await;
    templates::sgd_update(&f).await;
}
