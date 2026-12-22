//! Stamp position per document type over REST: edited by the SGD and the console with versions, and
//! applied to a sign session that names `doc_type_code`.

mod common;

use std::sync::Arc;

use api_application::memory::{MemoryKeys, StaticSigners};
use reqwest::Method;
use serde_json::{Value, json};

const ISSUER: &str = "https://auth.gore.test";

struct Env {
    base: String,
    http: reqwest::Client,
    www: common::Www,
}

/// `gore-juan`: user of the entity's Zitadel with the DNI of `fir.p12`.
fn signers() -> StaticSigners {
    let mut s = common::test_signers();
    let juan = s.users["signer-juan"].clone();
    s.users.insert("gore-juan".into(), juan);
    s.issuers.insert("gore-juan".into(), ISSUER.into());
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

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        signer: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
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
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, "admin-token", None, body).await
    }

    /// The entity, its SGD key and its catalog with OFI.
    async fn entity(&self) -> (String, String) {
        let body = json!({"name": "GORE", "issuer": ISSUER, "audiences": ["sgd"]});
        let (s, t) = self
            .admin(Method::POST, "/api/admin/tenants", Some(body))
            .await;
        assert_eq!(s, 201, "{t}");
        let tenant = t["id"].as_str().unwrap().to_string();
        let body = json!({"name": "SGD", "tenant_id": tenant});
        let (s, k) = self
            .admin(Method::POST, "/api/admin/keys", Some(body))
            .await;
        assert_eq!(s, 201, "{k}");
        let key = k["key"].as_str().unwrap().to_string();
        let catalog = json!({"types": [{"code": "OFI", "name": "OFICIO"}]});
        let (s, v) = self
            .call(
                Method::PUT,
                "/api/sgd/document-types",
                &key,
                None,
                Some(catalog),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        (tenant, key)
    }
}

#[tokio::test]
async fn stamps_edited_by_sgd_and_console() {
    let env = Env::new().await;
    let (tenant, key) = env.entity().await;
    let sgd_path = "/api/sgd/document-types/OFI/stamps/firma";
    let admin_path = format!("/api/admin/tenants/{tenant}/document-types/OFI/stamps/firma");

    let body = json!({"page_mode": "last", "stamp_x": 0.6, "stamp_y": 0.12});
    let (s, v1) = env
        .call(Method::PUT, sgd_path, &key, None, Some(body))
        .await;
    assert_eq!(s, 200, "{v1}");
    assert_eq!(
        (v1["version"].as_i64(), v1["locked"].as_bool()),
        (Some(1), Some(false))
    );

    // The console locks it with the version it read; the SGD's stale write is refused.
    let body =
        json!({"page_mode": "last", "stamp_x": 0.65, "stamp_y": 0.1, "locked": true, "version": 1});
    let (s, v2) = env.admin(Method::PUT, &admin_path, Some(body)).await;
    assert_eq!(s, 200, "{v2}");
    assert_eq!(v2["version"], 2);
    assert!(v2["updated_by"].as_str().unwrap().starts_with("console:"));
    let stale = json!({"page_mode": "first", "stamp_x": 0.1, "stamp_y": 0.1, "version": 1});
    let (s, v) = env
        .call(Method::PUT, sgd_path, &key, None, Some(stale))
        .await;
    assert_eq!(s, 409, "{v}");

    // Both sides read the same.
    let (s, sgd_list) = env
        .call(Method::GET, "/api/sgd/stamps", &key, None, None)
        .await;
    assert_eq!(s, 200);
    let (_, admin_list) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tenant}/stamps"),
            None,
        )
        .await;
    assert_eq!(sgd_list, admin_list);
    assert_eq!(sgd_list["stamps"][0]["stamp_x"], 0.65);

    // Validation and unknown types.
    let bad = json!({"page_mode": "last", "stamp_x": 2, "stamp_y": 0.1});
    let (s, _) = env.call(Method::PUT, sgd_path, &key, None, Some(bad)).await;
    assert_eq!(s, 422);
    let ok = json!({"page_mode": "last", "stamp_x": 0.5, "stamp_y": 0.1});
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types/XYZ/stamps/firma",
            &key,
            None,
            Some(ok),
        )
        .await;
    assert_eq!(s, 404);

    let (s, _) = env.call(Method::DELETE, sgd_path, &key, None, None).await;
    assert_eq!(s, 204);
    let (s, _) = env.admin(Method::DELETE, &admin_path, None).await;
    assert_eq!(s, 404);
}

#[tokio::test]
async fn session_takes_the_type_position() {
    let env = Env::new().await;
    let (_, key) = env.entity().await;
    let body = json!({"page_mode": "last", "stamp_x": 0.6, "stamp_y": 0.12, "locked": true});
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types/OFI/stamps/firma",
            &key,
            None,
            Some(body),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // The request asks for another position: the locked type wins (one signature, last page).
    let session = json!({
        "url": format!("{}/a4-3p.pdf", env.www.base), "filename": "a4-3p.pdf",
        "doc_type_code": "OFI", "stamp_x": 0.1, "stamp_y": 0.9, "page_mode": "all",
    });
    let (s, created) = env
        .call(
            Method::POST,
            "/api/sign-sessions",
            &key,
            Some("gore-juan"),
            Some(session),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    assert_eq!(created["expected_signatures"], 1);
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let ticket = created["ticket"].as_str().unwrap();
    let (s, doc) = env.call(Method::GET, &path, ticket, None, None).await;
    assert_eq!(s, 200, "{doc}");
    let o = &doc["options"];
    assert_eq!(
        (o["stamp_x"].as_f64(), o["stamp_y"].as_f64()),
        (Some(0.6), Some(0.12))
    );
    assert_eq!(o["page_mode"], "last");
    assert_eq!(o["motivo"], "Firma Digital");

    // A type without a configured visto bueno keeps the request's position.
    let vb = json!({
        "url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf",
        "doc_type_code": "OFI", "visto_bueno": true, "stamp_x": 0.02, "stamp_y": 0.8,
    });
    let (s, created) = env
        .call(
            Method::POST,
            "/api/sign-sessions",
            &key,
            Some("gore-juan"),
            Some(vb),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let (_, doc) = env
        .call(
            Method::GET,
            &path,
            created["ticket"].as_str().unwrap(),
            None,
            None,
        )
        .await;
    assert_eq!(doc["options"]["stamp_x"], 0.02);
    assert_eq!(doc["options"]["page_mode"], "all");

    // Locked: the request's extra positions are dropped (one signature, the type's position).
    let placed = json!({
        "url": format!("{}/a4-3p.pdf", env.www.base), "filename": "a4-3p.pdf",
        "doc_type_code": "OFI",
        "placements": [{"pages": [1, 2], "stamp_x": 0.1, "stamp_y": 0.1}],
    });
    let (s, created) = env
        .call(
            Method::POST,
            "/api/sign-sessions",
            &key,
            Some("gore-juan"),
            Some(placed),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    assert_eq!(created["expected_signatures"], 1);

    // A bad code is the caller's mistake.
    let bad = json!({
        "url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf",
        "doc_type_code": "A/B",
    });
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sign-sessions",
            &key,
            Some("gore-juan"),
            Some(bad),
        )
        .await;
    assert_eq!(s, 422, "{v}");
}
