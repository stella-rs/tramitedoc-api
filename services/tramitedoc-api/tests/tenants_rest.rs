//! Entities over REST: admin CRUD and validation, and isolation — a system only accepts tokens from its entity's
//! Zitadel, and users only see and sign with their entity's server certificates.

mod common;

use std::sync::Arc;

use api_application::memory::{MemoryKeys, StaticSigners};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::{Value, json};

const ISSUER_A: &str = "https://auth.entidad-a.test";
const ISSUER_B: &str = "https://auth.entidad-b.test";

struct Env {
    base: String,
    http: reqwest::Client,
    www: common::Www,
}

/// Global users plus `a-juan` (Zitadel A, DNI of `fir.p12`) and `b-juan` (Zitadel B, same DNI and `sub`).
fn signers() -> StaticSigners {
    let mut s = common::test_signers();
    let juan = s.users["signer-juan"].clone();
    for (token, issuer) in [("a-juan", ISSUER_A), ("b-juan", ISSUER_B)] {
        s.users.insert(token.into(), juan.clone());
        s.issuers.insert(token.into(), issuer.into());
    }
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

    async fn tenant(&self, name: &str, issuer: &str) -> Value {
        let body =
            json!({"name": name, "issuer": format!("{issuer}/"), "audiences": ["sgd-client"]});
        let (s, v) = self
            .admin(Method::POST, "/api/admin/tenants", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        v
    }

    /// Raw key of a system of `tenant` (`None` = legacy key).
    async fn key(&self, name: &str, tenant: Option<&str>) -> String {
        let mut body = json!({"name": name, "require_signer": true});
        if let Some(t) = tenant {
            body["tenant_id"] = json!(t);
        }
        let (s, v) = self
            .admin(Method::POST, "/api/admin/keys", Some(body))
            .await;
        assert_eq!(s, 201, "{v}");
        // Always answered as the UUID, even when given the slug; absent for a legacy key.
        assert_eq!(v["tenant_id"].is_string(), tenant.is_some(), "{v}");
        v["key"].as_str().unwrap().to_string()
    }

    async fn mine(&self, key: &str, signer: &str) -> (u16, Vec<String>) {
        let (s, v) = self
            .call(Method::GET, "/api/certificates", key, Some(signer), None)
            .await;
        let ids = v["certificates"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| c["id"].as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default();
        (s, ids)
    }

    async fn sign(&self, key: &str, signer: &str, cert: &str) -> (u16, Value) {
        let body = json!({
            "url": format!("{}/a4-1p.pdf", self.www.base), "filename": "a4-1p.pdf",
            "certificate_id": cert,
        });
        self.call(Method::POST, "/api/sign", key, Some(signer), Some(body))
            .await
    }
}

fn detail(v: &Value) -> &str {
    v["detail"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn tenant_crud_and_validation() {
    let env = Env::new().await;

    // Admin guard.
    let (s, _) = env
        .call(Method::GET, "/api/admin/tenants", "user-token", None, None)
        .await;
    assert_eq!(s, 403);

    // Validation: https issuer and at least one audience.
    for body in [
        json!({"name": "X", "issuer": "http://auth.x.test", "audiences": ["a"]}),
        json!({"name": "X", "issuer": "https://auth.x.test", "audiences": [" "]}),
        json!({"name": " ", "issuer": "https://auth.x.test", "audiences": ["a"]}),
    ] {
        let (s, v) = env
            .admin(Method::POST, "/api/admin/tenants", Some(body))
            .await;
        assert_eq!(s, 422, "{v}");
    }
    let (s, _) = env
        .admin(
            Method::POST,
            "/api/admin/tenants",
            Some(json!({"name": "X"})),
        )
        .await;
    assert_eq!(s, 422);

    let a = env.tenant("Entidad A", ISSUER_A).await;
    assert_eq!(a["issuer"], ISSUER_A, "sin barra final");
    assert_eq!(a["dni_claim"], "dni");
    assert_eq!(a["is_active"], true);
    let fields: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        fields,
        [
            "id",
            "slug",
            "name",
            "issuer",
            "audiences",
            "dni_claim",
            "is_active",
            "created_at",
            "updated_at"
        ]
    );
    let (s, _) = env
        .admin(
            Method::POST,
            "/api/admin/tenants",
            Some(json!({"name": "Entidad A", "issuer": ISSUER_B, "audiences": ["x"]})),
        )
        .await;
    assert_eq!(s, 409, "nombre duplicado");
    env.tenant("Entidad B", ISSUER_B).await;

    // Get by slug or UUID; list by name.
    let slug = a["slug"].as_str().unwrap();
    let id = a["id"].as_str().unwrap();
    for r in [slug, id] {
        let (s, v) = env
            .admin(Method::GET, &format!("/api/admin/tenants/{r}"), None)
            .await;
        assert_eq!((s, &v["id"]), (200, &a["id"]));
    }
    let (s, _) = env
        .admin(Method::GET, "/api/admin/tenants/no-existe", None)
        .await;
    assert_eq!(s, 404);
    let (_, list) = env.admin(Method::GET, "/api/admin/tenants", None).await;
    assert_eq!(list["total"], 2);
    assert_eq!(list["tenants"][1]["name"], "Entidad B");

    // Patch.
    let path = format!("/api/admin/tenants/{slug}");
    let (s, v) = env
        .admin(
            Method::PATCH,
            &path,
            Some(json!({"audiences": ["b", "a", "b"], "dni_claim": "documento"})),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (v["audiences"].clone(), v["dni_claim"].clone()),
        (json!(["a", "b"]), json!("documento"))
    );
    let (s, _) = env.admin(Method::PATCH, &path, Some(json!({}))).await;
    assert_eq!(s, 422);

    // Keys of an unknown entity are refused; an entity in use cannot be deleted.
    let (s, _) = env
        .admin(
            Method::POST,
            "/api/admin/keys",
            Some(json!({"name": "SGD", "tenant_id": "abcdefghijklmnopqr"})),
        )
        .await;
    assert_eq!(s, 404);
    env.key("SGD A", Some(slug)).await;
    let (_, keys) = env
        .admin(
            Method::GET,
            &format!("/api/admin/keys?tenant_id={slug}"),
            None,
        )
        .await;
    assert_eq!(keys["total"], 1);
    assert_eq!(keys["keys"][0]["tenant_id"], a["id"]);
    let (s, v) = env.admin(Method::DELETE, &path, None).await;
    assert_eq!(s, 409, "{v}");
    assert!(detail(&v).contains("1 sistema"), "{v}");

    // Detaching the key frees it.
    let key_id = keys["keys"][0]["id"].as_str().unwrap();
    let (s, v) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/keys/{key_id}"),
            Some(json!({"tenant_id": null})),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("tenant_id").is_none(), "{v}");
    let (s, _) = env.admin(Method::DELETE, &path, None).await;
    assert_eq!(s, 204);
}

#[tokio::test]
async fn systems_only_trust_their_entity_zitadel() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let b = env.tenant("Entidad B", ISSUER_B).await;
    let (a_id, b_id) = (a["id"].as_str().unwrap(), b["id"].as_str().unwrap());
    let key_a = env.key("SGD A", Some(a_id)).await;
    let key_b = env.key("SGD B", Some(b_id)).await;
    let legacy = env.key("SGD legado", None).await;

    // Juan's certificate belongs to entity A.
    let pfx = std::fs::read(common::repo_root().join("testdata/pki/fir.p12")).unwrap();
    let body = json!({"name": "Firma de Juan", "pfx": STANDARD.encode(pfx), "password": "prueba123", "tenant_id": a["slug"]});
    let (s, cert) = env
        .admin(Method::POST, "/api/admin/certificates", Some(body))
        .await;
    assert_eq!(s, 201, "{cert}");
    assert_eq!(cert["tenant_id"], a["id"]);
    let cert_id = cert["id"].as_str().unwrap();
    let (_, listed) = env
        .admin(
            Method::GET,
            &format!("/api/admin/certificates?tenant_id={b_id}"),
            None,
        )
        .await;
    assert_eq!(listed["total"], 0);

    // Entity A's system with a Zitadel A token: sees and signs with it.
    assert_eq!(
        env.mine(&key_a, "a-juan").await,
        (200, vec![cert_id.to_string()])
    );
    let (s, v) = env.sign(&key_a, "a-juan", cert_id).await;
    assert_eq!(s, 200, "{v}");

    // A token from another Zitadel is rejected by the system, even with the same DNI and sub.
    assert_eq!(env.mine(&key_a, "b-juan").await.0, 401);
    assert_eq!(
        env.mine(&key_a, "signer-juan").await.0,
        401,
        "issuer global"
    );
    assert_eq!(env.mine(&key_b, "a-juan").await.0, 401);

    // Entity B's user (same DNI) does not see entity A's certificate nor can sign with it.
    assert_eq!(env.mine(&key_b, "b-juan").await, (200, vec![]));
    let (s, v) = env.sign(&key_b, "b-juan", cert_id).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(detail(&v), "El certificado no pertenece al usuario");

    // A legacy key (global issuer) does not see certificates of an entity either.
    assert_eq!(env.mine(&legacy, "signer-juan").await, (200, vec![]));
    assert_eq!(env.mine(&legacy, "a-juan").await.0, 401);

    // Deactivating the entity stops its systems.
    let (s, _) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/tenants/{a_id}"),
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = env.sign(&key_a, "a-juan", cert_id).await;
    assert_eq!(s, 403, "{v}");
    assert!(detail(&v).contains("desactivada"), "{v}");

    // Moving the certificate to B makes it B's.
    let (s, v) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/certificates/{cert_id}"),
            Some(json!({"tenant_id": b["slug"]})),
        )
        .await;
    assert_eq!((s, &v["tenant_id"]), (200, &b["id"]), "{v}");
    assert_eq!(
        env.mine(&key_b, "b-juan").await,
        (200, vec![cert_id.to_string()])
    );
}
