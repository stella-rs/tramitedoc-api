//! SGD ↔ tramitedoc sync over REST: the system key reports its status and manages its entity's certificates.

mod common;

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
    STANDARD.encode(std::fs::read(common::repo_root().join("testdata/pki/fir.p12")).unwrap())
}

fn keys_of(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

#[tokio::test]
async fn status_report_and_admin_view() {
    let env = Env::new().await;
    let a = env.tenant("GORE").await;
    let b = env.tenant("OTRA").await;
    let (tid, tslug) = (a["id"].as_str().unwrap(), a["slug"].as_str().unwrap());
    let (kid, key) = env.key("SGD GORE", Some(tid)).await;
    let (_, legacy) = env.key("Antiguo", None).await;
    let status = json!({"version": "2.3.0", "app_url": "https://sgd.gore.gob.pe", "checks": {"db": "ok", "storage": {"ok": true}}});

    // Same authentication as /api/sign; a key must belong to an entity.
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            "tda_mala",
            Some(status.clone()),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            &legacy,
            Some(status.clone()),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (403, "La credencial no pertenece a una entidad")
    );

    // Effective logos: own `firma` wins over the entity's; `membrete` is inherited.
    for path in [
        format!("/api/admin/tenants/{tid}/logos/firma"),
        format!("/api/admin/tenants/{tid}/logos/membrete"),
        format!("/api/admin/keys/{kid}/logos/firma"),
    ] {
        let (s, v) = env
            .admin(
                Method::PUT,
                &path,
                Some(json!({"png_base64": png_of(4, 2)})),
            )
            .await;
        assert_eq!(s, 200, "{path}: {v}");
    }

    let (s, v) = env
        .call(Method::PUT, "/api/sgd/status", &key, Some(status.clone()))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        keys_of(&v),
        ["tenant", "key", "logos", "certificates", "server_time"]
    );
    assert_eq!(
        v["tenant"],
        json!({"id": tid, "slug": tslug, "name": "GORE"})
    );
    assert_eq!(v["key"], json!({"id": kid, "name": "SGD GORE"}));
    assert_eq!(
        v["logos"],
        json!([{"kind": "firma", "source": "system"}, {"kind": "membrete", "source": "tenant"}])
    );
    assert_eq!(
        v["certificates"],
        json!({"total": 0, "active": 0, "expiring_30d": 0})
    );
    assert!(v["server_time"].as_str().unwrap().ends_with("+00:00"));

    // Validation: checks must be an object ≤ 16 KB, app_url http(s) or empty.
    for (body, needle) in [
        (json!({"version": "1", "checks": [1]}), "checks"),
        (
            json!({"version": "1", "checks": {"x": "a".repeat(16 * 1024)}}),
            "16 KB",
        ),
        (json!({"version": "1", "app_url": "ftp://sgd"}), "app_url"),
    ] {
        let (s, v) = env
            .call(Method::PUT, "/api/sgd/status", &key, Some(body))
            .await;
        assert_eq!(s, 422, "{v}");
        assert!(v["detail"].to_string().contains(needle), "{v}");
    }

    // Admin view: newest report per system, with the caller IP.
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tslug}/sgd-status"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let sys = &v["systems"][0];
    assert_eq!(v["systems"].as_array().unwrap().len(), 1);
    assert_eq!(
        keys_of(sys),
        [
            "key_id",
            "key_name",
            "version",
            "app_url",
            "checks",
            "remote_ip",
            "reported_at"
        ]
    );
    assert_eq!(
        (
            &sys["key_id"],
            &sys["key_name"],
            &sys["version"],
            &sys["remote_ip"]
        ),
        (
            &json!(kid),
            &json!("SGD GORE"),
            &json!("2.3.0"),
            &json!("203.0.113.9")
        )
    );
    assert_eq!(sys["checks"], status["checks"]);
    let (s, v) = env
        .admin(
            Method::GET,
            &format!(
                "/api/admin/tenants/{}/sgd-status",
                b["id"].as_str().unwrap()
            ),
            None,
        )
        .await;
    assert_eq!((s, v), (200, json!({"systems": []})));
    let (s, _) = env
        .admin(
            Method::GET,
            "/api/admin/tenants/noexiste000000000/sgd-status",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (s, _) = env
        .call(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/sgd-status"),
            &key,
            None,
        )
        .await;
    assert_eq!(s, 401);

    // A deactivated entity can't sync.
    let (s, _) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/tenants/{tid}"),
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/status", &key, Some(status))
        .await;
    assert_eq!(s, 403, "{v}");
}

#[tokio::test]
async fn certificates_of_the_entity() {
    let env = Env::new().await;
    let a = env.tenant("GORE").await;
    let b = env.tenant("OTRA").await;
    let tid = a["id"].as_str().unwrap();
    let (_, key) = env.key("SGD GORE", Some(tid)).await;
    let (_, other) = env.key("SGD OTRA", Some(b["id"].as_str().unwrap())).await;
    let (_, legacy) = env.key("Antiguo", None).await;

    let (s, v) = env
        .call(Method::GET, "/api/sgd/certificates", &legacy, None)
        .await;
    assert_eq!(s, 403, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(json!({"name": "Firma", "pfx_base64": fir_p12(), "password": "incorrecta"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");

    // Upload: same checks as the admin one, entity forced, never a test certificate.
    let (s, cert) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(
                json!({"name": "Firma de Juan", "pfx_base64": fir_p12(), "password": "prueba123",
                        "allowed_subjects": ["u-1"], "tenant_id": null, "is_test": true}),
            ),
        )
        .await;
    assert_eq!(s, 201, "{cert}");
    assert_eq!(
        keys_of(&cert),
        [
            "id",
            "name",
            "subject",
            "issuer",
            "serial",
            "dni",
            "not_before",
            "not_after",
            "allowed_subjects",
            "tenant_id",
            "is_test",
            "is_active",
            "created_at",
            "last_used_at"
        ]
    );
    assert_eq!(
        (
            &cert["tenant_id"],
            &cert["is_test"],
            &cert["dni"],
            &cert["allowed_subjects"]
        ),
        (
            &json!(tid),
            &json!(false),
            &json!("12345678"),
            &json!(["u-1"])
        )
    );
    let id = cert["id"].as_str().unwrap();
    let path = format!("/api/sgd/certificates/{id}");

    let (s, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!((s, &v["total"]), (200, &json!(1)), "{v}");
    assert_eq!(v["certificates"][0], cert);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            &key,
            Some(json!({"version": "1"})),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(v["certificates"]["total"], 1);

    // Another entity's system sees nothing and gets 404.
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &other, None)
        .await;
    assert_eq!(v, json!({"certificates": [], "total": 0}));
    let (s, _) = env
        .call(
            Method::PATCH,
            &path,
            &other,
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(s, 404);
    let (s, _) = env.call(Method::DELETE, &path, &other, None).await;
    assert_eq!(s, 404);

    // Turned into a test certificate by an admin: hidden from the SGD.
    let admin_path = format!("/api/admin/certificates/{id}");
    let (s, _) = env
        .admin(Method::PATCH, &admin_path, Some(json!({"is_test": true})))
        .await;
    assert_eq!(s, 200);
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!(v["total"], 0);
    let (s, _) = env
        .call(Method::PATCH, &path, &key, Some(json!({"name": "x"})))
        .await;
    assert_eq!(s, 404);
    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 404);
    let (s, _) = env
        .admin(Method::PATCH, &admin_path, Some(json!({"is_test": false})))
        .await;
    assert_eq!(s, 200);

    // Update: name, is_active, allowed_subjects only.
    let (s, v) = env
        .call(
            Method::PATCH,
            &path,
            &key,
            Some(
                json!({"name": "Firma Gerencia", "is_active": false, "allowed_subjects": [],
                        "tenant_id": null, "is_test": true}),
            ),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            &v["name"],
            &v["is_active"],
            &v["allowed_subjects"],
            &v["tenant_id"],
            &v["is_test"]
        ),
        (
            &json!("Firma Gerencia"),
            &json!(false),
            &json!([]),
            &json!(tid),
            &json!(false)
        )
    );
    let (s, _) = env
        .call(
            Method::PATCH,
            "/api/sgd/certificates/no-es-uuid",
            &key,
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 404);

    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 204);
    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 404);
    let (s, _) = env.admin(Method::GET, &admin_path, None).await;
    assert_eq!(s, 404);
}
