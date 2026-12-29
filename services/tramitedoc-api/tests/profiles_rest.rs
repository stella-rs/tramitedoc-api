//! Signing profiles over REST: admin CRUD, `profile_id` defaults when signing, and CORS for the admin console.

mod common;

use std::sync::Arc;

use api_application::Document;
use api_application::memory::MemoryKeys;
use reqwest::Method;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

const CONSOLE: &str = "https://consola.test";

struct Client {
    base: String,
    http: reqwest::Client,
}

impl Client {
    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value, HeaderMap, Vec<u8>) {
        let mut rb = self.http.request(method, format!("{}{path}", self.base));
        if !token.is_empty() {
            rb = rb.bearer_auth(token);
        }
        if let Some(b) = body {
            rb = rb
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        let resp = rb.send().await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.unwrap().to_vec();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json, headers, bytes)
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let (s, v, _, _) = self.call(method, path, "admin-token", body).await;
        (s, v)
    }

    /// New API key: (plaintext, id).
    async fn key(&self, name: &str) -> (String, String) {
        let (s, v) = self
            .admin(Method::POST, "/api/admin/keys", Some(json!({"name": name})))
            .await;
        assert_eq!(s, 201, "{v}");
        let (_, list) = self.admin(Method::GET, "/api/admin/keys", None).await;
        let id = list["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        (v["key"].as_str().unwrap().to_string(), id)
    }
}

fn detail(v: &Value) -> String {
    v["detail"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn admin_crud_and_sign_with_profile() {
    let www = common::serve_www().await;
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let c = Client {
        base: common::spawn(server.clone()).await,
        http: reqwest::Client::new(),
    };
    let (raw, key_id) = c.key("SGD").await;
    let (other_raw, _) = c.key("Otro sistema").await;

    // Admin guard like the keys.
    let (s, _, _, _) = c.call(Method::GET, "/api/admin/profiles", "", None).await;
    assert_eq!(s, 401);
    let (s, _, _, _) = c
        .call(Method::GET, "/api/admin/profiles", "user-token", None)
        .await;
    assert_eq!(s, 403);

    let body = json!({
        "key_id": key_id, "name": "Resoluciones", "signature_level": "B",
        "reason": "Soy el autor del documento", "cargo": "Gerente", "lugar": "Ayacucho",
        "page_mode": "list", "pages": [2], "stamp_x": 0.5, "stamp_y": 0.5, "visto_bueno": true,
    });
    let (s, p) = c
        .admin(Method::POST, "/api/admin/profiles", Some(body.clone()))
        .await;
    assert_eq!(s, 201, "{p}");
    let fields: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
    // Same order as the contract (serde_json keeps insertion order).
    let want: Vec<&str> = "id key_id name signature_level tsa_url reason cargo lugar page_mode \
                           pages stamp_x stamp_y visto_bueno stamp_style logo_url created_at updated_at"
        .split_whitespace()
        .collect();
    assert_eq!(fields, want);
    assert_eq!(
        (p["key_id"].as_str(), p["pages"].clone()),
        (Some(key_id.as_str()), json!([2]))
    );
    assert!(p["created_at"].as_str().unwrap().ends_with("+00:00"));
    assert_eq!(p["stamp_style"], "visto_bueno", "derivado de visto_bueno");
    let pid = p["id"].as_str().unwrap().to_string();

    // Validation (422), duplicates (409) and unknown key (404).
    let bad = |patch: Value| {
        let mut b = body.clone();
        b.as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        b
    };
    let cases = [
        (
            bad(json!({"signature_level": "LTA", "name": "x"})),
            422,
            "'LT'",
        ),
        (
            bad(json!({"signature_level": "T", "name": "x"})),
            422,
            "tsa_url",
        ),
        (bad(json!({"stamp_x": 2, "name": "x"})), 422, "stamp_x"),
        (bad(json!({"pages": [], "name": "x"})), 422, "pages"),
        (bad(json!({})), 409, "Resoluciones"),
        (
            bad(json!({"key_id": "00000000-0000-4000-8000-000000000000"})),
            404,
            "Key",
        ),
    ];
    for (b, status, text) in cases {
        let (s, v) = c.admin(Method::POST, "/api/admin/profiles", Some(b)).await;
        assert_eq!(s, status, "{v}");
        assert!(detail(&v).contains(text), "{v}");
    }
    let (s, v) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(bad(json!({"key_id": "abc"}))),
        )
        .await;
    assert_eq!(
        (s, v["detail"][0]["type"].as_str()),
        (422, Some("uuid_parsing"))
    );

    // Global profile with the same name is fine; filters.
    let (s, g) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(json!({"name": "Resoluciones", "reason": "Global"})),
        )
        .await;
    assert_eq!((s, g["key_id"].clone()), (201, Value::Null), "{g}");
    assert_eq!(
        (g["signature_level"].as_str(), g["page_mode"].as_str()),
        (Some("B"), Some("all"))
    );
    let gid = g["id"].as_str().unwrap().to_string();
    for (query, total) in [
        ("", 2),
        ("?key_id=global", 1),
        (&format!("?key_id={key_id}")[..], 1),
    ] {
        let (s, v) = c
            .admin(Method::GET, &format!("/api/admin/profiles{query}"), None)
            .await;
        assert_eq!((s, v["total"].as_u64()), (200, Some(total)), "{query}: {v}");
    }

    // PATCH: only the fields present; null key_id would make it global.
    let (s, v) = c
        .admin(
            Method::PATCH,
            &format!("/api/admin/profiles/{pid}"),
            Some(json!({"cargo": "Director", "stamp_y": "0.25"})),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (v["cargo"].as_str(), v["stamp_y"].as_f64()),
        (Some("Director"), Some(0.25))
    );
    assert_eq!(v["reason"], "Soy el autor del documento");
    let (s, _) = c
        .admin(
            Method::PATCH,
            &format!("/api/admin/profiles/{pid}"),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 422);
    let (s, v) = c
        .admin(Method::GET, &format!("/api/admin/profiles/{pid}"), None)
        .await;
    assert_eq!((s, v["cargo"].as_str()), (200, Some("Director")));

    // Sign with the profile: its reason, pages and visto bueno fill what the request leaves out.
    let sign = |token: String, profile: &str, extra: Value| {
        let mut b = json!({
            "url": format!("{}/a4-3p.pdf", www.base), "filename": "perfil.pdf",
            "pfx_url": format!("{}/fir.pfx", www.base), "pfx_password": "prueba123",
            "profile_id": profile,
        });
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let c = &c;
        async move { c.call(Method::POST, "/api/sign", &token, Some(b)).await }
    };
    let (s, v, h, pdf) = sign(raw.clone(), &pid, json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(h["x-pages-stamped"], "1");
    let sigs = server
        .list_signatures(&Document::Content(pdf))
        .await
        .unwrap();
    assert_eq!(sigs.len(), 1);
    let sig = format!("{:?}", sigs[0]);
    assert!(sig.contains("Soy el autor del documento"), "{sig}");
    assert!(sig.contains("VistoDigital"), "{sig}");

    // The request always wins.
    let (s, v, h, pdf) = sign(
        raw.clone(),
        &pid,
        json!({"motivo": "Propio", "page_mode": "all"}),
    )
    .await;
    assert_eq!(
        (s, h["x-pages-stamped"].to_str().unwrap()),
        (200, "3"),
        "{v}"
    );
    let sigs = server
        .list_signatures(&Document::Content(pdf))
        .await
        .unwrap();
    assert!(format!("{:?}", sigs[0]).contains("Propio"));

    // Another key's profile (403), a global one (ok), unknown (404) or malformed (422).
    let (s, v, _, _) = sign(other_raw.clone(), &pid, json!({})).await;
    assert_eq!(s, 403, "{v}");
    let (s, v, _, _) = sign(other_raw.clone(), &gid, json!({})).await;
    assert_eq!(s, 200, "{v}");
    let (s, v, _, _) = sign(other_raw, "00000000-0000-4000-8000-000000000000", json!({})).await;
    assert_eq!(
        (s, detail(&v).as_str()),
        (404, "Perfil de firma no encontrado")
    );
    let (s, _, _, _) = sign(raw.clone(), "nope", json!({})).await;
    assert_eq!(s, 422);

    // Delete: 204 then 404.
    let path = format!("/api/admin/profiles/{pid}");
    assert_eq!(c.admin(Method::DELETE, &path, None).await.0, 204);
    assert_eq!(c.admin(Method::DELETE, &path, None).await.0, 404);
    assert_eq!(c.admin(Method::GET, &path, None).await.0, 404);
}

#[tokio::test]
async fn cors_only_for_configured_origins() {
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let with = common::spawn_with_cors(server.clone(), &[CONSOLE.to_string()]).await;
    let without = common::spawn(server).await;
    let http = reqwest::Client::new();
    let preflight = |base: &str, origin: &str| {
        http.request(Method::OPTIONS, format!("{base}/api/admin/profiles/x"))
            .header("origin", origin)
            .header("access-control-request-method", "PATCH")
            .header(
                "access-control-request-headers",
                "authorization,content-type",
            )
            .send()
    };

    let resp = preflight(&with, CONSOLE).await.unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    let h = resp.headers();
    assert_eq!(h["access-control-allow-origin"], CONSOLE);
    let methods = h["access-control-allow-methods"]
        .to_str()
        .unwrap()
        .to_string();
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
        assert!(methods.contains(m), "{methods}");
    }
    let headers = h["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .to_lowercase();
    assert!(headers.contains("authorization") && headers.contains("content-type"));

    let resp = preflight(&with, "https://otro.test").await.unwrap();
    assert!(!resp.headers().contains_key("access-control-allow-origin"));
    let resp = preflight(&without, CONSOLE).await.unwrap();
    assert!(!resp.headers().contains_key("access-control-allow-origin"));

    // Simple request: allowed origin and the exposed headers.
    let resp = http
        .get(format!("{with}/api/health"))
        .header("origin", CONSOLE)
        .send()
        .await
        .unwrap();
    let h = resp.headers();
    assert_eq!(h["access-control-allow-origin"], CONSOLE);
    let exposed = h["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .to_lowercase();
    for e in [
        "x-request-id",
        "content-disposition",
        "x-filename",
        "x-pages-stamped",
    ] {
        assert!(exposed.contains(e), "{exposed}");
    }
}
