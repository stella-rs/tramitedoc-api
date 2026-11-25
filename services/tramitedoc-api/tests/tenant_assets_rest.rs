//! Entity assets over REST: entity logos (inherited by its systems), sample PDFs, test certificates and test-sign with them.

mod common;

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

#[tokio::test]
async fn tenant_logos_are_inherited() {
    let env = Env::new().await;
    let t = env.tenant("Entidad A", ISSUER_A).await;
    let (slug, tid) = (t["slug"].as_str().unwrap(), t["id"].as_str().unwrap());
    let (key_id, key) = env.key("SGD", slug).await;
    let base = format!("/api/admin/tenants/{slug}/logos");

    let (s, _) = env.call(Method::GET, &base, "user-token", None, None).await;
    assert_eq!(s, 403);
    let (s, v) = env.admin(Method::GET, &base, None).await;
    assert_eq!((s, v), (200, json!({"logos": []})));

    // Upload (also as a data: URL), same metadata as a system logo.
    let firma = png_of(30, 12, 1);
    let body = json!({"png_base64": format!("data:image/png;base64,{}", STANDARD.encode(&firma))});
    let (s, l) = env
        .admin(Method::PUT, &format!("{base}/firma"), Some(body))
        .await;
    assert_eq!(s, 200, "{l}");
    assert_eq!(
        fields(&l),
        [
            "kind",
            "content_type",
            "size_bytes",
            "width",
            "height",
            "sha256",
            "updated_at"
        ]
    );
    assert_eq!(
        (l["width"].as_u64(), l["height"].as_u64()),
        (Some(30), Some(12))
    );
    for (kind, body, want) in [
        (
            "firma",
            json!({"png_base64": STANDARD.encode(b"GIF89a")}),
            400,
        ),
        ("sello", json!({"png_base64": STANDARD.encode(&firma)}), 400),
        ("firma", json!({}), 422),
    ] {
        let (s, v) = env
            .admin(Method::PUT, &format!("{base}/{kind}"), Some(body))
            .await;
        assert_eq!(s, want, "{kind}: {v}");
    }
    let (s, _) = env
        .admin(
            Method::GET,
            "/api/admin/tenants/zzzzzzzzzzzzzzzzzz/logos",
            None,
        )
        .await;
    assert_eq!(s, 404);
    let (s, got) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/logos/firma"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{got}");
    assert_eq!(got["png_base64"], STANDARD.encode(&firma));

    // The system shows what it inherits next to its own logos.
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/keys/{key_id}/logos"),
            None,
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(v["logos"], json!([]));
    assert_eq!(v["tenant_logos"][0]["kind"], "firma", "{v}");

    // `/api/logos/{kind}`: the system's own logo, else the entity's, else 404.
    let (s, png) = env
        .raw(Method::GET, "/api/logos/firma", &key, None, None)
        .await;
    assert_eq!((s, png.as_slice()), (200, firma.as_slice()));
    let own = png_of(5, 5, 2);
    let (s, _) = env
        .admin(
            Method::PUT,
            &format!("/api/admin/keys/{key_id}/logos/firma"),
            Some(json!({"png_base64": STANDARD.encode(&own)})),
        )
        .await;
    assert_eq!(s, 200);
    let (_, png) = env
        .raw(Method::GET, "/api/logos/firma", &key, None, None)
        .await;
    assert_eq!(png, own);
    let (s, _) = env
        .raw(Method::GET, "/api/logos/recibido", &key, None, None)
        .await;
    assert_eq!(s, 404);

    // Delete, then a deactivated entity accepts no new logos.
    let (s, _) = env
        .admin(Method::DELETE, &format!("{base}/firma"), None)
        .await;
    assert_eq!(s, 204);
    let (s, _) = env
        .admin(Method::DELETE, &format!("{base}/firma"), None)
        .await;
    assert_eq!(s, 404);
    env.admin(
        Method::PATCH,
        &format!("/api/admin/tenants/{slug}"),
        Some(json!({"is_active": false})),
    )
    .await;
    let (s, v) = env
        .admin(
            Method::PUT,
            &format!("{base}/membrete"),
            Some(json!({"png_base64": STANDARD.encode(&firma)})),
        )
        .await;
    assert_eq!(s, 409, "{v}");
}

#[tokio::test]
async fn samples_test_certificates_and_test_sign() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let b = env.tenant("Entidad B", "https://auth.entidad-b.test").await;
    let (slug, tid) = (a["slug"].as_str().unwrap(), a["id"].as_str().unwrap());
    let (key_a, raw_a) = env.key("SGD A", slug).await;
    let (key_b, _) = env.key("SGD B", b["slug"].as_str().unwrap()).await;
    let profile = |key: &str| json!({"key_id": key, "name": "Primera", "page_mode": "first"});
    let (_, pa) = env
        .admin(Method::POST, "/api/admin/profiles", Some(profile(&key_a)))
        .await;
    let (_, pb) = env
        .admin(Method::POST, "/api/admin/profiles", Some(profile(&key_b)))
        .await;
    let (pa, pb) = (pa["id"].as_str().unwrap(), pb["id"].as_str().unwrap());

    // Samples: validation, creation (data: URL), unique name, foreign profile.
    let base = format!("/api/admin/tenants/{slug}/samples");
    let pdf = std::fs::read(common::repo_root().join("testdata/pdf/a4-3p.pdf")).unwrap();
    let b64 = STANDARD.encode(&pdf);
    for (body, want) in [
        (json!({"pdf_base64": b64}), 422),
        (
            json!({"name": "X", "pdf_base64": STANDARD.encode(b"hola")}),
            422,
        ),
        (json!({"name": "X", "pdf_base64": "%%%"}), 422),
        (
            json!({"name": "X", "pdf_base64": b64, "profile_id": pb}),
            422,
        ),
        (
            json!({"name": "X", "pdf_base64": b64, "stamp_style": "sello"}),
            422,
        ),
    ] {
        let (s, v) = env.admin(Method::POST, &base, Some(body)).await;
        assert_eq!(s, want, "{v}");
    }
    let body = json!({
        "name": "Oficio", "description": "Plantilla del SGD",
        "pdf_base64": format!("data:application/pdf;base64,{b64}"),
        "profile_id": pa, "stamp_style": "recibido",
    });
    let (s, sample) = env.admin(Method::POST, &base, Some(body.clone())).await;
    assert_eq!(s, 201, "{sample}");
    assert_eq!(
        fields(&sample),
        [
            "id",
            "tenant_id",
            "name",
            "description",
            "filename",
            "pages",
            "size_bytes",
            "sha256",
            "profile_id",
            "stamp_style",
            "doc_type_code",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        (
            &sample["tenant_id"],
            &sample["pages"],
            &sample["filename"],
            &sample["profile_id"]
        ),
        (&json!(tid), &json!(3), &json!("Oficio.pdf"), &json!(pa))
    );
    let sid = sample["id"].as_str().unwrap();
    let (s, _) = env.admin(Method::POST, &base, Some(body)).await;
    assert_eq!(s, 409);
    let (s, list) = env.admin(Method::GET, &base, None).await;
    assert_eq!((s, &list["total"]), (200, &json!(1)), "{list}");
    let (s, one) = env.admin(Method::GET, &format!("{base}/{sid}"), None).await;
    assert_eq!((s, one["pdf_base64"].as_str()), (200, Some(b64.as_str())));
    let (s, patched) = env
        .admin(
            Method::PATCH,
            &format!("{base}/{sid}"),
            Some(json!({"description": "Nueva", "stamp_style": null})),
        )
        .await;
    assert_eq!(s, 200, "{patched}");
    assert_eq!(
        (
            &patched["description"],
            &patched["stamp_style"],
            &patched["profile_id"]
        ),
        (&json!("Nueva"), &Value::Null, &json!(pa))
    );
    let (s, _) = env
        .admin(Method::PATCH, &format!("{base}/{sid}"), Some(json!({})))
        .await;
    assert_eq!(s, 422);

    // Test certificate: needs an entity; never listed for users nor usable by /api/sign.
    let pfx = std::fs::read(common::repo_root().join("testdata/pki/fir.p12")).unwrap();
    let upload = |tenant: Value| {
        json!({"name": "Prueba", "pfx": STANDARD.encode(&pfx), "password": "prueba123",
               "tenant_id": tenant, "is_test": true})
    };
    let (s, v) = env
        .admin(
            Method::POST,
            "/api/admin/certificates",
            Some(upload(Value::Null)),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    assert!(detail(&v).contains("entidad"), "{v}");
    let (s, cert) = env
        .admin(
            Method::POST,
            "/api/admin/certificates",
            Some(upload(json!(slug))),
        )
        .await;
    assert_eq!((s, &cert["is_test"]), (201, &json!(true)), "{cert}");
    let cid = cert["id"].as_str().unwrap();
    for (q, n) in [("true", 1), ("false", 0)] {
        let (s, v) = env
            .admin(
                Method::GET,
                &format!("/api/admin/certificates?is_test={q}"),
                None,
            )
            .await;
        assert_eq!((s, &v["total"]), (200, &json!(n)), "{q}: {v}");
    }
    let (s, _) = env
        .admin(Method::GET, "/api/admin/certificates?is_test=quizas", None)
        .await;
    assert_eq!(s, 422);
    let (s, mine) = env
        .call(
            Method::GET,
            "/api/certificates",
            &raw_a,
            Some("a-juan"),
            None,
        )
        .await;
    assert_eq!((s, &mine["certificates"]), (200, &json!([])), "{mine}");
    let sign = json!({"url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a.pdf", "certificate_id": cid});
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sign",
            &raw_a,
            Some("a-juan"),
            Some(sign),
        )
        .await;
    assert_eq!(s, 403, "{v}");
    assert!(detail(&v).contains("prueba"), "{v}");

    // Templates with the entity's samples and test certificates.
    let (s, t) = env
        .admin(
            Method::GET,
            &format!("/api/admin/test-templates?tenant={slug}"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{t}");
    let templates = t["templates"].as_array().unwrap();
    assert_eq!(templates.len(), 17);
    assert_eq!(templates[0]["source"], "builtin");
    assert_eq!(
        (
            &templates[16]["id"],
            &templates[16]["source"],
            &templates[16]["profile_id"]
        ),
        (&json!(sid), &json!("tenant"), &json!(pa))
    );
    assert_eq!(t["tenant_certificates"][0]["id"], cid, "{t}");
    let (_, t) = env
        .admin(Method::GET, "/api/admin/test-templates", None)
        .await;
    assert_eq!(t["tenant_certificates"], json!([]));

    // test-sign with the sample: its profile (first page) and the entity's test certificate.
    let path = format!("/api/admin/keys/{key_a}/test-sign");
    let (s, run) = env
        .admin(Method::POST, &path, Some(json!({"sample_id": sid})))
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        (
            &run["ok"],
            &run["pages_stamped"],
            &run["sample_id"],
            &run["template"]
        ),
        (&json!(true), &json!(1), &json!(sid), &Value::Null),
        "{run}"
    );
    assert_eq!(run["profile_id"], pa);
    assert_eq!(
        (&run["certificate"]["id"], &run["certificate"]["source"]),
        (&json!(cid), &json!("tenant"))
    );
    assert_eq!(run["validation"]["count"], 1, "{run}");
    // A bundled template signs with the entity's test cert too; an explicit profile beats the sample's.
    let (s, run) = env
        .admin(
            Method::POST,
            &path,
            Some(json!({"template": "a4-3p", "certificate_id": cid})),
        )
        .await;
    assert_eq!(
        (s, &run["pages_stamped"], &run["sample_id"]),
        (200, &json!(3), &Value::Null),
        "{run}"
    );
    for body in [json!({}), json!({"template": "a4-1p", "sample_id": sid})] {
        let (s, v) = env.admin(Method::POST, &path, Some(body)).await;
        assert_eq!(s, 422, "{v}");
    }
    // Another entity's system: no access to this sample nor this certificate.
    let path_b = format!("/api/admin/keys/{key_b}/test-sign");
    let (s, v) = env
        .admin(Method::POST, &path_b, Some(json!({"sample_id": sid})))
        .await;
    assert_eq!((s, detail(&v)), (404, "Plantilla de prueba no encontrada"));
    let (s, run) = env
        .admin(Method::POST, &path_b, Some(json!({"template": "a4-1p"})))
        .await;
    assert_eq!(
        (s, &run["certificate"]["source"], &run["certificate"]["id"]),
        (200, &json!("builtin"), &Value::Null),
        "{run}"
    );
    let (s, _) = env
        .admin(
            Method::POST,
            &path_b,
            Some(json!({"template": "a4-1p", "certificate_id": cid})),
        )
        .await;
    assert_eq!(s, 403);
    // Once real (trusted chain), it is no longer a test certificate.
    let (s, real) = env
        .admin(
            Method::PATCH,
            &format!("/api/admin/certificates/{cid}"),
            Some(json!({"is_test": false})),
        )
        .await;
    assert_eq!((s, &real["is_test"]), (200, &json!(false)), "{real}");
    let (s, _) = env
        .admin(
            Method::POST,
            &path,
            Some(json!({"template": "a4-1p", "certificate_id": cid})),
        )
        .await;
    assert_eq!(s, 403);

    let (s, _) = env
        .admin(Method::DELETE, &format!("{base}/{sid}"), None)
        .await;
    assert_eq!(s, 204);
    let (s, _) = env.admin(Method::GET, &format!("{base}/{sid}"), None).await;
    assert_eq!(s, 404);
}
