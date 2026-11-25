//! SGD templates over REST: catalog push, pull, bootstrap import, preview (system key) and the console's admin routes.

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
    std::fs::read(common::repo_root().join("testdata").join(path)).unwrap()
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
    // OFI's reported SHA becomes the real one once tramitedoc stores the DOCX (see below).
    let sgd_sha = "c".repeat(64);
    let mut catalog = json!({"types": [
        {"code": "OFI", "name": "Oficio", "group": "SAL", "template_sha256": "d".repeat(64)},
        {"code": "MEM", "name": "Memorándum", "template_sha256": sgd_sha},
        {"code": "CAR", "name": "Carta", "active": false, "template_sha256": null},
        {"code": "INF", "name": "Informe"},
    ]});

    // Same auth rules as /api/sgd/status.
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            "tda_mala",
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &legacy,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (403, "La credencial no pertenece a una entidad")
    );
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &key,
            Some(json!({})),
        )
        .await;
    assert_eq!((s, v["detail"][0]["loc"][1].as_str()), (422, Some("types")));
    let too_many: Vec<Value> = (0..501)
        .map(|i| json!({"code": format!("T{i}"), "name": "x"}))
        .collect();
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &key,
            Some(json!({"types": too_many})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &key,
            Some(json!({"types": [{"code": "X".repeat(21), "name": "x"}]})),
        )
        .await;
    assert_eq!(s, 422);

    // First push: nothing in tramitedoc yet, both reported templates are import candidates.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &key,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v, json!({"templates": [], "import": ["MEM", "OFI"]}));

    // Admin upload: only catalog types; validated DOCX; meta with `code`.
    let tpl_path = |code: &str| format!("/api/admin/tenants/{tslug}/templates/{code}");
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("NOPE"),
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "El SGD no tiene ese tipo de documento")
    );
    let not_word = STANDARD.encode(fixture("docx/not-word.zip"));
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": not_word})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("word/document.xml"));
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": STANDARD.encode(b"%PDF-1.4")})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": format!("data:application/octet-stream;base64,{docx_b64}"), "filename": "Oficio"})),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(keys_of(&v), META);
    let docx_sha = v["sha256"].as_str().unwrap().to_string();
    assert_eq!(docx_sha.len(), 64);
    catalog["types"][0]["template_sha256"] = json!(docx_sha);
    assert_eq!(
        (
            v["code"].as_str(),
            v["filename"].as_str(),
            v["source"].as_str(),
            v["sha256"].as_str(),
            v["size_bytes"].as_u64()
        ),
        (
            Some("OFI"),
            Some("Oficio.docx"),
            Some("console"),
            Some(docx_sha.as_str()),
            Some(docx.len() as u64)
        )
    );
    let (s, v) = env.admin(Method::GET, &tpl_path("OFI"), None).await;
    assert_eq!(s, 200);
    assert_eq!(v["code"], "OFI");
    assert_eq!(
        STANDARD.decode(v["docx_base64"].as_str().unwrap()).unwrap(),
        docx
    );

    // Bootstrap import: 201 when missing, 409 when tramitedoc has one, 404 outside the catalog.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/MEM",
            &key,
            Some(json!({"docx_base64": docx_b64, "filename": "memo.docx"})),
        )
        .await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(keys_of(&v), META);
    assert_eq!(
        (v["code"].as_str(), v["source"].as_str()),
        (Some("MEM"), Some("sgd"))
    );
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/OFI",
            &key,
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (
            409,
            "tramitedoc ya tiene una plantilla para este tipo: se gestiona desde la consola"
        )
    );
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/NOPE",
            &key,
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(s, 404);

    // Second push: templates of listed codes, nothing left to import.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            &key,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let codes: Vec<&str> = v["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        (codes, v["import"].clone()),
        (vec!["MEM", "OFI"], json!([]))
    );

    // Samples linked to a type: catalog (422), one per type (409), PATCH null unlinks.
    let pdf = STANDARD.encode(fixture("pdf/a4-3p.pdf"));
    let samples = format!("/api/admin/tenants/{tslug}/samples");
    let (s, v) = env
        .admin(
            Method::POST,
            &samples,
            Some(json!({"name": "X", "pdf_base64": pdf, "doc_type_code": "NOPE"})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (422, "El SGD no tiene ese tipo de documento")
    );
    let (s, sample) = env
        .admin(
            Method::POST,
            &samples,
            Some(json!({"name": "Oficio", "pdf_base64": pdf, "doc_type_code": "OFI", "stamp_style": "visto_bueno"})),
        )
        .await;
    assert_eq!(s, 201, "{sample}");
    assert_eq!(sample["doc_type_code"], "OFI");
    let (s, v) = env
        .admin(
            Method::POST,
            &samples,
            Some(json!({"name": "Otro", "pdf_base64": pdf, "doc_type_code": "OFI"})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (409, "Ese tipo ya tiene un PDF de prueba")
    );
    let (s, spare) = env
        .admin(
            Method::POST,
            &samples,
            Some(json!({"name": "Carta", "pdf_base64": pdf, "doc_type_code": "CAR"})),
        )
        .await;
    assert_eq!(s, 201);
    let spare_path = format!("{samples}/{}", spare["id"].as_str().unwrap());
    let (s, v) = env
        .admin(
            Method::PATCH,
            &spare_path,
            Some(json!({"doc_type_code": null})),
        )
        .await;
    assert_eq!((s, v["doc_type_code"].clone()), (200, Value::Null));

    // Pull: only catalog types with a template, with guide and sample flag.
    let (s, v) = env
        .call(Method::GET, "/api/sgd/templates", &key, None)
        .await;
    assert_eq!(s, 200, "{v}");
    let list = v["templates"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        keys_of(&list[1]),
        [
            "code",
            "sha256",
            "size_bytes",
            "filename",
            "source",
            "updated_at",
            "name",
            "guide",
            "has_sample"
        ]
    );
    assert_eq!(
        (&list[0]["code"], &list[0]["guide"], &list[0]["has_sample"]),
        (&json!("MEM"), &Value::Null, &json!(false))
    );
    assert_eq!(
        (&list[1]["name"], &list[1]["has_sample"]),
        (&json!("Oficio"), &json!(true))
    );
    assert_eq!(
        list[1]["guide"],
        json!({"profile_id": null, "profile_name": null, "stamp_style": "visto_bueno"})
    );
    let (s, v) = env
        .call(Method::GET, "/api/sgd/templates/OFI", &key, None)
        .await;
    assert_eq!(s, 200);
    assert_eq!(keys_of(&v), ["code", "filename", "sha256", "docx_base64"]);
    assert_eq!(
        STANDARD.decode(v["docx_base64"].as_str().unwrap()).unwrap(),
        docx
    );
    // Another entity's key sees nothing of this one.
    for path in ["/api/sgd/templates/OFI", "/api/sgd/templates/INF"] {
        let k = if path.ends_with("OFI") { &other } else { &key };
        let (s, v) = env.call(Method::GET, path, k, None).await;
        assert_eq!(
            (s, v["detail"].as_str().unwrap()),
            (404, "Plantilla no encontrada")
        );
    }

    // Preview: the type's sample with its guide and the built-in test certificate.
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/INF/preview", &key, None)
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "Sin PDF de prueba para este tipo")
    );
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/OFI/preview", &key, None)
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(
        (
            v["stamp_style"].as_str(),
            v["certificate"]["source"].as_str(),
            v["logo_source"].as_str(),
            v["filename"].as_str()
        ),
        (
            Some("visto_bueno"),
            Some("builtin"),
            Some("default"),
            Some("Oficio[F].pdf")
        )
    );
    assert!(v["pages_stamped"].as_u64().unwrap() >= 1);
    assert!(v["validation"]["count"].as_u64().unwrap() >= 1, "{v}");
    let signed = STANDARD.decode(v["pdf_base64"].as_str().unwrap()).unwrap();
    assert!(signed.starts_with(b"%PDF"));

    // INF leaves the catalog → its template is an orphan in the console view.
    env.admin(
        Method::PUT,
        &tpl_path("INF"),
        Some(json!({"docx_base64": docx_b64})),
    )
    .await;
    let mut shrunk = catalog.clone();
    shrunk["types"].as_array_mut().unwrap().pop();
    let (s, _) = env
        .call(Method::PUT, "/api/sgd/document-types", &key, Some(shrunk))
        .await;
    assert_eq!(s, 200);
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/document-types"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(keys_of(&v), ["types", "orphans", "catalog_updated_at"]);
    assert!(v["catalog_updated_at"].is_string());
    let types = v["types"].as_array().unwrap();
    let summary: Vec<(&str, bool, bool, bool)> = types
        .iter()
        .map(|t| {
            (
                t["code"].as_str().unwrap(),
                !t["template"].is_null(),
                t["in_sync"].as_bool().unwrap(),
                !t["sample"].is_null(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("CAR", false, false, false),
            ("MEM", true, false, false),
            ("OFI", true, true, true),
        ]
    );
    let ofi = &types[2];
    assert_eq!(
        keys_of(ofi),
        [
            "code",
            "name",
            "group",
            "active",
            "sgd_template_sha256",
            "template",
            "in_sync",
            "sample",
            "guide"
        ]
    );
    assert_eq!(keys_of(&ofi["template"]), META);
    assert_eq!(
        (
            &ofi["group"],
            &ofi["sample"]["id"],
            &ofi["guide"]["stamp_style"]
        ),
        (&json!("SAL"), &sample["id"], &json!("visto_bueno"))
    );
    assert_eq!(types[0]["active"], false);
    let orphans = v["orphans"].as_array().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(keys_of(&orphans[0]), META);
    assert_eq!(orphans[0]["code"], "INF");

    // DELETE (also orphans) → 204, then 404.
    let (s, _) = env.admin(Method::DELETE, &tpl_path("INF"), None).await;
    assert_eq!(s, 204);
    let (s, v) = env.admin(Method::DELETE, &tpl_path("INF"), None).await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "Plantilla no encontrada")
    );
    // Admin routes need the admin JWT.
    let (s, _) = env
        .call(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/document-types"),
            &key,
            None,
        )
        .await;
    assert_eq!(s, 401);
}
