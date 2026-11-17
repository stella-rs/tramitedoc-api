//! System logos over REST: admin CRUD and validation, profile stamp styles, and the stored logo applied by test-sign, `/api/sign` and DNIe sessions.

mod common;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::{Value, json};

struct Client {
    base: String,
    http: reqwest::Client,
}

impl Client {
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
        signer: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value, Vec<u8>) {
        let mut rb = self.http.request(method, format!("{}{path}", self.base));
        if !token.is_empty() {
            rb = rb.bearer_auth(token);
        }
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
        let bytes = resp.bytes().await.unwrap().to_vec();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            bytes,
        )
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let (s, v, _) = self.call(method, path, "admin-token", None, body).await;
        (s, v)
    }

    /// (raw key, id, slug)
    async fn key(&self, name: &str) -> (String, String, String) {
        let (s, v) = self
            .admin(Method::POST, "/api/admin/keys", Some(json!({"name": name})))
            .await;
        assert_eq!(s, 201, "{v}");
        let f = |k: &str| v[k].as_str().unwrap().to_string();
        (f("key"), f("id"), f("slug"))
    }

    async fn put_logo(&self, key: &str, kind: &str, png: &[u8]) -> (u16, Value) {
        let path = format!("/api/admin/keys/{key}/logos/{kind}");
        let body = json!({"png_base64": STANDARD.encode(png)});
        self.admin(Method::PUT, &path, Some(body)).await
    }
}

/// RGBA PNG of `w`×`h` (noise, so it doesn't compress to nothing).
fn png_of(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    let mut wr = enc.write_header().unwrap();
    let mut seed = 0x2545_f491_u32;
    let pixels: Vec<u8> = (0..w * h * 4)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    wr.write_image_data(&pixels).unwrap();
    wr.finish().unwrap();
    out
}

fn detail(v: &Value) -> String {
    v["detail"].as_str().unwrap_or_default().to_string()
}

/// The stamp embedded an image of exactly `w`×`h` (the logo XObject).
fn has_image(pdf: &[u8], w: u32, h: u32) -> bool {
    let text = String::from_utf8_lossy(pdf);
    text.contains(&format!("/Width {w}")) && text.contains(&format!("/Height {h}"))
}

#[tokio::test]
async fn logo_crud_and_validation() {
    let c = Client::new().await;
    let (_, id, slug) = c.key("SGD").await;
    let base = format!("/api/admin/keys/{id}/logos");

    // Admin guard.
    let (s, _, _) = c.call(Method::GET, &base, "", None, None).await;
    assert_eq!(s, 401);
    let (s, _, _) = c.call(Method::GET, &base, "user-token", None, None).await;
    assert_eq!(s, 403);

    let (s, v) = c.admin(Method::GET, &base, None).await;
    assert_eq!((s, v), (200, json!({"logos": []})));

    // Upload: metadata back, fields in contract order.
    let firma = png_of(30, 12);
    let (s, l) = c.put_logo(&id, "firma", &firma).await;
    assert_eq!(s, 200, "{l}");
    let fields: Vec<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        fields,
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
        (
            l["kind"].as_str(),
            l["content_type"].as_str(),
            l["width"].as_u64(),
            l["height"].as_u64()
        ),
        (Some("firma"), Some("image/png"), Some(30), Some(12))
    );
    assert_eq!(l["size_bytes"].as_u64(), Some(firma.len() as u64));
    assert_eq!(l["sha256"].as_str().unwrap().len(), 64);
    assert!(l["updated_at"].as_str().unwrap().ends_with("+00:00"));

    // The slug works too; list in kind order.
    let (s, _) = c.put_logo(&slug, "membrete", &png_of(8, 8)).await;
    assert_eq!(s, 200);
    let (s, _) = c.put_logo(&id, "recibido", &png_of(5, 5)).await;
    assert_eq!(s, 200);
    let (s, v) = c
        .admin(Method::GET, &format!("/api/admin/keys/{slug}/logos"), None)
        .await;
    assert_eq!(s, 200, "{v}");
    let kinds: Vec<&str> = v["logos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["firma", "recibido", "membrete"]);
    assert!(
        v["logos"][0].get("png_base64").is_none(),
        "el listado no trae bytes"
    );

    // Get with bytes; replace changes hash and size.
    let (s, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(s, 200, "{g}");
    assert_eq!(
        STANDARD.decode(g["png_base64"].as_str().unwrap()).unwrap(),
        firma
    );
    assert_eq!(g["sha256"], l["sha256"]);
    let replaced = png_of(40, 20);
    let (s, r) = c.put_logo(&id, "firma", &replaced).await;
    assert_eq!((s, r["width"].as_u64()), (200, Some(40)));
    assert_ne!(r["sha256"], l["sha256"]);
    let (_, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(
        STANDARD.decode(g["png_base64"].as_str().unwrap()).unwrap(),
        replaced
    );
    // A data URL (browser FileReader) is accepted.
    let data_url = format!("data:image/png;base64,{}", STANDARD.encode(png_of(6, 6)));
    let (s, v) = c
        .admin(
            Method::PUT,
            &format!("{base}/solo_logo"),
            Some(json!({"png_base64": data_url})),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // Validation: 400 with a Spanish detail.
    let (s, v) = c.put_logo(&id, "firma", b"GIF89a no es png").await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("PNG"), "{v}");
    let mut big = png_of(4, 4);
    big.resize(512 * 1024 + 1, 0);
    let (s, v) = c.put_logo(&id, "firma", &big).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("512 KB"), "{v}");
    let (s, v) = c.put_logo(&id, "firma", &png_of(2001, 1)).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("2000"), "{v}");
    let mut truncated = png_of(10, 10);
    truncated.truncate(60);
    let (s, v) = c.put_logo(&id, "firma", &truncated).await;
    assert_eq!(s, 400, "{v}");
    let (s, v) = c.put_logo(&id, "sello", &png_of(4, 4)).await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("Tipo de logo"), "{v}");
    let (s, v) = c
        .admin(
            Method::PUT,
            &format!("{base}/firma"),
            Some(json!({"png_base64": "%%%"})),
        )
        .await;
    assert_eq!(s, 400);
    assert!(detail(&v).contains("base64"), "{v}");
    let (s, _) = c
        .admin(Method::PUT, &format!("{base}/firma"), Some(json!({})))
        .await;
    assert_eq!(s, 422, "png_base64 es requerido");
    let (s, _) = c.admin(Method::GET, &format!("{base}/sello"), None).await;
    assert_eq!(s, 400);
    let (_, g) = c.admin(Method::GET, &format!("{base}/firma"), None).await;
    assert_eq!(
        g["width"].as_u64(),
        Some(40),
        "los rechazos no cambian nada"
    );

    // Unknown key: 404 everywhere.
    let unknown = "/api/admin/keys/00000000-0000-4000-8000-000000000000/logos";
    assert_eq!(c.admin(Method::GET, unknown, None).await.0, 404);
    assert_eq!(
        c.admin(Method::GET, &format!("{unknown}/firma"), None)
            .await
            .0,
        404
    );
    assert_eq!(
        c.put_logo(
            "00000000-0000-4000-8000-000000000000",
            "firma",
            &png_of(4, 4)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        c.admin(Method::DELETE, &format!("{unknown}/firma"), None)
            .await
            .0,
        404
    );
    assert_eq!(
        c.admin(
            Method::GET,
            "/api/admin/keys/zzzzzzzzzzzzzzzzzz/logos",
            None
        )
        .await
        .0,
        404
    );

    // Delete: 204, then 404.
    let (s, _) = c
        .admin(Method::DELETE, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 204);
    let (s, _) = c
        .admin(Method::DELETE, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 404);
    let (s, _) = c
        .admin(Method::GET, &format!("{base}/recibido"), None)
        .await;
    assert_eq!(s, 404);

    // Revoked key: logos stay readable, but no new uploads (409).
    let (s, _) = c
        .admin(Method::DELETE, &format!("/api/admin/keys/{id}"), None)
        .await;
    assert_eq!(s, 204);
    let (s, v) = c.admin(Method::GET, &base, None).await;
    assert_eq!((s, v["logos"].as_array().unwrap().len()), (200, 3));
    let (s, v) = c.put_logo(&id, "firma", &png_of(4, 4)).await;
    assert_eq!(s, 409, "{v}");
}

#[tokio::test]
async fn profile_stamp_style() {
    let c = Client::new().await;
    let (_, id, _) = c.key("SGD").await;
    let create = |body: Value| c.admin(Method::POST, "/api/admin/profiles", Some(body));

    // Legacy: only visto_bueno → style derived.
    let (s, p) = create(json!({"key_id": id, "name": "VB", "visto_bueno": true})).await;
    assert_eq!(s, 201, "{p}");
    assert_eq!(
        (p["stamp_style"].as_str(), p["visto_bueno"].as_bool()),
        (Some("visto_bueno"), Some(true))
    );
    let (_, p0) = create(json!({"key_id": id, "name": "Normal"})).await;
    assert_eq!(
        (p0["stamp_style"].as_str(), p0["visto_bueno"].as_bool()),
        (Some("firma"), Some(false))
    );
    // An explicit style wins and sets visto_bueno.
    let (s, p) = create(
        json!({"key_id": id, "name": "Rec", "stamp_style": "Recibido", "visto_bueno": true}),
    )
    .await;
    assert_eq!(s, 201, "{p}");
    assert_eq!(
        (p["stamp_style"].as_str(), p["visto_bueno"].as_bool()),
        (Some("recibido"), Some(false))
    );
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = create(json!({"key_id": id, "name": "Malo", "stamp_style": "sello"})).await;
    assert_eq!(s, 422, "{v}");
    assert!(detail(&v).contains("stamp_style"), "{v}");

    // GET and list carry it.
    let (_, g) = c
        .admin(Method::GET, &format!("/api/admin/profiles/{pid}"), None)
        .await;
    assert_eq!(g["stamp_style"], "recibido");
    let (_, l) = c
        .admin(
            Method::GET,
            &format!("/api/admin/profiles?key_id={id}"),
            None,
        )
        .await;
    assert!(
        l["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["stamp_style"].is_string())
    );

    // PATCH: lone visto_bueno switches the style; stamp_style sets both.
    let path = format!("/api/admin/profiles/{pid}");
    let (s, u) = c
        .admin(Method::PATCH, &path, Some(json!({"visto_bueno": true})))
        .await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("visto_bueno"), Some(true))
    );
    let (_, u) = c
        .admin(Method::PATCH, &path, Some(json!({"visto_bueno": false})))
        .await;
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("firma"), Some(false))
    );
    let (_, u) = c
        .admin(
            Method::PATCH,
            &path,
            Some(json!({"stamp_style": "solo_logo"})),
        )
        .await;
    assert_eq!(
        (u["stamp_style"].as_str(), u["visto_bueno"].as_bool()),
        (Some("solo_logo"), Some(false))
    );
    let (s, _) = c
        .admin(Method::PATCH, &path, Some(json!({"stamp_style": "x"})))
        .await;
    assert_eq!(s, 422);
}

#[tokio::test]
async fn stored_logo_is_used_when_signing() {
    let www = common::serve_www().await;
    let c = Client::new().await;
    let (raw, id, _) = c.key("SGD").await;
    let ts_path = format!("/api/admin/keys/{id}/test-sign");
    let test_sign = |body: Value| c.admin(Method::POST, &ts_path, Some(body));
    let pdf_of = |run: &Value| {
        STANDARD
            .decode(run["pdf_base64"].as_str().unwrap())
            .unwrap()
    };

    // No stored logo and no server default: no image in the stamp.
    let (s, run) = test_sign(json!({"template": "a4-1p"})).await;
    assert_eq!(
        (s, run["ok"].as_bool(), run["stamp_style"].as_str()),
        (200, Some(true), Some("firma")),
        "{run}"
    );
    assert!(!has_image(&pdf_of(&run), 37, 23));

    for (kind, w, h) in [
        ("firma", 37, 23),
        ("solo_logo", 53, 29),
        ("recibido", 61, 31),
        ("visto_bueno", 43, 17),
        ("membrete", 71, 13),
    ] {
        let (s, v) = c.put_logo(&id, kind, &png_of(w, h)).await;
        assert_eq!(s, 200, "{v}");
    }

    // Each style picks its own stored logo, signs and validates.
    for (style, w, h) in [
        ("firma", 37, 23),
        ("solo_logo", 53, 29),
        ("recibido", 61, 31),
        ("visto_bueno", 43, 17),
    ] {
        let (s, run) = test_sign(json!({"template": "a4-1p", "stamp_style": style})).await;
        assert_eq!(
            (s, run["ok"].as_bool()),
            (200, Some(true)),
            "{style}: {run}"
        );
        assert_eq!(run["stamp_style"].as_str(), Some(style));
        assert_eq!(
            run["validation"]["valid"], true,
            "{style}: {}",
            run["validation"]
        );
        assert!(
            has_image(&pdf_of(&run), w, h),
            "{style}: logo {w}x{h} del sistema"
        );
    }
    let (s, v) = test_sign(json!({"template": "a4-1p", "stamp_style": "sello"})).await;
    assert_eq!(s, 422, "{v}");

    // With a profile its style applies (the request's stamp_style is ignored) and is echoed.
    let (_, p) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(json!({"key_id": id, "name": "Rec", "stamp_style": "recibido"})),
        )
        .await;
    let pid = p["id"].as_str().unwrap();
    let (_, run) =
        test_sign(json!({"template": "a4-1p", "profile_id": pid, "stamp_style": "firma"})).await;
    assert_eq!(
        (run["ok"].as_bool(), run["stamp_style"].as_str()),
        (Some(true), Some("recibido")),
        "{run}"
    );
    assert!(has_image(&pdf_of(&run), 61, 31));

    // A profile logo_url beats the stored logo.
    std::fs::write(www.dir.path().join("perfil.png"), png_of(19, 11)).unwrap();
    let (_, p) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(json!({"key_id": id, "name": "Con logo", "logo_url": format!("{}/perfil.png", www.base)})),
        )
        .await;
    let (_, run) = test_sign(json!({"template": "a4-1p", "profile_id": p["id"]})).await;
    assert_eq!(run["ok"].as_bool(), Some(true), "{run}");
    let pdf = pdf_of(&run);
    assert!(
        has_image(&pdf, 19, 11) && !has_image(&pdf, 37, 23),
        "logo_url del perfil"
    );

    // /api/sign: stored logo by default, request logo_url wins.
    std::fs::write(www.dir.path().join("propio.png"), png_of(23, 7)).unwrap();
    let sign = |path: &'static str, extra: Value| {
        let mut body = json!({
            "url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf",
            "pfx_url": format!("{}/fir.pfx", www.base), "pfx_password": "prueba123",
            "nombre_doc": "Oficio 1", "lugar_y_fecha": "Ayacucho, 1 de enero",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        c.call(Method::POST, path, &raw, None, Some(body))
    };
    let (s, _, pdf) = sign("/api/sign", json!({"stamp_style": "solo_logo"})).await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&pdf));
    assert!(has_image(&pdf, 53, 29));
    let (s, _, pdf) = sign("/api/sign", json!({"visto_bueno": true})).await;
    assert_eq!(s, 200);
    assert!(
        has_image(&pdf, 43, 17),
        "visto_bueno legado → logo visto_bueno"
    );
    let (s, _, pdf) = sign(
        "/api/sign",
        json!({"logo_url": format!("{}/propio.png", www.base)}),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        has_image(&pdf, 23, 7) && !has_image(&pdf, 37, 23),
        "logo_url de la petición"
    );
    let (s, _, pdf) = sign("/api/sign-membrete", json!({"stamp_style": "recibido"})).await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&pdf));
    assert!(has_image(&pdf, 71, 13), "membrete → logo membrete");

    // DNIe session: style and the stored logo travel inline to the agent.
    let (s, created, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "stamp_style": "recibido"})),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let ticket = created["ticket"].as_str().unwrap();
    let (s, doc, _) = c.call(Method::GET, &path, ticket, None, None).await;
    assert_eq!(s, 200, "{doc}");
    assert_eq!(doc["options"]["stamp_style"], "recibido");
    let (_, rec) = c
        .admin(
            Method::GET,
            &format!("/api/admin/keys/{id}/logos/recibido"),
            None,
        )
        .await;
    assert_eq!(doc["options"]["logo_png_base64"], rec["png_base64"]);
    // With a logo_url there is no inline logo.
    let (_, created, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "logo_url": "https://logo.test/x.png"})),
        )
        .await;
    let path = format!(
        "/api/sign-sessions/{}/document",
        created["session_id"].as_str().unwrap()
    );
    let (_, doc, _) = c
        .call(
            Method::GET,
            &path,
            created["ticket"].as_str().unwrap(),
            None,
            None,
        )
        .await;
    assert_eq!(doc["options"]["stamp_style"], "");
    assert!(doc["options"].get("logo_png_base64").is_none(), "{doc}");
    let (s, v, _) = c
        .call(
            Method::POST,
            "/api/sign-sessions",
            &raw,
            Some("signer-juan"),
            Some(json!({"url": format!("{}/a4-1p.pdf", www.base), "filename": "a4-1p.pdf", "stamp_style": "sello"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
}

#[tokio::test]
async fn system_reads_its_own_logo() {
    let c = Client::new().await;
    let (raw, id, _) = c.key("SGD").await;
    let (other_raw, _, _) = c.key("Otro").await;
    let firma = png_of(12, 6);
    let (s, l) = c.put_logo(&id, "firma", &firma).await;
    assert_eq!(s, 200, "{l}");

    // API key required.
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/firma", "", None, None)
        .await;
    assert_eq!(s, 401);

    // Raw PNG of the caller's logo, with its hash as ETag.
    let resp = c
        .http
        .get(format!("{}/api/logos/firma", c.base))
        .bearer_auth(&raw)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.headers()["content-type"], "image/png");
    assert_eq!(
        resp.headers()["etag"].to_str().unwrap(),
        format!("\"{}\"", l["sha256"].as_str().unwrap())
    );
    assert_eq!(resp.bytes().await.unwrap().to_vec(), firma);

    // Kind not uploaded, another system, unknown kind.
    let (s, v, _) = c
        .call(Method::GET, "/api/logos/visto_bueno", &raw, None, None)
        .await;
    assert_eq!((s, detail(&v)), (404, "Logo no encontrado".into()));
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/firma", &other_raw, None, None)
        .await;
    assert_eq!(s, 404, "cada sistema ve solo sus logos");
    let (s, _, _) = c
        .call(Method::GET, "/api/logos/sello", &raw, None, None)
        .await;
    assert_eq!(s, 400);
}
