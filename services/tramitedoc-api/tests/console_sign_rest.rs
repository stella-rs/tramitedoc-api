//! Console "Firmar" over REST: `test-sign-pdf` (uploaded PDF, test certificate, logo precedence) and `validate-pdf`.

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
    async fn call(&self, path: &str, token: &str, body: Value) -> (u16, Value) {
        let resp = self
            .http
            .request(Method::POST, format!("{}{path}", self.base))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn admin(&self, path: &str, body: Value) -> (u16, Value) {
        self.call(path, "admin-token", body).await
    }

    async fn admin_put(&self, path: &str, body: Value) -> u16 {
        let resp = self
            .http
            .request(Method::PUT, format!("{}{path}", self.base))
            .bearer_auth("admin-token")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        resp.status().as_u16()
    }
}

fn test_pdf(name: &str) -> String {
    let bytes = std::fs::read(common::repo_root().join("test/pdf").join(name)).unwrap();
    STANDARD.encode(bytes)
}

fn png_of(w: u32, h: u32) -> String {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w, h);
    enc.set_color(png::ColorType::Rgba);
    let mut wr = enc.write_header().unwrap();
    wr.write_image_data(&vec![9; (w * h * 4) as usize]).unwrap();
    wr.finish().unwrap();
    STANDARD.encode(out)
}

fn fields(v: &Value) -> Vec<&str> {
    let mut f: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    f.sort_unstable();
    f
}

#[tokio::test]
async fn test_sign_pdf_and_validate_pdf() {
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let c = Client {
        base: common::spawn(server).await,
        http: reqwest::Client::new(),
    };
    let pdf = test_pdf("a4-3p.pdf");

    // Admin only.
    let (s, _) = c
        .call(
            "/api/admin/test-sign-pdf",
            "user-token",
            json!({"pdf_base64": pdf}),
        )
        .await;
    assert_eq!(s, 403);

    // Built-in certificate, server default logo, every page.
    let (s, run) = c
        .admin(
            "/api/admin/test-sign-pdf",
            json!({"pdf_base64": format!("data:application/pdf;base64,{pdf}"), "filename": "oficio"}),
        )
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        fields(&run),
        [
            "certificate",
            "duration_ms",
            "error",
            "filename",
            "logo_source",
            "ok",
            "pages_stamped",
            "pdf_base64",
            "stamp_style",
            "validation"
        ]
    );
    assert_eq!(
        (
            run["ok"].as_bool(),
            run["pages_stamped"].as_u64(),
            run["stamp_style"].as_str()
        ),
        (Some(true), Some(3), Some("firma")),
        "{run}"
    );
    assert_eq!(run["certificate"]["source"], "builtin");
    assert!(run["certificate"]["id"].is_null());
    assert!(
        run["certificate"]["subject"]
            .as_str()
            .unwrap()
            .contains("12345678")
    );
    assert_eq!(run["logo_source"], "default");
    assert_eq!(run["validation"]["count"], 3, "{run}");
    let signed = run["pdf_base64"].as_str().unwrap().to_string();
    assert!(signed.starts_with("JVBER"));

    // Server-side validation of that output: same shape as /api/validate.
    let (s, v) = c
        .admin("/api/admin/validate-pdf", json!({"pdf_base64": signed}))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["count"], 3, "{v}");
    assert_eq!(v["signatures"].as_array().unwrap().len(), 3);
    assert!(
        v.get("valid").is_some() && v.get("message").is_some(),
        "{v}"
    );
    let (s, v) = c
        .admin("/api/admin/validate-pdf", json!({"pdf_base64": pdf}))
        .await;
    assert_eq!((s, v["count"].as_u64()), (200, Some(0)), "{v}");

    // A one-off logo, a style and the first page only.
    let (s, run) = c
        .admin(
            "/api/admin/test-sign-pdf",
            json!({"pdf_base64": pdf, "logo_png_base64": png_of(40, 20), "stamp_style": "recibido",
                   "page_mode": "first", "stamp_x": 120, "stamp_y": 300, "motivo": "Prueba", "cargo": "Jefe"}),
        )
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        (
            run["ok"].as_bool(),
            run["pages_stamped"].as_u64(),
            run["stamp_style"].as_str(),
            run["logo_source"].as_str()
        ),
        (Some(true), Some(1), Some("recibido"), Some("upload")),
        "{run}"
    );

    // An entity's logo of the effective kind, built-in cert (the entity has no test certificates).
    let (s, t) = c
        .admin(
            "/api/admin/tenants",
            json!({"name": "Entidad A", "issuer": "https://auth.entidad-a.test", "audiences": ["sgd"]}),
        )
        .await;
    assert_eq!(s, 201, "{t}");
    let slug = t["slug"].as_str().unwrap();
    let put = c
        .admin_put(
            &format!("/api/admin/tenants/{slug}/logos/firma"),
            json!({"png_base64": png_of(30, 12)}),
        )
        .await;
    assert_eq!(put, 200);
    let (s, run) = c
        .admin(
            "/api/admin/test-sign-pdf",
            json!({"pdf_base64": pdf, "tenant": slug}),
        )
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        (
            run["ok"].as_bool(),
            run["logo_source"].as_str(),
            run["certificate"]["source"].as_str()
        ),
        (Some(true), Some("tenant"), Some("builtin")),
        "{run}"
    );

    // Bad input.
    let other = "00000000-0000-4000-8000-000000000000";
    for (body, want) in [
        (json!({}), 422),
        (json!({"pdf_base64": "%%%"}), 422),
        (json!({"pdf_base64": STANDARD.encode(b"hola")}), 422),
        (
            json!({"pdf_base64": pdf, "logo_png_base64": STANDARD.encode(b"GIF89a")}),
            422,
        ),
        (json!({"pdf_base64": pdf, "certificate_id": other}), 422),
        (json!({"pdf_base64": pdf, "stamp_style": "sello"}), 422),
        (json!({"pdf_base64": pdf, "page_mode": "todas"}), 422),
        (
            json!({"pdf_base64": pdf, "tenant": "zzzzzzzzzzzzzzzzzz"}),
            404,
        ),
        (
            json!({"pdf_base64": pdf, "tenant": slug, "certificate_id": other}),
            404,
        ),
        (json!({"pdf_base64": pdf, "profile_id": other}), 404),
    ] {
        let (s, v) = c.admin("/api/admin/test-sign-pdf", body.clone()).await;
        assert_eq!(s, want, "{body}: {v}");
    }
    let (s, _) = c
        .admin(
            "/api/admin/validate-pdf",
            json!({"pdf_base64": STANDARD.encode(b"hola")}),
        )
        .await;
    assert_eq!(s, 422);
}

/// `/ByteRange` comes from the uploaded PDF: out of the file it is an invalid signature, not a dropped request.
#[tokio::test]
async fn a_hostile_byte_range_is_an_invalid_signature() {
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let c = Client {
        base: common::spawn(server).await,
        http: reqwest::Client::new(),
    };
    let body = json!({"pdf_base64": test_pdf("a4-1p.pdf")});
    let (_, run) = c.admin("/api/admin/test-sign-pdf", body).await;
    let mut pdf = STANDARD
        .decode(run["pdf_base64"].as_str().unwrap())
        .unwrap();
    let open = b"/ByteRange";
    let at = pdf.windows(open.len()).position(|w| w == open).unwrap() + open.len();
    let end = at + pdf[at..].iter().position(|b| *b == b']').unwrap();
    let hostile = format!("{:<1$}", " [0 9999999 0 10", end - at);
    assert_eq!(hostile.len(), end - at, "mismo tamaño: no mueve el resto");
    pdf[at..end].copy_from_slice(hostile.as_bytes());

    let body = json!({"pdf_base64": STANDARD.encode(pdf)});
    let (s, v) = c.admin("/api/admin/validate-pdf", body).await;
    assert_eq!((s, v["valid"].as_bool()), (200, Some(false)), "{v}");
}
