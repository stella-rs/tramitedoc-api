//! System logos over REST: admin CRUD, profile stamp styles, and the stored logo applied when signing.

#[path = "../common.rs"]
mod common;
mod crud;
mod signing;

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
