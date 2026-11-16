//! Console test runs over REST: key slugs (`/system/<slug>`), bundled templates and `test-sign` with the system's profiles.

mod common;

use std::sync::Arc;

use api_application::memory::MemoryKeys;
use reqwest::Method;
use serde_json::{Value, json};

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
    ) -> (u16, Value) {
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
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, "admin-token", body).await
    }
}

fn is_slug(s: &str) -> bool {
    s.len() == 18
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

#[tokio::test]
async fn slug_templates_and_test_sign() {
    let server = common::test_server(Arc::new(MemoryKeys::default()));
    let c = Client {
        base: common::spawn(server).await,
        http: reqwest::Client::new(),
    };

    // Creating a key returns its id and slug; GET accepts either.
    let (s, created) = c
        .admin(
            Method::POST,
            "/api/admin/keys",
            Some(json!({"name": "SGD"})),
        )
        .await;
    assert_eq!(s, 201, "{created}");
    let (id, slug) = (
        created["id"].as_str().unwrap().to_string(),
        created["slug"].as_str().unwrap().to_string(),
    );
    assert!(is_slug(&slug), "{slug}");
    let (s, by_slug) = c
        .admin(Method::GET, &format!("/api/admin/keys/{slug}"), None)
        .await;
    assert_eq!(
        (s, by_slug["id"].as_str()),
        (200, Some(id.as_str())),
        "{by_slug}"
    );
    let (s, by_id) = c
        .admin(Method::GET, &format!("/api/admin/keys/{id}"), None)
        .await;
    assert_eq!((s, by_id["slug"].as_str()), (200, Some(slug.as_str())));
    let (s, _) = c
        .admin(Method::GET, "/api/admin/keys/zzzzzzzzzzzzzzzzzz", None)
        .await;
    assert_eq!(s, 404);
    let (_, list) = c.admin(Method::GET, "/api/admin/keys", None).await;
    assert_eq!(list["keys"][0]["slug"].as_str(), Some(slug.as_str()));

    // Templates: admin only, the 16 bundled PDFs (7 synthetic + 9 SGD) and the test certificate.
    let (s, _) = c
        .call(Method::GET, "/api/admin/test-templates", "", None)
        .await;
    assert_eq!(s, 401);
    let (s, t) = c
        .admin(Method::GET, "/api/admin/test-templates", None)
        .await;
    assert_eq!(s, 200, "{t}");
    assert_eq!(t["templates"].as_array().unwrap().len(), 16);
    assert!(
        t["certificate"]["subject"]
            .as_str()
            .unwrap()
            .contains("12345678"),
        "{t}"
    );

    // One template's PDF for the console preview.
    let (s, pdf) = c
        .admin(Method::GET, "/api/admin/test-templates/a4-1p", None)
        .await;
    assert_eq!(
        (s, pdf["filename"].as_str()),
        (200, Some("a4-1p.pdf")),
        "{pdf}"
    );
    assert!(pdf["pdf_base64"].as_str().unwrap().starts_with("JVBER"));
    let (s, _) = c
        .admin(Method::GET, "/api/admin/test-templates/nope", None)
        .await;
    assert_eq!(s, 404);

    // Without a profile: signs every page and validates the output.
    let path = format!("/api/admin/keys/{id}/test-sign");
    let (s, run) = c
        .admin(Method::POST, &path, Some(json!({"template": "a4-3p"})))
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        (run["ok"].as_bool(), run["pages_stamped"].as_u64()),
        (Some(true), Some(3)),
        "{run}"
    );
    assert!(run["pdf_base64"].as_str().unwrap().starts_with("JVBER"));
    // "all" = one signature per page, each valid.
    assert_eq!(run["validation"]["count"], 3);
    assert_eq!(run["validation"]["valid"], true, "{}", run["validation"]);

    // A real SGD template (2 pages): signs and validates like the synthetic ones.
    let (s, run) = c
        .admin(
            Method::POST,
            &path,
            Some(json!({"template": "sgd-oficio-multiple"})),
        )
        .await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(
        (run["ok"].as_bool(), run["pages_stamped"].as_u64()),
        (Some(true), Some(2)),
        "{run}"
    );
    assert_eq!(run["validation"]["valid"], true, "{}", run["validation"]);

    // With the key's profile (first page only).
    let (s, p) = c
        .admin(
            Method::POST,
            "/api/admin/profiles",
            Some(
                json!({"key_id": id, "name": "Primera", "page_mode": "first", "reason": "Prueba"}),
            ),
        )
        .await;
    assert_eq!(s, 201, "{p}");
    let pid = p["id"].as_str().unwrap();
    let (s, run) = c
        .admin(
            Method::POST,
            &path,
            Some(json!({"template": "a4-3p", "profile_id": pid})),
        )
        .await;
    assert_eq!(
        (s, run["ok"].as_bool(), run["pages_stamped"].as_u64()),
        (200, Some(true), Some(1)),
        "{run}"
    );
    assert_eq!(run["profile_id"].as_str(), Some(pid));

    // Another key's profile, unknown template, unknown key.
    let (_, other) = c
        .admin(
            Method::POST,
            "/api/admin/keys",
            Some(json!({"name": "Otro"})),
        )
        .await;
    let other_path = format!(
        "/api/admin/keys/{}/test-sign",
        other["id"].as_str().unwrap()
    );
    let (s, _) = c
        .admin(
            Method::POST,
            &other_path,
            Some(json!({"template": "a4-1p", "profile_id": pid})),
        )
        .await;
    assert_eq!(s, 403);
    // Negative template: rejected with a clear error, and flagged as such.
    let (s, run) = c
        .admin(
            Method::POST,
            &path,
            Some(json!({"template": "broken-xref"})),
        )
        .await;
    assert_eq!(
        (s, run["ok"].as_bool(), run["expect"].as_str()),
        (200, Some(false), Some("rejected")),
        "{run}"
    );
    assert!(run["error"].as_str().unwrap().contains("xref"), "{run}");
    let (s, _) = c
        .admin(Method::POST, &path, Some(json!({"template": "nope"})))
        .await;
    assert_eq!(s, 404);
    let (s, _) = c
        .admin(
            Method::POST,
            "/api/admin/keys/00000000-0000-4000-8000-000000000000/test-sign",
            Some(json!({"template": "a4-1p"})),
        )
        .await;
    assert_eq!(s, 404);
}
