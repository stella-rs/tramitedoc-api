//! Server certificates over REST: upload (sealed), who may use them, recent 2FA, deactivation and signing with `certificate_id`.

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
    www: common::Www,
}

impl Env {
    async fn new() -> Self {
        let www = common::serve_www().await;
        let server = common::test_server(Arc::new(MemoryKeys::default()));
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
    ) -> (u16, Value, Vec<u8>) {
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

    async fn upload(&self, password: &str) -> (u16, Value) {
        let pfx = std::fs::read(common::repo_root().join("test/pki/fir.p12")).unwrap();
        let body =
            json!({"name": "Firma de Juan", "pfx": STANDARD.encode(pfx), "password": password});
        self.admin(Method::POST, "/api/admin/certificates", Some(body))
            .await
    }

    async fn key(&self) -> String {
        let (s, v) = self
            .admin(
                Method::POST,
                "/api/admin/keys",
                Some(json!({"name": "SGD"})),
            )
            .await;
        assert_eq!(s, 201, "{v}");
        v["key"].as_str().unwrap().to_string()
    }

    async fn sign(&self, key: &str, signer: Option<&str>, cert: &str) -> (u16, Value, Vec<u8>) {
        let body = json!({
            "url": format!("{}/a4-1p.pdf", self.www.base), "filename": "a4-1p.pdf",
            "certificate_id": cert,
        });
        self.call(Method::POST, "/api/sign", key, signer, Some(body))
            .await
    }
}

fn detail(v: &Value) -> &str {
    v["detail"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn upload_list_and_sign_with_own_certificate() {
    let env = Env::new().await;
    let (s, v) = env.upload("incorrecta").await;
    assert_eq!(s, 422, "{v}");
    let (s, cert) = env.upload("prueba123").await;
    assert_eq!(s, 201, "{cert}");
    assert_eq!(cert["dni"], "12345678");
    assert!(cert.get("sealed").is_none() && cert.get("password").is_none());
    let (s, _) = env.upload("prueba123").await;
    assert_eq!(s, 409);
    let id = cert["id"].as_str().unwrap().to_string();

    let key = env.key().await;
    let (s, mine, _) = env
        .call(
            Method::GET,
            "/api/certificates",
            &key,
            Some("signer-juan"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{mine}");
    assert_eq!(mine["certificates"][0]["id"], id.as_str());
    let (_, other, _) = env
        .call(
            Method::GET,
            "/api/certificates",
            &key,
            Some("signer-otro"),
            None,
        )
        .await;
    assert_eq!(other["certificates"].as_array().unwrap().len(), 0);

    let (s, v, pdf) = env.sign(&key, Some("signer-juan"), &id).await;
    assert_eq!(s, 200, "{v}");
    let list = td_application::signatures::list(&pdf).unwrap();
    assert_eq!(list[0].dni, "12345678");
    let (_, audit) = env.admin(Method::GET, "/api/admin/audit", None).await;
    assert_eq!(audit["audit"][0]["signer"]["dni"], "12345678");
    assert_eq!(audit["audit"][0]["cert_serial"], cert["serial"]);
    let (_, got) = env
        .admin(Method::GET, &format!("/api/admin/certificates/{id}"), None)
        .await;
    assert!(got["last_used_at"].is_string(), "{got}");
}

#[tokio::test]
async fn only_the_owner_with_recent_2fa_can_sign() {
    let env = Env::new().await;
    let (_, cert) = env.upload("prueba123").await;
    let id = cert["id"].as_str().unwrap().to_string();
    let key = env.key().await;

    let (s, v, _) = env.sign(&key, None, &id).await;
    assert_eq!(s, 401, "{v}");
    let (s, v, _) = env.sign(&key, Some("signer-otro"), &id).await;
    assert_eq!(
        (s, detail(&v)),
        (403, "El certificado no pertenece al usuario")
    );
    let (s, v, _) = env.sign(&key, Some("signer-sin-2fa"), &id).await;
    assert!(s == 403 && detail(&v).contains("segundo factor"), "{v}");
    let (s, v, _) = env.sign(&key, Some("signer-viejo"), &id).await;
    assert!(
        s == 403 && detail(&v).contains("vuelva a iniciar sesión"),
        "{v}"
    );

    // An admin can allow another user explicitly (e.g. an institutional certificate).
    let path = format!("/api/admin/certificates/{id}");
    let (s, v) = env
        .admin(
            Method::PATCH,
            &path,
            Some(json!({"allowed_subjects": ["u-otro", " "]})),
        )
        .await;
    assert_eq!((s, v["allowed_subjects"].clone()), (200, json!(["u-otro"])));
    let (s, v, _) = env.sign(&key, Some("signer-otro"), &id).await;
    assert_eq!(s, 200, "{v}");

    let (s, _) = env
        .admin(Method::PATCH, &path, Some(json!({"is_active": false})))
        .await;
    assert_eq!(s, 200);
    let (s, v, _) = env.sign(&key, Some("signer-juan"), &id).await;
    assert_eq!((s, detail(&v)), (403, "El certificado está desactivado"));

    let (s, _) = env.admin(Method::DELETE, &path, None).await;
    assert_eq!(s, 204);
    let (s, _) = env.admin(Method::GET, &path, None).await;
    assert_eq!(s, 404);
}

/// RFC 9470: missing second factor or an old login is a 403 with `code` and an `insufficient_user_authentication` challenge.
#[tokio::test]
async fn step_up_signals_mfa_and_reauth() {
    let env = Env::new().await;
    let (_, cert) = env.upload("prueba123").await;
    let id = cert["id"].as_str().unwrap().to_string();
    let key = env.key().await;
    let body = json!({
        "url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf",
        "certificate_id": id,
    });
    let cases = [
        (
            "signer-sin-2fa",
            "mfa_required",
            "Firmar con un certificado del servidor requiere iniciar sesión con segundo factor",
            "Firmar con un certificado del servidor requiere iniciar sesion con segundo factor",
        ),
        (
            "signer-viejo",
            "reauth_required",
            "El inicio de sesión es antiguo: vuelva a iniciar sesión para firmar",
            "El inicio de sesion es antiguo: vuelva a iniciar sesion para firmar",
        ),
        (
            "signer-sin-auth-time",
            "reauth_required",
            "El inicio de sesión es antiguo: vuelva a iniciar sesión para firmar",
            "El inicio de sesion es antiguo: vuelva a iniciar sesion para firmar",
        ),
    ];
    for (signer, code, detail, description) in cases {
        let resp = env
            .http
            .post(format!("{}/api/sign", env.base))
            .bearer_auth(&key)
            .header("x-signer-token", signer)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403, "{signer}");
        let challenge = resp.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            challenge,
            format!(
                "Bearer error=\"insufficient_user_authentication\", error_description=\"{description}\", max_age=3600"
            ),
            "{signer}"
        );
        let v: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(v, json!({"detail": detail, "code": code}), "{signer}");
    }

    // Certificate errors that a new login doesn't fix carry no step-up signal.
    let resp = env
        .http
        .post(format!("{}/api/sign", env.base))
        .bearer_auth(&key)
        .header("x-signer-token", "signer-otro")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    assert!(resp.headers().get("www-authenticate").is_none());
    let v: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        v,
        json!({"detail": "El certificado no pertenece al usuario"})
    );

    // Listing one's certificates needs no second factor.
    let (s, v, _) = env
        .call(
            Method::GET,
            "/api/certificates",
            &key,
            Some("signer-sin-2fa"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["certificates"][0]["id"], id.as_str());
}

/// The certificate's key: asked after the second factor and the ownership, wrong ones audited, five of them lock it.
#[tokio::test]
async fn a_protected_certificate_signs_only_with_its_key() {
    const KEY: &str = "clave del gerente";
    let env = Env::new().await;
    let (_, cert) = env.upload("prueba123").await;
    assert_eq!(cert["has_key"], json!(false));
    let id = cert["id"].as_str().unwrap().to_string();
    let path = format!("/api/admin/certificates/{id}");
    let (s, v) = env
        .admin(Method::PATCH, &path, Some(json!({"certificate_key": KEY})))
        .await;
    assert_eq!((s, &v["has_key"]), (200, &json!(true)), "{v}");
    let key = env.key().await;
    let sign = async |route: &str, signer: &str, k: Option<&str>| {
        let body = json!({
            "url": format!("{}/a4-1p.pdf", env.www.base), "filename": "a4-1p.pdf",
            "certificate_id": id, "certificate_key": k,
            "nombre_doc": "OFICIO 1", "lugar_y_fecha": "Lima, 1 de enero",
        });
        let (s, v, _) = env
            .call(Method::POST, route, &key, Some(signer), Some(body))
            .await;
        (s, v["code"].as_str().unwrap_or_default().to_string())
    };
    let refused = |code: &str| (403, code.to_string());
    let signed = (200, String::new());
    let (doc, juan) = ("/api/sign", "signer-juan");
    // Nobody else gets to try keys, and a login to renew comes first.
    assert_eq!(sign(doc, "signer-otro", Some("mala")).await, refused(""));
    assert_eq!(
        sign(doc, "signer-viejo", Some("mala")).await,
        refused("reauth_required")
    );
    assert_eq!(
        sign(doc, juan, None).await,
        refused("certificate_key_required")
    );
    assert_eq!(sign(doc, juan, Some(KEY)).await, signed);
    assert_eq!(sign("/api/sign-membrete", juan, Some(KEY)).await, signed);
    for _ in 0..4 {
        assert_eq!(
            sign("/api/sign-membrete", juan, Some("mala")).await,
            refused("certificate_key_invalid")
        );
    }
    for k in ["mala", KEY] {
        assert_eq!(
            sign(doc, juan, Some(k)).await,
            refused("certificate_key_locked")
        );
    }

    let (_, v) = env
        .admin(
            Method::GET,
            "/api/admin/audit?kind=event&success=false&limit=200",
            None,
        )
        .await;
    // Another user, the old login, four wrong keys and two while locked; not the request for the key.
    assert_eq!(v["total"], json!(8), "{v}");
    assert!(!v.to_string().contains("mala"), "{v}");
}
