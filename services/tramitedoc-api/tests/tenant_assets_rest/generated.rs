//! Test certificates generated for the entity's SGD users, and a console test signed with one.

use super::*;

const KEY: &str = "clave de Ñusta";

#[tokio::test]
async fn generated_for_an_sgd_user_and_signs_only_tests() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let (slug, tid) = (a["slug"].as_str().unwrap(), a["id"].as_str().unwrap());
    let (key_id, key) = env.key("SGD A", slug).await;
    let users = json!({"users": [
        {"dni": "12345678", "full_name": "NÚÑEZ ROJAS JUAN"}, {"dni": "CE001", "full_name": "OTRO"},
    ]});
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/users", &key, None, Some(users))
        .await;
    assert_eq!(s, 200, "{v}");

    let path = format!("/api/admin/tenants/{slug}/test-certificates");
    let body = |dni: &str| Some(json!({"dni": dni, "certificate_key": KEY}));
    let (s, _) = env
        .call(Method::POST, &path, &key, None, body("12345678"))
        .await;
    assert!(s == 401 || s == 403, "{s}");
    for (dni, want) in [("87654321", 404), ("CE001", 422)] {
        let (s, v) = env.admin(Method::POST, &path, body(dni)).await;
        assert_eq!(s, want, "{dni}: {v}");
    }
    let (s, v) = env.admin(Method::POST, &path, Some(json!({}))).await;
    assert_eq!(s, 422, "{v}");

    let (s, cert) = env.admin(Method::POST, &path, body("12345678")).await;
    assert_eq!(s, 201, "{cert}");
    assert_eq!(
        (
            &cert["name"],
            &cert["dni"],
            &cert["is_test"],
            &cert["tenant_id"],
            &cert["holder_name"]
        ),
        (
            &json!("NÚÑEZ ROJAS JUAN"),
            &json!("12345678"),
            &json!(true),
            &json!(tid),
            &json!("NÚÑEZ ROJAS JUAN")
        ),
        "{cert}"
    );
    let subject = cert["subject"].as_str().unwrap();
    assert!(subject.contains("PRUEBA NÚÑEZ"), "{subject}");
    assert!(
        cert["issuer"].as_str().unwrap().contains("NO CONFIAR"),
        "{cert}"
    );
    assert!(cert.get("password").is_none() && cert.get("pfx").is_none());
    let (s, v) = env.admin(Method::POST, &path, body("12345678")).await;
    assert_eq!(s, 409, "{v}");

    let id = cert["id"].as_str().unwrap();
    let (s, run) = env
        .admin(
            Method::POST,
            &format!("/api/admin/keys/{key_id}/test-sign"),
            Some(json!({"template": "a4-1p", "certificate_key": KEY})),
        )
        .await;
    assert_eq!(
        (s, &run["ok"], &run["certificate"]["id"]),
        (200, &json!(true), &json!(id)),
        "{run}"
    );
    assert_eq!(run["validation"]["count"], 1, "{run}");

    // It never becomes a real one: nothing trusts its CA.
    let cert_path = format!("/api/admin/certificates/{id}");
    let (s, v) = env
        .admin(Method::PATCH, &cert_path, Some(json!({"is_test": false})))
        .await;
    assert!((400..500).contains(&s), "{s} {v}");
    let (_, v) = env.admin(Method::GET, &cert_path, None).await;
    assert_eq!(v["is_test"], json!(true));

    // Deactivated or deleted: a new one may be generated.
    let (s, _) = env.admin(Method::DELETE, &cert_path, None).await;
    assert!(s < 300, "{s}");
    let (s, _) = env.admin(Method::POST, &path, body("12345678")).await;
    assert_eq!(s, 201);
}

#[tokio::test]
async fn its_key_is_asked_hashed_and_locks() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let slug = a["slug"].as_str().unwrap();
    let (key_id, key) = env.key("SGD A", slug).await;
    let users = json!({"users": [{"dni": "12345678", "full_name": "ROJAS JUAN"}]});
    env.call(Method::PUT, "/api/sgd/users", &key, None, Some(users))
        .await;
    let path = format!("/api/admin/tenants/{slug}/test-certificates");
    for bad in [
        json!({"dni": "12345678"}),
        json!({"dni": "12345678", "certificate_key": "corta"}),
        json!({"dni": "12345678", "certificate_key": "         "}),
    ] {
        let (s, v) = env.admin(Method::POST, &path, Some(bad)).await;
        assert_eq!(s, 422, "{v}");
    }
    let good = json!({"dni": "12345678", "certificate_key": KEY});
    let (s, cert) = env.admin(Method::POST, &path, Some(good)).await;
    assert_eq!((s, &cert["has_key"]), (201, &json!(true)), "{cert}");
    assert!(!cert.to_string().contains("argon2"), "{cert}");

    let run = format!("/api/admin/keys/{key_id}/test-sign");
    let sign = async |k: Option<&str>| {
        let body = json!({"template": "a4-1p", "certificate_key": k});
        env.admin(Method::POST, &run, Some(body)).await
    };
    let refused = async |k: Option<&str>, code: &str| {
        let (s, v) = sign(k).await;
        assert_eq!((s, &v["code"]), (403, &json!(code)), "{v}");
        v["detail"].as_str().unwrap().to_string()
    };
    refused(None, "certificate_key_required").await;
    refused(Some(""), "certificate_key_required").await;
    let detail = refused(Some("otra clave"), "certificate_key_invalid").await;
    assert!(detail.contains("quedan 4 intentos"), "{detail}");
    let (s, v) = sign(Some(KEY)).await;
    assert_eq!((s, &v["ok"]), (200, &json!(true)), "{v}");

    for _ in 0..4 {
        refused(Some("otra clave"), "certificate_key_invalid").await;
    }
    refused(Some("otra clave"), "certificate_key_locked").await;
    // Locked for the right one too, until the administrator sets another.
    refused(Some(KEY), "certificate_key_locked").await;
    let cert_path = format!("/api/admin/certificates/{}", cert["id"].as_str().unwrap());
    let change = |k: &str| Some(json!({"certificate_key": k}));
    let (s, _) = env.admin(Method::PATCH, &cert_path, change("corta")).await;
    assert_eq!(s, 422);
    let (s, _) = env
        .admin(Method::PATCH, &cert_path, change("clave nueva"))
        .await;
    assert_eq!(s, 200);
    refused(Some(KEY), "certificate_key_invalid").await;
    let (s, v) = sign(Some("clave nueva")).await;
    assert_eq!((s, &v["ok"]), (200, &json!(true)), "{v}");

    // Audited: the wrong keys, not the request for one; never a key.
    let (_, v) = env
        .admin(
            Method::GET,
            "/api/admin/audit?kind=event&action=test.sign&success=false&limit=200",
            None,
        )
        .await;
    assert_eq!(v["total"], json!(8), "{v}");
    let (_, v) = env
        .admin(Method::GET, "/api/admin/audit?kind=all&limit=200", None)
        .await;
    let dump = v.to_string();
    for secret in [KEY, "otra clave", "clave nueva", "argon2"] {
        assert!(!dump.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn regenerating_replaces_only_the_generated_one() {
    let env = Env::new().await;
    let a = env.tenant("Entidad A", ISSUER_A).await;
    let b = env.tenant("Entidad B", "https://auth.entidad-b.test").await;
    let users = json!({"users": [
        {"dni": "12345678", "full_name": "ROJAS JUAN"}, {"dni": "11111111", "full_name": "PÉREZ ANA"},
    ]});
    let slug = |t: &Value| t["slug"].as_str().unwrap().to_string();
    let path = |t: &Value| format!("/api/admin/tenants/{}/test-certificates", slug(t));
    for t in [&a, &b] {
        let (_, key) = env.key(&slug(t), &slug(t)).await;
        let (s, v) = env
            .call(
                Method::PUT,
                "/api/sgd/users",
                &key,
                None,
                Some(users.clone()),
            )
            .await;
        assert_eq!(s, 200, "{v}");
    }
    let generate = async |t: &Value, dni: &str, key: &str, replace: bool| {
        let body = json!({"dni": dni, "certificate_key": key, "replace": replace});
        let (s, v) = env.admin(Method::POST, &path(t), Some(body)).await;
        (s, v["id"].as_str().unwrap_or_default().to_string())
    };
    let ids = async || {
        let (_, v) = env
            .admin(Method::GET, "/api/admin/certificates", None)
            .await;
        let certs = v["certificates"].as_array().unwrap().iter();
        certs
            .map(|c| c["id"].as_str().unwrap().to_string())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (_, old) = generate(&a, "12345678", KEY, false).await;
    let (_, colleague) = generate(&a, "11111111", KEY, false).await;
    let (_, elsewhere) = generate(&b, "12345678", KEY, false).await;
    // An uploaded test certificate of the same person: nobody else may have that file.
    let pfx = std::fs::read(common::repo_root().join("test/pki/fir.p12")).unwrap();
    let body = json!({
        "name": "Subido", "pfx": base64::engine::general_purpose::STANDARD.encode(pfx),
        "password": "prueba123", "tenant_id": a["id"], "is_test": true,
    });
    let (s, up) = env
        .admin(Method::POST, "/api/admin/certificates", Some(body))
        .await;
    assert_eq!((s, &up["dni"]), (201, &json!("12345678")), "{up}");
    let uploaded = up["id"].as_str().unwrap().to_string();

    // A refused key keeps the one there was.
    assert_eq!(generate(&a, "12345678", "corta", true).await.0, 422);
    assert!(ids().await.contains(&old));
    let (s, renewed) = generate(&a, "12345678", "clave nueva", true).await;
    assert_eq!(s, 201);
    let want = [renewed, colleague, elsewhere, uploaded];
    assert_eq!(ids().await, want.into_iter().collect());
}
