//! Test certificates of the entity managed from its SGD: the same ones the console shows.

use reqwest::Method;
use serde_json::{Value, json};

use super::{Env, fir_p12};

const PATH: &str = "/api/sgd/test-certificates";

#[tokio::test]
async fn test_certificates_shared_with_the_console() {
    let env = Env::new().await;
    let (a, b) = (env.tenant("GORE").await, env.tenant("OTRA").await);
    let (_, key) = env.key("SGD GORE", a["id"].as_str()).await;
    let (_, other) = env.key("SGD OTRA", b["id"].as_str()).await;
    let (_, legacy) = env.key("Antiguo", None).await;
    assert_eq!(env.call(Method::GET, PATH, &legacy, None).await.0, 403);
    let users = json!({"users": [{"dni": "12345678", "full_name": "ROJAS JUAN"}]});
    env.call(Method::PUT, "/api/sgd/users", &key, Some(users))
        .await;
    let real = json!({"name": "Real", "pfx_base64": fir_p12(), "password": "prueba123"});
    let (s, real) = env
        .call(Method::POST, "/api/sgd/certificates", &key, Some(real))
        .await;
    assert_eq!(s, 201, "{real}");

    let body = |dni: &str, k: &str, replace: bool| {
        Some(json!({"dni": dni, "certificate_key": k, "replace": replace}))
    };
    let generate = async |b: Option<Value>| env.call(Method::POST, PATH, &key, b).await;
    assert_eq!(
        generate(body("87654321", "clave larga", false)).await.0,
        404
    );
    assert_eq!(generate(body("12345678", "corta", false)).await.0, 422);
    let (s, cert) = generate(body("12345678", "clave larga", false)).await;
    assert_eq!((s, &cert["is_test"]), (201, &json!(true)), "{cert}");
    assert_eq!(
        generate(body("12345678", "clave larga", false)).await.0,
        409
    );
    let (s, cert) = generate(body("12345678", "clave larga", true)).await;
    assert_eq!(s, 201, "{cert}");

    // Each list has only its kind, and the console sees the same one.
    let list = async |path: &str, k: &str| env.call(Method::GET, path, k, None).await.1;
    let tests = list(PATH, &key).await;
    assert_eq!(
        (&tests["total"], &tests["certificates"][0]),
        (&json!(1), &cert)
    );
    let reals = list("/api/sgd/certificates", &key).await;
    assert_eq!(
        (&reals["total"], &reals["certificates"][0]["id"]),
        (&json!(1), &real["id"])
    );
    assert_eq!(list(PATH, &other).await["total"], 0);
    let console = format!("/api/admin/certificates/{}", cert["id"].as_str().unwrap());
    assert_eq!(env.admin(Method::GET, &console, None).await.1, cert);

    let path = format!("{PATH}/{}", cert["id"].as_str().unwrap());
    let change =
        json!({"name": "Demo", "is_active": false, "is_test": false, "allowed_subjects": ["u"]});
    let (s, v) = env
        .call(Method::PATCH, &path, &key, Some(change.clone()))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            &v["name"],
            &v["is_active"],
            &v["is_test"],
            &v["allowed_subjects"]
        ),
        (&json!("Demo"), &json!(false), &json!(true), &json!([]))
    );
    assert_eq!(list(PATH, &key).await["total"], 1, "inactivo, pero se ve");

    // Neither another entity's nor a real one.
    let of_real = format!("{PATH}/{}", real["id"].as_str().unwrap());
    for (p, k) in [(&path, &other), (&of_real, &key)] {
        assert_eq!(
            env.call(Method::PATCH, p, k, Some(change.clone())).await.0,
            404
        );
        assert_eq!(env.call(Method::DELETE, p, k, None).await.0, 404);
    }
    assert_eq!(env.call(Method::DELETE, &path, &key, None).await.0, 204);
    assert_eq!(env.admin(Method::GET, &console, None).await.0, 404);
}
