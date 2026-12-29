//! Certificates of the entity managed with the system key.

use super::*;

#[tokio::test]
async fn certificates_of_the_entity() {
    let env = Env::new().await;
    let a = env.tenant("GORE").await;
    let b = env.tenant("OTRA").await;
    let tid = a["id"].as_str().unwrap();
    let (_, key) = env.key("SGD GORE", Some(tid)).await;
    let (_, other) = env.key("SGD OTRA", Some(b["id"].as_str().unwrap())).await;
    let (_, legacy) = env.key("Antiguo", None).await;

    let (s, v) = env
        .call(Method::GET, "/api/sgd/certificates", &legacy, None)
        .await;
    assert_eq!(s, 403, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, v) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(json!({"name": "Firma", "pfx_base64": fir_p12(), "password": "incorrecta"})),
        )
        .await;
    assert_eq!(s, 422, "{v}");

    // Upload: same checks as the admin one, entity forced, never a test certificate.
    let (s, cert) = env
        .call(
            Method::POST,
            "/api/sgd/certificates",
            &key,
            Some(
                json!({"name": "Firma de Juan", "pfx_base64": fir_p12(), "password": "prueba123",
                        "allowed_subjects": ["u-1"], "tenant_id": null, "is_test": true}),
            ),
        )
        .await;
    assert_eq!(s, 201, "{cert}");
    assert_eq!(
        keys_of(&cert),
        [
            "id",
            "name",
            "subject",
            "issuer",
            "serial",
            "dni",
            "holder_name",
            "not_before",
            "not_after",
            "allowed_subjects",
            "tenant_id",
            "is_test",
            "has_key",
            "is_active",
            "created_at",
            "last_used_at"
        ]
    );
    assert_eq!(
        (
            &cert["tenant_id"],
            &cert["is_test"],
            &cert["dni"],
            &cert["allowed_subjects"]
        ),
        (
            &json!(tid),
            &json!(false),
            &json!("12345678"),
            &json!(["u-1"])
        )
    );
    let id = cert["id"].as_str().unwrap();
    let path = format!("/api/sgd/certificates/{id}");

    let (s, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!((s, &v["total"]), (200, &json!(1)), "{v}");
    assert_eq!(v["certificates"][0], cert);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/status",
            &key,
            Some(json!({"version": "1"})),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(v["certificates"]["total"], 1);

    // Another entity's system sees nothing and gets 404.
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &other, None)
        .await;
    assert_eq!(v, json!({"certificates": [], "total": 0}));
    let (s, _) = env
        .call(
            Method::PATCH,
            &path,
            &other,
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(s, 404);
    let (s, _) = env.call(Method::DELETE, &path, &other, None).await;
    assert_eq!(s, 404);

    // Turned into a test certificate by an admin: hidden from the SGD.
    let admin_path = format!("/api/admin/certificates/{id}");
    let (s, _) = env
        .admin(Method::PATCH, &admin_path, Some(json!({"is_test": true})))
        .await;
    assert_eq!(s, 200);
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!(v["total"], 0);
    let (s, _) = env
        .call(Method::PATCH, &path, &key, Some(json!({"name": "x"})))
        .await;
    assert_eq!(s, 404);
    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 404);
    let (s, _) = env
        .admin(Method::PATCH, &admin_path, Some(json!({"is_test": false})))
        .await;
    assert_eq!(s, 200);

    // Update: name, is_active, allowed_subjects only.
    let (s, v) = env
        .call(
            Method::PATCH,
            &path,
            &key,
            Some(
                json!({"name": "Firma Gerencia", "is_active": false, "allowed_subjects": [],
                        "tenant_id": null, "is_test": true}),
            ),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            &v["name"],
            &v["is_active"],
            &v["allowed_subjects"],
            &v["tenant_id"],
            &v["is_test"]
        ),
        (
            &json!("Firma Gerencia"),
            &json!(false),
            &json!([]),
            &json!(tid),
            &json!(false)
        )
    );
    let (s, _) = env
        .call(
            Method::PATCH,
            "/api/sgd/certificates/no-es-uuid",
            &key,
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 404);

    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 204);
    let (s, _) = env.call(Method::DELETE, &path, &key, None).await;
    assert_eq!(s, 404);
    let (s, _) = env.admin(Method::GET, &admin_path, None).await;
    assert_eq!(s, 404);
}
