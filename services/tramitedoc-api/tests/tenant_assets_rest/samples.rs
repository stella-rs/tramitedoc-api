//! Sample PDFs, test certificates and test-sign with them.

use super::*;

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
