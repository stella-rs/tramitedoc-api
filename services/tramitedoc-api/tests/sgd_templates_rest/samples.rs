//! Sample PDFs linked to types, the SGD's pull and its preview of a type.

use super::*;

/// Checks the one-sample-per-type rules and sets OFI's guide.
pub async fn link_samples(f: &Flow) {
    let Flow { env, tslug, .. } = f;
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
            Some(json!({"name": "Oficio", "pdf_base64": pdf, "doc_type_code": "OFI"})),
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

    // The guide is the type's own.
    let guide = |code: &str| format!("/api/admin/tenants/{tslug}/document-types/{code}/guide");
    let (s, v) = env
        .admin(
            Method::PUT,
            &guide("OFI"),
            Some(json!({"profile_id": null, "stamp_style": "visto_bueno"})),
        )
        .await;
    assert_eq!(
        (s, v),
        (
            200,
            json!({"guide": {"profile_id": null, "profile_name": null, "stamp_style": "visto_bueno"}})
        )
    );
    for (code, body, status) in [
        ("NOPE", json!({"stamp_style": "firma"}), 404),
        ("OFI", json!({"stamp_style": "sello"}), 422),
        (
            "OFI",
            json!({"profile_id": "9f52e0de-cdfc-46f8-9429-cdfd7e2a0386"}),
            422,
        ),
    ] {
        let (s, v) = env.admin(Method::PUT, &guide(code), Some(body)).await;
        assert_eq!(s, status, "{v}");
    }
}

/// The SGD pulls its entity's templates (and nothing of another entity).
pub async fn pull(f: &Flow) {
    let Flow {
        env,
        key,
        other,
        docx,
        ..
    } = f;
    // Pull: only catalog types with a template, with guide and sample flag.
    let (s, v) = env.call(Method::GET, "/api/sgd/templates", key, None).await;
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
        (&json!("MEM"), &Value::Null, &json!(true))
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
        .call(Method::GET, "/api/sgd/templates/OFI", key, None)
        .await;
    assert_eq!(s, 200);
    assert_eq!(keys_of(&v), ["code", "filename", "sha256", "docx_base64"]);
    assert_eq!(
        STANDARD.decode(v["docx_base64"].as_str().unwrap()).unwrap(),
        *docx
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
}

/// Test-signs the PDF generated from a type's template.
pub async fn preview(f: &Flow) {
    let Flow { env, key, .. } = f;
    // Nobody is there to type a key: a protected test certificate isn't used.
    let users = json!({"users": [{"dni": "12345678", "full_name": "ROJAS JUAN"}]});
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/users", key, Some(users))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, cert) = env
        .admin(
            Method::POST,
            &format!("/api/admin/tenants/{}/test-certificates", f.tslug),
            Some(json!({"dni": "12345678", "certificate_key": "clave-larga"})),
        )
        .await;
    assert_eq!(s, 201, "{cert}");
    // Preview: the template's PDF with its guide and the built-in test certificate.
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/INF/preview", key, None)
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "Plantilla no encontrada")
    );
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/OFI/preview", key, None)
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

    // The console gets the same PDF, unsigned.
    let path = format!("/api/admin/tenants/{}/templates/OFI/pdf", f.tslug);
    let (s, v) = env.admin(Method::GET, &path, None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        keys_of(&v),
        ["code", "filename", "pages", "docx_sha256", "pdf_base64"]
    );
    assert_eq!(
        (&v["filename"], &v["pages"]),
        (&json!("Oficio.pdf"), &json!(3))
    );
    assert_eq!(env.call(Method::GET, &path, key, None).await.0, 401);

    let cert = format!("/api/admin/certificates/{}", cert["id"].as_str().unwrap());
    let (s, _) = env.admin(Method::DELETE, &cert, None).await;
    assert_eq!(s, 204);
}

/// `test-sign` with `doc_type_code` and the types in the template list.
pub async fn test_sign(f: &Flow) {
    let Flow { env, tid, .. } = f;
    let (_, keys) = env.admin(Method::GET, "/api/admin/keys", None).await;
    let id_of = |name: &str| {
        let k = keys["keys"].as_array().unwrap().iter();
        k.clone().find(|k| k["name"] == name).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let run = |id: String, body: Value| async move {
        let path = format!("/api/admin/keys/{id}/test-sign");
        env.admin(Method::POST, &path, Some(body)).await
    };
    let ofi = json!({"doc_type_code": "OFI"});
    let (s, v) = run(id_of("SGD GORE"), ofi.clone()).await;
    assert_eq!((s, &v["ok"]), (200, &json!(true)), "{v}");
    assert_eq!(
        (
            &v["doc_type_code"],
            &v["stamp_style"],
            &v["template"],
            &v["sample_id"]
        ),
        (
            &json!("OFI"),
            &json!("visto_bueno"),
            &Value::Null,
            &Value::Null
        )
    );
    // Only of the key's entity, and only one source.
    for name in ["SGD OTRA", "Antiguo"] {
        assert_eq!(run(id_of(name), ofi.clone()).await.0, 404, "{name}");
    }
    let both = json!({"doc_type_code": "OFI", "template": "a4-1p"});
    assert_eq!(run(id_of("SGD GORE"), both).await.0, 422);

    let path = format!("/api/admin/test-templates?tenant={tid}");
    let (_, v) = env.admin(Method::GET, &path, None).await;
    let own: Vec<(&str, &str, &Value)> = v["templates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["source"] != "builtin")
        .map(|t| {
            (
                t["source"].as_str().unwrap(),
                t["name"].as_str().unwrap(),
                &t["stamp_style"],
            )
        })
        .collect();
    // The sample linked to OFI is left out: its type is already there.
    assert_eq!(
        own,
        [
            ("doc_type", "Memorándum", &Value::Null),
            ("doc_type", "Oficio", &json!("visto_bueno")),
            ("tenant", "Carta", &Value::Null),
        ]
    );
}

/// Uploads a PDF for a type, signs it and goes back to the generated one.
pub async fn type_pdf(f: &Flow) {
    let Flow {
        env, key, tslug, ..
    } = f;
    let path = |code: &str| format!("/api/admin/tenants/{tslug}/templates/{code}/pdf");
    let pdf = STANDARD.encode(fixture("pdf/a4-3p.pdf"));
    let body = json!({"pdf_base64": pdf, "filename": "Oficio con guías.pdf"});
    let (s, v) = env
        .admin(Method::PUT, &path("OFI"), Some(body.clone()))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        keys_of(&v),
        ["filename", "pages", "size_bytes", "sha256", "updated_at"]
    );
    let types = format!("/api/admin/tenants/{tslug}/document-types");
    let (_, list) = env.admin(Method::GET, &types, None).await;
    let ofi = list["types"].as_array().unwrap().iter();
    assert_eq!(ofi.clone().find(|t| t["code"] == "OFI").unwrap()["pdf"], v);
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/OFI/preview", key, None)
        .await;
    assert_eq!(
        (s, v["filename"].as_str()),
        (200, Some("Oficio con guías[F].pdf")),
        "{v}"
    );
    let (_, v) = env.admin(Method::GET, &path("OFI"), None).await;
    assert_eq!(v["docx_sha256"], Value::Null);
    for (code, body, status) in [
        ("NOPE", body.clone(), 404),
        ("OFI", json!({"pdf_base64": "bm8="}), 422),
    ] {
        let (s, v) = env.admin(Method::PUT, &path(code), Some(body)).await;
        assert_eq!(s, status, "{v}");
    }
    let (s, _) = env.call(Method::PUT, &path("OFI"), key, Some(body)).await;
    assert_eq!(s, 401);
    assert_eq!(env.admin(Method::DELETE, &path("OFI"), None).await.0, 204);
    assert_eq!(env.admin(Method::DELETE, &path("OFI"), None).await.0, 404);
    let (_, v) = env.admin(Method::GET, &path("OFI"), None).await;
    assert_eq!(v["filename"], "Oficio.pdf");
}
