//! Sample PDFs linked to types, the SGD's pull and its preview of a type.

use super::*;

/// Links the OFI sample (returned) and checks the one-per-type rules.
pub async fn link_samples(f: &Flow) -> Value {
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
            Some(json!({"name": "Oficio", "pdf_base64": pdf, "doc_type_code": "OFI", "stamp_style": "visto_bueno"})),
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
    sample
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
        (&json!("MEM"), &Value::Null, &json!(false))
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

/// Test-signs a type's sample.
pub async fn preview(f: &Flow) {
    let Flow { env, key, .. } = f;
    // Preview: the type's sample with its guide and the built-in test certificate.
    let (s, v) = env
        .call(Method::POST, "/api/sgd/templates/INF/preview", key, None)
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "Sin PDF de prueba para este tipo")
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
}
