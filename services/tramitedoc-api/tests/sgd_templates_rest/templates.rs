//! Template uploads: the console's admin upload, the SGD's bootstrap import and its versioned update.

use super::*;

/// Admin upload; OFI's catalog entry then reports the stored DOCX's SHA.
pub async fn admin_upload(f: &mut Flow) {
    let Flow {
        env,
        tslug,
        docx,
        docx_b64,
        catalog,
        ..
    } = f;
    let tpl_path = |code: &str| format!("/api/admin/tenants/{tslug}/templates/{code}");
    // Admin upload: only catalog types; validated DOCX; meta with `code`.
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("NOPE"),
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "El SGD no tiene ese tipo de documento")
    );
    let not_word = STANDARD.encode(fixture("docx/not-word.zip"));
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": not_word})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("word/document.xml"));
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": STANDARD.encode(b"%PDF-1.4")})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, v) = env
        .admin(
            Method::PUT,
            &tpl_path("OFI"),
            Some(json!({"docx_base64": format!("data:application/octet-stream;base64,{docx_b64}"), "filename": "Oficio"})),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(keys_of(&v), META);
    let docx_sha = v["sha256"].as_str().unwrap().to_string();
    assert_eq!(docx_sha.len(), 64);
    catalog["types"][0]["template_sha256"] = json!(docx_sha);
    assert_eq!(
        (
            v["code"].as_str(),
            v["filename"].as_str(),
            v["source"].as_str(),
            v["sha256"].as_str(),
            v["size_bytes"].as_u64()
        ),
        (
            Some("OFI"),
            Some("Oficio.docx"),
            Some("console"),
            Some(docx_sha.as_str()),
            Some(docx.len() as u64)
        )
    );
    let (s, v) = env.admin(Method::GET, &tpl_path("OFI"), None).await;
    assert_eq!(s, 200);
    assert_eq!(v["code"], "OFI");
    assert_eq!(
        STANDARD.decode(v["docx_base64"].as_str().unwrap()).unwrap(),
        *docx
    );
}

/// Bootstrap import with the system key.
pub async fn bootstrap_import(f: &Flow) {
    let Flow {
        env, key, docx_b64, ..
    } = f;
    // Bootstrap import: 201 when missing, 409 when tramitedoc has one, 404 outside the catalog.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/MEM",
            key,
            Some(json!({"docx_base64": docx_b64, "filename": "memo.docx"})),
        )
        .await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(keys_of(&v), META);
    assert_eq!(
        (v["code"].as_str(), v["source"].as_str()),
        (Some("MEM"), Some("sgd"))
    );
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/OFI",
            key,
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (
            409,
            "tramitedoc ya tiene una plantilla para este tipo: para reemplazarla envía base_sha256 \
             (el de la plantilla que descargaste)"
        )
    );
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/NOPE",
            key,
            Some(json!({"docx_base64": docx_b64})),
        )
        .await;
    assert_eq!(s, 404);
}

/// The SGD updates MEM with the SHA-256 it downloaded: 200 and the new version; the stale SHA → 409.
pub async fn sgd_update(f: &Flow) {
    let Flow { env, key, docx, .. } = f;
    let (s, current) = env
        .call(Method::GET, "/api/sgd/templates/MEM", key, None)
        .await;
    assert_eq!(s, 200, "{current}");
    let base = current["sha256"].as_str().unwrap().to_string();
    let v2 = [docx.as_slice(), b"\n"].concat();
    let body = json!({"docx_base64": STANDARD.encode(&v2), "base_sha256": base});
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/templates/MEM",
            key,
            Some(body.clone()),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["source"], "sgd");
    assert_ne!(v["sha256"].as_str().unwrap(), base);
    // Same request again: its base is now stale.
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/templates/MEM", key, Some(body))
        .await;
    assert_eq!(s, 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("cambió en tramitedoc")
    );
}
