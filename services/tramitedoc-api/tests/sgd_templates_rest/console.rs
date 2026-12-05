//! The console's view of the document types and template deletion.

use super::*;

/// Shrinks the catalog and checks the console view (sync state, sample, orphans).
pub async fn document_types(f: &Flow, sample: &Value) {
    let Flow {
        env,
        tid,
        tslug,
        key,
        docx_b64,
        catalog,
        ..
    } = f;
    let tpl_path = |code: &str| format!("/api/admin/tenants/{tslug}/templates/{code}");
    // INF leaves the catalog → its template is an orphan in the console view.
    env.admin(
        Method::PUT,
        &tpl_path("INF"),
        Some(json!({"docx_base64": docx_b64})),
    )
    .await;
    let mut shrunk = catalog.clone();
    shrunk["types"].as_array_mut().unwrap().pop();
    let (s, _) = env
        .call(Method::PUT, "/api/sgd/document-types", key, Some(shrunk))
        .await;
    assert_eq!(s, 200);
    let (s, v) = env
        .admin(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/document-types"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(keys_of(&v), ["types", "orphans", "catalog_updated_at"]);
    assert!(v["catalog_updated_at"].is_string());
    let types = v["types"].as_array().unwrap();
    let summary: Vec<(&str, bool, bool, bool)> = types
        .iter()
        .map(|t| {
            (
                t["code"].as_str().unwrap(),
                !t["template"].is_null(),
                t["in_sync"].as_bool().unwrap(),
                !t["sample"].is_null(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("CAR", false, false, false),
            ("MEM", true, false, false),
            ("OFI", true, true, true),
        ]
    );
    let ofi = &types[2];
    assert_eq!(
        keys_of(ofi),
        [
            "code",
            "name",
            "group",
            "active",
            "sgd_template_sha256",
            "template",
            "in_sync",
            "sample",
            "guide"
        ]
    );
    assert_eq!(keys_of(&ofi["template"]), META);
    assert_eq!(
        (
            &ofi["group"],
            &ofi["sample"]["id"],
            &ofi["guide"]["stamp_style"]
        ),
        (&json!("SAL"), &sample["id"], &json!("visto_bueno"))
    );
    assert_eq!(types[0]["active"], false);
    let orphans = v["orphans"].as_array().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(keys_of(&orphans[0]), META);
    assert_eq!(orphans[0]["code"], "INF");
}

/// Template deletion and the admin-only routes.
pub async fn delete(f: &Flow) {
    let Flow {
        env,
        tid,
        tslug,
        key,
        ..
    } = f;
    let tpl_path = |code: &str| format!("/api/admin/tenants/{tslug}/templates/{code}");
    // DELETE (also orphans) → 204, then 404.
    let (s, _) = env.admin(Method::DELETE, &tpl_path("INF"), None).await;
    assert_eq!(s, 204);
    let (s, v) = env.admin(Method::DELETE, &tpl_path("INF"), None).await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (404, "Plantilla no encontrada")
    );
    // Admin routes need the admin JWT.
    let (s, _) = env
        .call(
            Method::GET,
            &format!("/api/admin/tenants/{tid}/document-types"),
            key,
            None,
        )
        .await;
    assert_eq!(s, 401);
}
