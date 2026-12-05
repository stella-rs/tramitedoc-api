//! Catalog pushes with the system key: auth and input rules, then what each push answers.

use super::*;

/// Auth and validation of the push, then the first one: everything the SGD has is an import candidate.
pub async fn first_push(f: &Flow) {
    let Flow {
        env,
        key,
        legacy,
        catalog,
        ..
    } = f;
    // Same auth rules as /api/sgd/status.
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            "tda_mala",
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            legacy,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(
        (s, v["detail"].as_str().unwrap()),
        (403, "La credencial no pertenece a una entidad")
    );
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/document-types", key, Some(json!({})))
        .await;
    assert_eq!((s, v["detail"][0]["loc"][1].as_str()), (422, Some("types")));
    let too_many: Vec<Value> = (0..501)
        .map(|i| json!({"code": format!("T{i}"), "name": "x"}))
        .collect();
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            key,
            Some(json!({"types": too_many})),
        )
        .await;
    assert_eq!(s, 422, "{v}");
    let (s, _) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            key,
            Some(json!({"types": [{"code": "X".repeat(21), "name": "x"}]})),
        )
        .await;
    assert_eq!(s, 422);

    // First push: nothing in tramitedoc yet, both reported templates are import candidates.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            key,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v, json!({"templates": [], "import": ["MEM", "OFI"]}));
}

/// Once tramitedoc has the templates, the push lists them and leaves nothing to import.
pub async fn second_push(f: &Flow) {
    let Flow {
        env, key, catalog, ..
    } = f;
    // Second push: templates of listed codes, nothing left to import.
    let (s, v) = env
        .call(
            Method::PUT,
            "/api/sgd/document-types",
            key,
            Some(catalog.clone()),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let codes: Vec<&str> = v["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        (codes, v["import"].clone()),
        (vec!["MEM", "OFI"], json!([]))
    );
}
