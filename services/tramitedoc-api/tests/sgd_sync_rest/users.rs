use reqwest::Method;
use serde_json::json;

use super::{Env, fir_p12};

#[tokio::test]
async fn users_are_replaced_and_name_the_certificates() {
    let env = Env::new().await;
    let t = env.tenant("Gore").await;
    let id = t["id"].as_str().unwrap();
    let (_, key) = env.key("sgd", Some(id)).await;
    let cert = json!({"name": "Firma", "pfx_base64": fir_p12(), "password": "prueba123"});
    let (s, v) = env
        .call(Method::POST, "/api/sgd/certificates", &key, Some(cert))
        .await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(v["holder_name"], json!(null));

    let users = json!({"users": [{"dni": "12345678", "full_name": "PRUEBA  JUAN"}, {"dni": "87654321", "full_name": "OTRA"}]});
    let (s, v) = env
        .call(Method::PUT, "/api/sgd/users", &key, Some(users))
        .await;
    assert_eq!((s, &v), (200, &json!({"total": 2, "changed": 2})));
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!(v["certificates"][0]["holder_name"], "PRUEBA JUAN");
    let (_, v) = env
        .admin(Method::GET, "/api/admin/certificates", None)
        .await;
    assert_eq!(v["certificates"][0]["holder_name"], "PRUEBA JUAN");

    // Someone who left the SGD: gone from the list, their certificate stays without a name.
    let users = json!({"users": [{"dni": "87654321", "full_name": "OTRA"}]});
    let (_, v) = env
        .call(Method::PUT, "/api/sgd/users", &key, Some(users))
        .await;
    assert_eq!(v, json!({"total": 1, "changed": 1}));
    let (s, v) = env
        .admin(Method::GET, &format!("/api/admin/tenants/{id}/users"), None)
        .await;
    assert_eq!((s, v["total"].as_i64()), (200, Some(1)));
    assert_eq!(v["users"][0]["full_name"], "OTRA");
    let (_, v) = env
        .call(Method::GET, "/api/sgd/certificates", &key, None)
        .await;
    assert_eq!(v["certificates"][0]["holder_name"], json!(null));
}

#[tokio::test]
async fn users_need_an_entity_key_and_a_valid_list() {
    let env = Env::new().await;
    let t = env.tenant("Gore").await;
    let (_, key) = env.key("sgd", t["id"].as_str()).await;
    let (_, legacy) = env.key("vieja", None).await;
    let one = json!({"users": [{"dni": "1", "full_name": "A"}]});
    let put = |token: String, body| {
        let env = &env;
        async move {
            env.call(Method::PUT, "/api/sgd/users", &token, Some(body))
                .await
                .0
        }
    };
    assert_eq!(put("mala".into(), one.clone()).await, 401);
    assert_eq!(put(legacy, one).await, 403);
    assert_eq!(put(key.clone(), json!({})).await, 422);
    assert_eq!(put(key, json!({"users": []})).await, 422);
    let (s, _) = env
        .call(Method::GET, "/api/admin/tenants/nadie/users", "x", None)
        .await;
    assert!(s == 401 || s == 403, "{s}");
    let (s, _) = env
        .admin(Method::GET, "/api/admin/tenants/nadie/users", None)
        .await;
    assert_eq!(s, 404);
}
