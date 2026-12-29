//! Replays the frozen 1.x REST session comparing status, headers and normalized body (signed PDFs: headers only).

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use api_application::memory::MemoryKeys;
use serde_json::{Map, Value, json};

/// Intentional differences from 1.x (also in `contracts/rest/README.md`).
const DEVIATIONS: &[(&str, &str)] = &[
    ("health", "`version` es la del binario Rust"),
    (
        "sign-bad-password",
        "el detalle del error lo da la biblioteca PKCS#12; se compara el prefijo",
    ),
    (
        "certificate-details-bad-password",
        "el detalle del error lo da la biblioteca PKCS#12; se compara el prefijo",
    ),
    (
        "sign-source-404",
        "reqwest no expone la frase del servidor (`File not found`): se compara `HTTP Error 404`",
    ),
    (
        "audit",
        "mismo motivo que sign-source-404 en el error registrado",
    ),
    (
        "create-key-with-options",
        "Rust respeta check_domains y expires_at al crear (la 1.x los ignoraba)",
    ),
    (
        "list-keys-options",
        "ídem: la key nueva sale con check_domains y expires_at",
    ),
    ("get-key-options", "ídem"),
];

/// Additive 2.x audit fields, left out of the comparison (also in `contracts/rest/README.md`).
const AUDIT_2X: [&str; 5] = [
    "signer",
    "cert_subject",
    "cert_serial",
    "client_ip",
    "session_id",
];

fn deviation(name: &str) -> bool {
    DEVIATIONS.iter().any(|(n, _)| *n == name)
}

// Normalization (the same one applied when capturing the session).

fn is_ts(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && (s.ends_with('Z') || s[s.len() - 6..].starts_with(['+', '-']))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36 && api_application::check_key_id(s).is_ok()
}

struct Norm<'a> {
    http: &'a str,
    ids: &'a HashMap<String, String>,
}

impl Norm<'_> {
    fn value(&self, v: &Value, key: &str) -> Value {
        match v {
            // 2.x additive fields that 1.x clients ignore: every key's `slug`, and `id` in the create-key result.
            Value::Object(m) => {
                let created_key = m.contains_key("key") && m.contains_key("message");
                Value::Object(
                    m.iter()
                        .filter(|(k, _)| *k != "slug" && !(created_key && *k == "id"))
                        .map(|(k, v)| (k.clone(), self.value(v, k)))
                        .collect::<Map<_, _>>(),
                )
            }
            Value::Array(a) => Value::Array(a.iter().map(|v| self.value(v, key)).collect()),
            Value::String(s) => Value::String(self.text(s, key)),
            other => other.clone(),
        }
    }

    fn text(&self, s: &str, key: &str) -> String {
        if s.len() == 68 && s.starts_with("tda_") && is_hex(&s[4..], 64) {
            return "<API_KEY>".into();
        }
        if is_ts(s) && key != "not_before" && key != "not_after" {
            return "<TS>".into();
        }
        if (key == "pdf_hash" || key == "pdf_sha256") && is_hex(s, 64) {
            return "<SHA256>".into();
        }
        if key == "date" {
            let d = s.trim_start_matches("D:").trim_start_matches(':');
            if d.len() > 14
                && d[..14].bytes().all(|b| b.is_ascii_digit())
                && matches!(d.as_bytes()[14], b'-' | b'+' | b'Z')
            {
                return "<PDF_DATE>".into();
            }
        }
        let mut out = s.to_string();
        for (label, id) in self.ids {
            out = out.replace(id.as_str(), &format!("<ID:{label}>"));
        }
        if is_uuid(&out) {
            out = "<UUID>".into();
        }
        out.replace(self.http, "<HTTP>")
    }
}

fn materialize(v: &Value, http: &str) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), materialize(v, http)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|v| materialize(v, http)).collect()),
        Value::String(s) => Value::String(s.replace("<HTTP>", http)),
        other => other.clone(),
    }
}

const HEADERS: [&str; 5] = [
    "content-type",
    "content-disposition",
    "x-filename",
    "x-pages-stamped",
    "www-authenticate",
];

#[tokio::test]
async fn rest_session_matches_python_api() {
    let www = common::serve_www().await;
    let keys = Arc::new(MemoryKeys::default());
    let base = common::spawn(common::test_server(keys)).await;
    let client = reqwest::Client::new();

    let session: Value = serde_json::from_str(
        &std::fs::read_to_string(common::repo_root().join("contracts/rest/session.json")).unwrap(),
    )
    .unwrap();
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut secrets: HashMap<String, String> = HashMap::new(); // label → key
    let mut created: HashMap<String, String> = HashMap::new(); // name → key
    let mut failures = Vec::new();

    for step in session["steps"].as_array().unwrap() {
        let name = step["name"].as_str().unwrap();
        let req = &step["request"];
        let want = &step["response"];

        let mut path = req["path"].as_str().unwrap().to_string();
        for (label, id) in &ids {
            path = path.replace(&format!("{{{label}}}"), id);
        }
        let method =
            reqwest::Method::from_bytes(req["method"].as_str().unwrap().as_bytes()).unwrap();
        let mut rb = client.request(method, format!("{base}{path}"));
        match req["auth"].as_str() {
            Some(a) if a.starts_with("jwt:") => rb = rb.bearer_auth(&a[4..]),
            Some(a) if a.starts_with("key:") => rb = rb.bearer_auth(&secrets[&a[4..]]),
            Some(a) if a.starts_with("raw:") => rb = rb.header("authorization", &a[4..]),
            _ => {}
        }
        if let Some(body) = req.get("body") {
            rb = rb
                .header("content-type", "application/json")
                .body(materialize(body, &www.base).to_string());
        }
        let resp = rb.send().await.unwrap();
        let status = resp.status().as_u16();
        let headers: Map<String, Value> = HEADERS
            .iter()
            .filter_map(|h| {
                resp.headers()
                    .get(*h)
                    .map(|v| (h.to_string(), json!(v.to_str().unwrap())))
            })
            .collect();
        let ctype = resp
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let bytes = resp.bytes().await.unwrap();

        let body = if ctype.starts_with("application/pdf") {
            if !bytes.starts_with(b"%PDF") {
                failures.push(format!("{name}: la respuesta no es un PDF"));
            }
            if let Some(file) = req["save_as"].as_str() {
                std::fs::write(www.signed().join(file), &bytes).unwrap();
            }
            // Size depends on the PAdES engine: only presence is compared.
            json!({"pdf_bytes": want["body"]["pdf_bytes"]})
        } else if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        if let Some(k) = body["key"].as_str() {
            created.insert(body["name"].as_str().unwrap().to_string(), k.to_string());
        }
        if let Some(bind) = req["bind"].as_object() {
            for (label, key_name) in bind {
                let id = body["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|k| k["name"] == *key_name)
                    .unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_string();
                ids.insert(label.clone(), id);
                secrets.insert(label.clone(), created[key_name.as_str().unwrap()].clone());
            }
        }
        let norm = Norm {
            http: &www.base,
            ids: &ids,
        };
        let mut got = json!({
            "status": status,
            "headers": norm.value(&Value::Object(headers), ""),
            "body": norm.value(&body, ""),
        });
        // Captured from 1.x as "Firma GRA"; 2.x renamed the product in the "Ubicación" field.
        let mut want: Value =
            serde_json::from_str(&want.to_string().replace("Firma GRA ", "Firma ")).unwrap();
        // 2.x adds who signed, the certificate and the client IP to audit rows; 1.x clients ignore them.
        if let Some(rows) = got.pointer_mut("/body/audit").and_then(Value::as_array_mut) {
            for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                for extra in AUDIT_2X {
                    row.remove(extra);
                }
            }
        }
        // Row ids are opaque and 2.x events take some too: only the order counts.
        for v in [&mut got, &mut want] {
            if let Some(rows) = v.pointer_mut("/body/audit").and_then(Value::as_array_mut) {
                for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                    row.remove("id");
                }
            }
        }
        // FastAPI sends `content-type: application/json` on bodiless 204s.
        if status == 204 {
            for v in [&mut got, &mut want] {
                v["headers"].as_object_mut().unwrap().remove("content-type");
            }
        }

        if deviation(name) {
            let ok = match name {
                "health" => {
                    got["status"] == want["status"] && got["body"]["service"] == "tramitedoc-api"
                }
                "sign-bad-password" | "certificate-details-bad-password" => {
                    got["status"] == want["status"]
                        && got["body"]["detail"]
                            .as_str()
                            .unwrap_or("")
                            .starts_with("No se pudo cargar el PFX (contraseña incorrecta?): ")
                }
                "sign-source-404" => {
                    got["status"] == want["status"]
                        && got["body"]["detail"]
                            .as_str()
                            .unwrap_or("")
                            .starts_with("HTTP Error 404")
                }
                "audit" => {
                    // Same except the 404 text of the first entry.
                    let fix =
                        |v: &mut Value| v["body"]["audit"][0]["error"] = json!("HTTP Error 404");
                    let (mut g, mut w) = (got.clone(), want.clone());
                    fix(&mut g);
                    fix(&mut w);
                    g == w
                }
                "create-key-with-options" => got == want,
                "list-keys-options" => {
                    let k = &got["body"]["keys"][0];
                    got["status"] == 200
                        && k["name"] == "Restringida"
                        && k["check_domains"] == true
                        && k["expires_at"] == "<TS>"
                        && got["body"]["keys"].as_array().unwrap()[1..]
                            == want["body"]["keys"].as_array().unwrap()[1..]
                }
                "get-key-options" => {
                    got["body"]["check_domains"] == true && got["body"]["expires_at"] == "<TS>"
                }
                _ => unreachable!(),
            };
            if !ok {
                failures.push(format!(
                    "{name} (desviación)\n  esperado: {want}\n  obtenido: {got}"
                ));
            }
            continue;
        }
        if got != want {
            failures.push(format!("{name}\n  esperado: {want}\n  obtenido: {got}"));
        }
    }

    // Outputs for manual validation (Adobe Acrobat, FirmaPerú).
    let out = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("td-signed-api");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    for e in std::fs::read_dir(www.signed()).unwrap().flatten() {
        std::fs::copy(e.path(), out.join(e.file_name())).unwrap();
    }
    eprintln!("Diferencias intencionales: {DEVIATIONS:?}");
    assert!(
        failures.is_empty(),
        "{} diferencias con la API de la 1.x:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}
