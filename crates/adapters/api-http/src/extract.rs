//! Request input (JSON body, `Authorization`, params) with the same 401/422 responses as FastAPI + pydantic.

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::header;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::error::ApiError;

/// Body with known required fields: missing ones are reported like pydantic (one `missing` error per field, in order).
pub trait Body: DeserializeOwned {
    const REQUIRED: &'static [&'static str];
}

/// Raw body validated **after** auth: FastAPI resolves dependencies before the body, so a bad credential beats a 422.
pub struct RawJson(pub axum::body::Bytes);

impl<S: Send + Sync> FromRequest<S> for RawJson {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        axum::body::Bytes::from_request(req, state)
            .await
            .map(Self)
            .map_err(|e| ApiError::new(e.status(), e.body_text()))
    }
}

impl RawJson {
    pub fn parse<T: Body>(&self) -> Result<T, ApiError> {
        let bytes = &self.0;
        if bytes.is_empty() {
            return Err(ApiError::validation(vec![json!({
                "type": "missing", "loc": ["body"], "msg": "Field required", "input": null,
            })]));
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|e| {
            ApiError::validation(vec![json!({
                "type": "json_invalid", "loc": ["body", e.column().saturating_sub(1)],
                "msg": "JSON decode error", "input": {}, "ctx": {"error": e.to_string()},
            })])
        })?;
        let Some(obj) = value.as_object() else {
            return Err(ApiError::validation(vec![json!({
                "type": "model_attributes_type", "loc": ["body"],
                "msg": "Input should be a valid dictionary or object to extract fields from",
                "input": value,
            })]));
        };
        let missing: Vec<Value> = T::REQUIRED
            .iter()
            .filter(|f| !obj.contains_key(**f))
            .map(|f| json!({"type": "missing", "loc": ["body", f], "msg": "Field required", "input": value}))
            .collect();
        if !missing.is_empty() {
            return Err(ApiError::validation(missing));
        }
        T::deserialize(&value).map_err(|e| {
            ApiError::validation(vec![json!({
                "type": "value_error", "loc": ["body"], "msg": e.to_string(), "input": value,
            })])
        })
    }
}

/// Credential from `Authorization: Bearer <credential>` (FastAPI `HTTPBearer`).
pub struct Bearer(pub String);

impl<S: Send + Sync> FromRequestParts<S> for Bearer {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (scheme, credential) = value.split_once(' ').unwrap_or((value, ""));
        if !scheme.eq_ignore_ascii_case("bearer") || credential.is_empty() {
            return Err(ApiError::not_authenticated());
        }
        Ok(Self(credential.to_string()))
    }
}

/// `key_id: UUID` path param: same error as pydantic-core.
pub fn key_id(raw: &str) -> Result<String, ApiError> {
    parse_uuid(raw).map_err(|e| {
        ApiError::validation(vec![json!({
            "type": "uuid_parsing", "loc": ["path", "key_id"],
            "msg": format!("Input should be a valid UUID, {e}"),
            "input": raw, "ctx": {"error": e},
        })])
    })
}

/// pydantic-core's `uuid` crate `Uuid::parse_str` (simple, hyphenated, `{…}`, `urn:uuid:…`) with its errors; returns lowercase hyphenated.
pub fn parse_uuid(s: &str) -> Result<String, String> {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let hyphenated = |t: &str| {
        t.len() == 36
            && t.char_indices().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == '-',
                _ => c.is_ascii_hexdigit(),
            })
    };
    let ok = match s.len() {
        32 if s.bytes().all(|b| b.is_ascii_hexdigit()) => Some(s.to_string()),
        36 if hyphenated(s) => Some(s.replace('-', "")),
        38 if s.starts_with('{') && s.ends_with('}') && hyphenated(&s[1..37]) => {
            Some(s[1..37].replace('-', ""))
        }
        45 if s.starts_with("urn:uuid:") && hyphenated(&s[9..]) => Some(s[9..].replace('-', "")),
        _ => None,
    };
    if let Some(h) = ok {
        let h = h.to_ascii_lowercase();
        return Ok(format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        ));
    }
    // Diagnosis (`InvalidUuid::into_err`): at exact `{…}`/`urn:uuid:…` length the index ignores the prefix, else counts it (as pydantic).
    let braced = s.len() >= 2 && s.starts_with('{') && s.ends_with('}');
    let (inner, offset, simple) = if braced && s.len() == 38 {
        (&s[1..37], 0, false)
    } else if braced {
        (&s[1..s.len() - 1], 1, false)
    } else if let Some(rest) = s.strip_prefix("urn:uuid:") {
        (rest, if s.len() == 45 { 0 } else { 9 }, false)
    } else {
        (s, 0, true)
    };
    let mut hyphens = 0;
    let mut bounds = [0usize; 4];
    for (i, c) in inner.char_indices() {
        if !c.is_ascii() || (c != '-' && !c.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid character: found `{c}` at {}",
                i + offset + 1
            ));
        }
        if c == '-' {
            if hyphens < 4 {
                bounds[hyphens] = i;
            }
            hyphens += 1;
        }
    }
    if hyphens == 0 && simple {
        return Err(format!(
            "invalid length: expected length 32 for simple format, found {}",
            inner.len()
        ));
    }
    if hyphens != 4 {
        return Err(format!(
            "invalid group count: expected 5, found {}",
            hyphens + 1
        ));
    }
    let starts = [0usize, 9, 14, 19, 24];
    for g in 0..4 {
        if bounds[g] != starts[g + 1] - 1 {
            return Err(format!(
                "invalid group length in group {g}: expected {}, found {}",
                GROUPS[g],
                bounds[g] - starts[g]
            ));
        }
    }
    Err(format!(
        "invalid group length in group 4: expected 12, found {}",
        inner.len().saturating_sub(starts[4])
    ))
}

/// Query integer with a default (`limit: int = 50`).
pub fn query_int(
    query: &std::collections::HashMap<String, String>,
    name: &str,
    default: i64,
) -> Result<i64, ApiError> {
    match query.get(name) {
        None => Ok(default),
        Some(v) => v.trim().parse().map_err(|_| {
            ApiError::validation(vec![json!({
                "type": "int_parsing", "loc": ["query", name],
                "msg": "Input should be a valid integer, unable to parse string as an integer",
                "input": v,
            })])
        }),
    }
}

// Pydantic lax-mode (default) coercions.

/// `bool`: also 0/1 and "true"/"false"/"yes"/"no"/"on"/"off"/"t"/"f"/"y"/"n".
pub fn lax_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let v = Value::deserialize(d)?;
    let parsed = match &v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_f64() {
            Some(0.0) => Some(false),
            Some(1.0) => Some(true),
            _ => None,
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" | "y" | "on" => Some(true),
            "0" | "false" | "f" | "no" | "n" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    };
    parsed.ok_or_else(|| serde::de::Error::custom(format!("Input should be a valid boolean: {v}")))
}

pub fn lax_opt_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let v = Value::deserialize(d)?;
    if v.is_null() {
        return Ok(None);
    }
    lax_bool(v).map(Some).map_err(serde::de::Error::custom)
}

/// `float`: number or numeric string.
pub fn lax_f64<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let v = Value::deserialize(d)?;
    match &v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .ok_or_else(|| serde::de::Error::custom(format!("Input should be a valid number: {v}")))
}

fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|x| x.fract() == 0.0).map(|x| x as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// `int`: integer, float without fraction or numeric string.
pub fn lax_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let v = Value::deserialize(d)?;
    int_of(&v)
        .ok_or_else(|| serde::de::Error::custom(format!("Input should be a valid integer: {v}")))
}

/// `list[int]`.
pub fn lax_int_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<i64>, D::Error> {
    let v = Value::deserialize(d)?;
    v.as_array()
        .and_then(|a| a.iter().map(int_of).collect::<Option<Vec<_>>>())
        .ok_or_else(|| {
            serde::de::Error::custom(format!("Input should be a valid list of integers: {v}"))
        })
}

/// Distinguishes absent (`None`) from `null` (`Some(None)`), like `model_fields_set`.
pub fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[cfg(test)]
mod tests {
    use super::parse_uuid;

    #[test]
    fn uuid_like_pydantic() {
        let id = "1a1e690e-490d-4d33-8471-dab3789fb8bb";
        assert_eq!(parse_uuid(id).unwrap(), id);
        assert_eq!(parse_uuid("1A1E690E490D4D338471DAB3789FB8BB").unwrap(), id);
        assert_eq!(parse_uuid(&format!("{{{id}}}")).unwrap(), id);
        assert_eq!(parse_uuid(&format!("urn:uuid:{id}")).unwrap(), id);
        let err = |s: &str| parse_uuid(s).unwrap_err();
        // Captured from FastAPI 0.136 / pydantic-core.
        assert_eq!(
            err("abc"),
            "invalid length: expected length 32 for simple format, found 3"
        );
        assert_eq!(
            err("1a1e690e-490d"),
            "invalid group count: expected 5, found 2"
        );
        assert_eq!(
            err("1a1e690e-490d-4d33-8471-dab3789fb8bbX"),
            "invalid character: found `X` at 37"
        );
        assert_eq!(
            err("{1a1e690e-490d-4d33-8471-dab3789fb8bz}"),
            "invalid character: found `z` at 36"
        );
        assert_eq!(err("zz"), "invalid character: found `z` at 1");
        assert_eq!(
            err("urn:uuid:1a1e690e-490d-4d33-8471-dab3789fb8bz"),
            "invalid character: found `z` at 36"
        );
        assert_eq!(err("urn:uuid:zz"), "invalid character: found `z` at 10");
        assert_eq!(err("{zz}"), "invalid character: found `z` at 2");
        assert_eq!(err("{1a1e}"), "invalid group count: expected 5, found 1");
        assert_eq!(
            err("urn:uuid:1a1e690e490d4d338471dab3789fb8bb"),
            "invalid group count: expected 5, found 1"
        );
        assert_eq!(
            err("1a1e690e-490d-4d33-8471-dab3789fb8b"),
            "invalid group length in group 4: expected 12, found 11"
        );
        assert_eq!(
            err("1a1e690e-490d-4d33-8471-dab3789fb8bbb"),
            "invalid group length in group 4: expected 12, found 13"
        );
        assert_eq!(
            err("1a1e690e4-90d-4d33-8471-dab3789fb8bb"),
            "invalid group length in group 0: expected 8, found 9"
        );
    }
}
