//! Dates and headers formatted like Python.

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, Utc};
use api_domain::Micros;

/// `datetime.isoformat()` of a `timestamptz` (UTC): microseconds only when non-zero.
pub fn iso_micros(us: Micros) -> String {
    let Some(t) = DateTime::<Utc>::from_timestamp_micros(us) else {
        return String::new();
    };
    if us.rem_euclid(1_000_000) == 0 {
        t.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        t.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
    }
}

/// Seconds → `isoformat()` in Lima time (UTC-5, no DST).
pub fn iso_lima(unix: i64) -> String {
    let lima = FixedOffset::west_opt(5 * 3600).expect("offset válido");
    DateTime::<Utc>::from_timestamp(unix, 0)
        .map(|t| {
            t.with_timezone(&lima)
                .format("%Y-%m-%dT%H:%M:%S%:z")
                .to_string()
        })
        .unwrap_or_default()
}

/// `datetime.fromisoformat(s.replace("Z", "+00:00"))`; naive = UTC (how asyncpg stores naive datetimes in `timestamptz`).
pub fn parse_iso(s: &str) -> Option<Micros> {
    let s = s.trim().replace('Z', "+00:00");
    if let Ok(t) = DateTime::parse_from_rfc3339(&s) {
        return Some(t.timestamp_micros());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M%z",
    ] {
        if let Ok(t) = DateTime::parse_from_str(&s, fmt) {
            return Some(t.timestamp_micros());
        }
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(t) = NaiveDateTime::parse_from_str(&s, fmt) {
            return Some(t.and_utc().timestamp_micros());
        }
    }
    NaiveDate::parse_from_str(&s, "%Y-%m-%d").ok().map(|d| {
        d.and_hms_opt(0, 0, 0)
            .unwrap_or_default()
            .and_utc()
            .timestamp_micros()
    })
}

/// `urllib.parse.quote(s, safe="")`.
pub fn quote(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// RFC 6266 `Content-Disposition` with ASCII fallback; unlike 1.x, quotes/control chars are stripped from it.
pub fn content_disposition(filename: &str) -> String {
    let ascii: String = filename
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control() && *c != '"')
        .collect();
    let ascii = if ascii.is_empty() {
        "document.pdf".to_string()
    } else {
        ascii
    };
    format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        quote(filename)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_formats() {
        assert_eq!(iso_micros(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(iso_micros(1_500_000), "1970-01-01T00:00:01.500000+00:00");
        assert_eq!(iso_lima(18_000), "1970-01-01T00:00:00-05:00");
        assert_eq!(
            quote("resolución nº 5[F].pdf"),
            "resoluci%C3%B3n%20n%C2%BA%205%5BF%5D.pdf"
        );
        assert_eq!(
            content_disposition("resolución nº 5[F].pdf"),
            "attachment; filename=\"resolucin n 5[F].pdf\"; filename*=UTF-8''resoluci%C3%B3n%20n%C2%BA%205%5BF%5D.pdf"
        );
        assert_eq!(
            content_disposition("ñ.pdf").split(';').nth(1),
            Some(" filename=\".pdf\"")
        );
    }

    #[test]
    fn iso_inputs() {
        let y2099 = 4_070_908_800_000_000;
        for s in [
            "2099-01-01T00:00:00Z",
            "2099-01-01T00:00:00+00:00",
            "2099-01-01T00:00:00",
            "2099-01-01",
            "2099-01-01 00:00",
            "2098-12-31T19:00:00-05:00",
            "2099-01-01T00:00:00.000+0000",
        ] {
            assert_eq!(parse_iso(s), Some(y2099), "{s}");
        }
        assert_eq!(parse_iso("mañana"), None);
    }
}
