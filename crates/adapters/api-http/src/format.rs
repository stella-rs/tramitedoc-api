//! Dates and headers formatted like Python.

use api_domain::Micros;
use jiff::civil::{Date, DateTime};
use jiff::fmt::strtime;
use jiff::tz::{Offset, TimeZone};
use jiff::{Timestamp, Unit};

/// `datetime.isoformat()` of a `timestamptz` (UTC): microseconds only when non-zero.
pub fn iso_micros(us: Micros) -> String {
    let Ok(t) = Timestamp::from_microsecond(us) else {
        return String::new();
    };
    let fmt = if us.rem_euclid(1_000_000) == 0 {
        "%Y-%m-%dT%H:%M:%S+00:00"
    } else {
        "%Y-%m-%dT%H:%M:%S%.6f+00:00"
    };
    t.to_zoned(TimeZone::UTC).strftime(fmt).to_string()
}

/// Seconds → `isoformat()` in Lima time (UTC-5, no DST).
pub fn iso_lima(unix: i64) -> String {
    let lima = TimeZone::fixed(Offset::constant(-5));
    Timestamp::from_second(unix)
        .map(|t| {
            t.to_zoned(lima)
                .strftime("%Y-%m-%dT%H:%M:%S%:z")
                .to_string()
        })
        .unwrap_or_default()
}

fn micros(t: Timestamp) -> Micros {
    t.as_microsecond()
}

/// `datetime.fromisoformat(s.replace("Z", "+00:00"))`; naive = UTC (how asyncpg stores naive datetimes in `timestamptz`).
pub fn parse_iso(s: &str) -> Option<Micros> {
    let s = s.trim().replace('Z', "+00:00");
    if let Ok(t) = s.parse::<Timestamp>() {
        return Some(micros(t.round(Unit::Microsecond).ok()?));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M%z",
    ] {
        if let Ok(t) = strtime::parse(fmt, &s).and_then(|b| b.to_timestamp()) {
            return Some(micros(t));
        }
    }
    let utc = |dt: DateTime| {
        dt.to_zoned(TimeZone::UTC)
            .ok()
            .map(|z| micros(z.timestamp()))
    };
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(dt) = DateTime::strptime(fmt, &s) {
            return utc(dt);
        }
    }
    Date::strptime("%Y-%m-%d", &s)
        .ok()
        .and_then(|d| utc(d.to_datetime(jiff::civil::Time::midnight())))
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

#[cfg(test)]
mod date_tests {
    use super::*;

    /// Values produced by the previous (chrono) implementation: the migration must not change them.
    #[test]
    fn parse_and_format_like_before() {
        let cases: &[(&str, Option<(i64, &str)>)] = &[
            (
                "2026-12-05T10:20:30Z",
                Some((1796466030000000, "2026-12-05T10:20:30+00:00")),
            ),
            (
                "2026-12-05T10:20:30.123456Z",
                Some((1796466030123456, "2026-12-05T10:20:30.123456+00:00")),
            ),
            (
                "2026-12-05T10:20:30.5-05:00",
                Some((1796484030500000, "2026-12-05T15:20:30.500000+00:00")),
            ),
            (
                "2026-12-05T10:20:30+0000",
                Some((1796466030000000, "2026-12-05T10:20:30+00:00")),
            ),
            (
                "2026-12-05 10:20:30.25+05:30",
                Some((1796446230250000, "2026-12-05T04:50:30.250000+00:00")),
            ),
            (
                "2026-12-05T10:20-05:00",
                Some((1796484000000000, "2026-12-05T15:20:00+00:00")),
            ),
            (
                "2026-12-05T10:20:30",
                Some((1796466030000000, "2026-12-05T10:20:30+00:00")),
            ),
            (
                "2026-12-05 10:20:30.123",
                Some((1796466030123000, "2026-12-05T10:20:30.123000+00:00")),
            ),
            (
                "2026-12-05T10:20",
                Some((1796466000000000, "2026-12-05T10:20:00+00:00")),
            ),
            (
                "2026-12-05 10:20",
                Some((1796466000000000, "2026-12-05T10:20:00+00:00")),
            ),
            (
                "2026-12-05",
                Some((1796428800000000, "2026-12-05T00:00:00+00:00")),
            ),
            (
                "  2026-01-31  ",
                Some((1769817600000000, "2026-01-31T00:00:00+00:00")),
            ),
            ("2026-02-30", None),
            ("no es fecha", None),
            ("", None),
        ];
        for (input, want) in cases {
            let got = parse_iso(input).map(|us| (us, iso_micros(us)));
            let want = want.map(|(us, s)| (us, s.to_string()));
            assert_eq!(got, want, "{input:?}");
        }
    }

    #[test]
    fn lima_and_iso() {
        assert_eq!(iso_lima(0), "1969-12-31T19:00:00-05:00");
        assert_eq!(iso_lima(1_764_930_030), "2025-12-05T05:20:30-05:00");
        assert_eq!(iso_lima(-1), "1969-12-31T18:59:59-05:00");
        assert_eq!(iso_micros(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            iso_micros(1_764_930_030_000_000),
            "2025-12-05T10:20:30+00:00"
        );
        assert_eq!(
            iso_micros(1_764_930_030_123_456),
            "2025-12-05T10:20:30.123456+00:00"
        );
        assert_eq!(iso_micros(-1), "1969-12-31T23:59:59.999999+00:00");
    }
}
