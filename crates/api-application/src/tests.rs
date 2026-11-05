use td_domain::Result;
use td_domain::ports::SecureRandom;

use super::*;

/// Yields bytes 0, 1, 2…: different on every call.
struct Counter(std::sync::atomic::AtomicU8);

impl SecureRandom for Counter {
    fn fill(&self, buf: &mut [u8]) -> Result<()> {
        for b in buf {
            *b = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
}

#[test]
fn key_format_and_hash() {
    let random = Counter(Default::default());
    let k = generate_key(&random).unwrap();
    assert!(k.starts_with("tda_") && k.len() == 68);
    assert_eq!(&k[4..10], "000102");
    assert_ne!(generate_key(&random).unwrap(), k);
    // hashlib.sha256(b"abc").hexdigest()
    assert_eq!(
        hash_key("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn host_like_urlparse() {
    let cases = [
        ("http://127.0.0.1:8000/fir.pfx", Some("127.0.0.1")),
        ("https://User:pw@Files.Gob.PE/a?b#c", Some("files.gob.pe")),
        ("https://[::1]:443/x", Some("::1")),
        ("file:///etc/passwd", None),
        ("", None),
        ("sin-esquema", None),
        ("//host.test/x", Some("host.test")),
    ];
    for (url, want) in cases {
        assert_eq!(url_host(url).as_deref(), want, "{url}");
    }
}

#[test]
fn key_ids() {
    assert!(check_key_id("1a1e690e-490d-4d33-8471-dab3789fb8bb").is_ok());
    assert!(check_key_id("abc").is_err());
    assert!(check_key_id("1a1e690e-490d-4d33-8471-dab3789fb8bg").is_err());
}
