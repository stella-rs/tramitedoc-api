//! Input checks for SGD templates: DOCX structure and the catalog the SGD pushes.

use api_domain::NewSgdDocumentType;
use td_domain::{DomainError, Result};

/// Largest DOCX template accepted (bytes).
pub const MAX_TEMPLATE_BYTES: usize = 10 * 1024 * 1024;
/// Largest catalog an SGD may push.
pub const MAX_SGD_TYPES: usize = 500;
const MAX_CODE_CHARS: usize = 20;
const MAX_TYPE_TEXT_CHARS: usize = 200;
const MAX_FILENAME_CHARS: usize = 200;
const ZIP_LOCAL: &[u8] = b"PK\x03\x04";
const ZIP_CENTRAL: &[u8] = b"PK\x01\x02";
const ZIP_END: &[u8] = b"PK\x05\x06";
const DOCX_MAIN: &[u8] = b"word/document.xml";

/// A ZIP within [`MAX_TEMPLATE_BYTES`] whose central directory has `word/document.xml`.
pub fn validate_docx(docx: &[u8]) -> Result<()> {
    if !docx.starts_with(ZIP_LOCAL) {
        return Err(DomainError::invalid(
            "La plantilla debe ser un documento Word (.docx)",
        ));
    }
    if docx.len() > MAX_TEMPLATE_BYTES {
        return Err(DomainError::invalid(format!(
            "La plantilla pesa {} MB; el máximo es {} MB",
            docx.len().div_ceil(1024 * 1024),
            MAX_TEMPLATE_BYTES / (1024 * 1024)
        )));
    }
    let names = zip_entry_names(docx)
        .ok_or_else(|| DomainError::invalid("DOCX ilegible: el archivo ZIP está dañado"))?;
    if !names.contains(&DOCX_MAIN) {
        return Err(DomainError::invalid(
            "La plantilla no es un DOCX: falta word/document.xml",
        ));
    }
    Ok(())
}

/// Entry names listed in the central directory; `None` if it is missing, truncated or ZIP64.
fn zip_entry_names(zip: &[u8]) -> Option<Vec<&[u8]>> {
    let u16_at = |i: usize| {
        zip.get(i..i + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |i: usize| {
        zip.get(i..i + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    // End record: 22 bytes plus a comment of up to 64 KB, at the very end.
    let last = zip.len().checked_sub(22)?;
    let first = last.saturating_sub(0xFFFF);
    let end = (first..=last).rev().find(|&i| &zip[i..i + 4] == ZIP_END)?;
    let entries = u16_at(end + 10)?;
    let (size, offset) = (u32_at(end + 12)?, u32_at(end + 16)?);
    if offset.checked_add(size)? > end {
        return None;
    }
    let mut names = Vec::with_capacity(entries);
    let mut i = offset;
    for _ in 0..entries {
        if zip.get(i..i + 4)? != ZIP_CENTRAL {
            return None;
        }
        let (name, extra, comment) = (u16_at(i + 28)?, u16_at(i + 30)?, u16_at(i + 32)?);
        names.push(zip.get(i + 46..i + 46 + name)?);
        i += 46 + name + extra + comment;
    }
    Some(names)
}

/// Trimmed, 1–20 characters, no `/` or control characters.
pub fn check_doc_type_code(raw: &str) -> Result<String> {
    let code = raw.trim();
    if code.is_empty() {
        return Err(DomainError::invalid("code es requerido"));
    }
    if code.chars().count() > MAX_CODE_CHARS {
        return Err(DomainError::invalid(format!(
            "code no puede superar {MAX_CODE_CHARS} caracteres (valor recibido: {code:?})"
        )));
    }
    if code.chars().any(|c| c == '/' || c.is_control()) {
        return Err(DomainError::invalid(format!(
            "code no puede contener «/» ni caracteres de control (valor recibido: {code:?})"
        )));
    }
    Ok(code.to_string())
}

fn clean_text(raw: &str, field: &str, code: &str) -> Result<String> {
    let v = raw.trim();
    if v.chars().count() > MAX_TYPE_TEXT_CHARS {
        return Err(DomainError::invalid(format!(
            "{field} del tipo {code:?} no puede superar {MAX_TYPE_TEXT_CHARS} caracteres"
        )));
    }
    Ok(v.to_string())
}

/// Absent/empty = no template; otherwise 64 hex characters (lowercased).
fn clean_sha(raw: Option<&str>, code: &str) -> Result<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(Some(s.to_ascii_lowercase()))
        }
        Some(_) => Err(DomainError::invalid(format!(
            "template_sha256 del tipo {code:?} debe ser un SHA-256 en hexadecimal (64 caracteres)"
        ))),
    }
}

/// Base name only, ending in `.docx`; absent: `<code>.docx`.
pub(super) fn clean_docx_filename(raw: Option<&str>, code: &str) -> Result<String> {
    let base = raw
        .map(|f| f.trim().rsplit(['/', '\\']).next().unwrap_or("").trim())
        .filter(|f| !f.is_empty())
        .unwrap_or(code);
    if base.chars().count() > MAX_FILENAME_CHARS {
        return Err(DomainError::invalid(format!(
            "filename no puede superar {MAX_FILENAME_CHARS} caracteres"
        )));
    }
    Ok(if base.to_ascii_lowercase().ends_with(".docx") {
        base.to_string()
    } else {
        format!("{base}.docx")
    })
}

/// A catalog entry as the SGD sends it (`PUT /api/sgd/document-types`).
#[derive(Debug, Clone)]
pub struct SgdTypeInput {
    pub code: String,
    /// Empty: the code.
    pub name: String,
    pub group: String,
    pub active: bool,
    /// SHA-256 of the SGD's own template (`None`: it has none).
    pub template_sha256: Option<String>,
}

/// Validates a whole catalog: ≤ [`MAX_SGD_TYPES`], unique codes.
pub(super) fn clean_catalog(types: Vec<SgdTypeInput>) -> Result<Vec<NewSgdDocumentType>> {
    if types.len() > MAX_SGD_TYPES {
        return Err(DomainError::invalid(format!(
            "types no puede superar {MAX_SGD_TYPES} tipos (recibidos: {})",
            types.len()
        )));
    }
    let mut out: Vec<NewSgdDocumentType> = Vec::with_capacity(types.len());
    for t in types {
        let code = check_doc_type_code(&t.code)?;
        if out.iter().any(|o| o.code == code) {
            return Err(DomainError::invalid(format!("code duplicado: {code:?}")));
        }
        let name = clean_text(&t.name, "name", &code)?;
        out.push(NewSgdDocumentType {
            name: if name.is_empty() { code.clone() } else { name },
            group_code: clean_text(&t.group, "group", &code)?,
            active: t.active,
            sgd_template_sha256: clean_sha(t.template_sha256.as_deref(), &code)?,
            code,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_rules() {
        assert_eq!(clean_docx_filename(None, "OFI").unwrap(), "OFI.docx");
        assert_eq!(
            clean_docx_filename(Some(" C:\\x\\Oficio.DOCX "), "OFI").unwrap(),
            "Oficio.DOCX"
        );
        assert_eq!(
            clean_docx_filename(Some("a/b/memo"), "MEM").unwrap(),
            "memo.docx"
        );
        assert!(clean_docx_filename(Some(&"x".repeat(201)), "X").is_err());
    }

    #[test]
    fn code_and_sha_rules() {
        assert_eq!(check_doc_type_code(" OFI ").unwrap(), "OFI");
        for bad in ["", "  ", &"x".repeat(21), "A/B", "A\tB"] {
            assert!(check_doc_type_code(bad).is_err(), "{bad:?}");
        }
        let sha = "AB".repeat(32);
        assert_eq!(clean_sha(Some(&sha), "X").unwrap(), Some("ab".repeat(32)));
        assert_eq!(clean_sha(Some(" "), "X").unwrap(), None);
        assert!(clean_sha(Some("abc"), "X").is_err());
    }
}
