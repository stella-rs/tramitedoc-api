//! What a sign session stamps: one position, several positions (signed one after another) or the
//! letterhead; and how many new signatures the agent must hand back.

use api_domain::SessionOptions;
use td_application::signing::resolve_pages;
use td_domain::{DomainError, Result};

use super::profiles::PAGE_MODES;

/// Most positions one session may stamp.
pub const MAX_PLACEMENTS: usize = 10;
const MAX_PAGES_PER_PLACEMENT: usize = 50;

/// Checks the positions (normalizing them) and the letterhead texts.
pub fn check_layout(o: &mut SessionOptions) -> Result<()> {
    if o.membrete {
        if !o.placements.is_empty() {
            return Err(DomainError::invalid(
                "El membrete no tiene posiciones: no se admite placements con kind \"membrete\"",
            ));
        }
        if o.lugar_y_fecha.trim().is_empty() || o.nombre_doc.trim().is_empty() {
            return Err(DomainError::invalid(
                "lugar_y_fecha y nombre_doc son requeridos para firma con membrete",
            ));
        }
        return Ok(());
    }
    if o.placements.len() > MAX_PLACEMENTS {
        return Err(DomainError::invalid(format!(
            "La firma puede ir en {MAX_PLACEMENTS} posiciones distintas como máximo"
        )));
    }
    for (i, p) in o.placements.iter_mut().enumerate() {
        let n = i + 1;
        p.page_mode = match p.page_mode.trim().to_ascii_lowercase() {
            m if m.is_empty() => "list".into(),
            m => m,
        };
        if !PAGE_MODES.contains(&p.page_mode.as_str()) {
            return Err(DomainError::invalid(format!(
                "placements[{n}].page_mode debe ser first, last, all o list"
            )));
        }
        if p.page_mode == "list"
            && (p.pages.is_empty()
                || p.pages.len() > MAX_PAGES_PER_PLACEMENT
                || p.pages.iter().any(|&x| x < 1))
        {
            return Err(DomainError::invalid(format!(
                "placements[{n}] necesita entre 1 y {MAX_PAGES_PER_PLACEMENT} páginas, desde la 1"
            )));
        }
        if !(0.0..=1.0).contains(&p.stamp_x) || !(0.0..=1.0).contains(&p.stamp_y) {
            return Err(DomainError::invalid(format!(
                "placements[{n}]: stamp_x y stamp_y son fracciones de la página entre 0 y 1"
            )));
        }
    }
    Ok(())
}

/// New signatures the agent's PDF must carry: one on page 1 for the letterhead, else one per stamped
/// page of every position.
pub fn expected_signatures(o: &SessionOptions, page_count: usize) -> Result<usize> {
    if o.membrete {
        return Ok(1);
    }
    let mode = |m: &str| {
        if m.is_empty() {
            "all".to_string()
        } else {
            m.to_string()
        }
    };
    let expected = if o.placements.is_empty() {
        resolve_pages(&mode(&o.page_mode), &o.pages, page_count).len()
    } else {
        let mut total = 0;
        for (i, p) in o.placements.iter().enumerate() {
            let pages = resolve_pages(&mode(&p.page_mode), &p.pages, page_count).len();
            if pages == 0 {
                return Err(DomainError::invalid(format!(
                    "placements[{}]: ninguna página del documento coincide",
                    i + 1
                )));
            }
            total += pages;
        }
        total
    };
    if expected == 0 {
        return Err(DomainError::invalid(
            "Ninguna página del documento coincide con page_mode/pages",
        ));
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use api_domain::SessionPlacement;

    use super::*;

    fn at(mode: &str, pages: &[i64]) -> SessionPlacement {
        SessionPlacement {
            page_mode: mode.into(),
            pages: pages.to_vec(),
            stamp_x: 0.5,
            stamp_y: 0.5,
        }
    }

    fn invalid(r: Result<impl std::fmt::Debug>) -> String {
        match r {
            Err(DomainError::InvalidParams(m)) => m,
            other => panic!("se esperaba InvalidParams: {other:?}"),
        }
    }

    #[test]
    fn counts_signatures_per_layout() {
        // Single position: one per stamped page.
        let single = SessionOptions {
            page_mode: "all".into(),
            ..Default::default()
        };
        assert_eq!(expected_signatures(&single, 3).unwrap(), 3);
        // Several positions add up; an empty mode in a position means the listed pages.
        let mut several = SessionOptions {
            placements: vec![at("", &[1, 2]), at("last", &[])],
            ..Default::default()
        };
        check_layout(&mut several).unwrap();
        assert_eq!(several.placements[0].page_mode, "list");
        assert_eq!(expected_signatures(&several, 3).unwrap(), 3);
        // A position outside the document is refused.
        let outside = SessionOptions {
            placements: vec![at("list", &[9])],
            ..Default::default()
        };
        assert!(invalid(expected_signatures(&outside, 3)).contains("placements[1]"));
        // The letterhead is one signature whatever the length.
        let letterhead = SessionOptions {
            membrete: true,
            lugar_y_fecha: "Ayacucho".into(),
            nombre_doc: "OFICIO".into(),
            ..Default::default()
        };
        assert_eq!(expected_signatures(&letterhead, 5).unwrap(), 1);
    }

    #[test]
    fn layout_rules() {
        let mut no_texts = SessionOptions {
            membrete: true,
            ..Default::default()
        };
        assert!(invalid(check_layout(&mut no_texts)).contains("nombre_doc"));
        let mut letterhead_with_positions = SessionOptions {
            membrete: true,
            lugar_y_fecha: "A".into(),
            nombre_doc: "B".into(),
            placements: vec![at("first", &[])],
            ..Default::default()
        };
        assert!(invalid(check_layout(&mut letterhead_with_positions)).contains("membrete"));
        let mut too_many = SessionOptions {
            placements: vec![at("first", &[]); MAX_PLACEMENTS + 1],
            ..Default::default()
        };
        assert!(invalid(check_layout(&mut too_many)).contains("10"));
        let mut bad_mode = SessionOptions {
            placements: vec![at("some", &[])],
            ..Default::default()
        };
        assert!(invalid(check_layout(&mut bad_mode)).contains("page_mode"));
        let mut no_pages = SessionOptions {
            placements: vec![at("list", &[])],
            ..Default::default()
        };
        invalid(check_layout(&mut no_pages));
        let mut off_page = SessionOptions {
            placements: vec![SessionPlacement {
                stamp_x: 1.2,
                ..at("first", &[])
            }],
            ..Default::default()
        };
        assert!(invalid(check_layout(&mut off_page)).contains("stamp_x"));
    }
}
