//! Crops the transparent margin of a logo, so every stamp size uses its whole box for the drawing.

/// Alpha at or below this is background (antialiasing noise).
const VISIBLE: u8 = 8;

/// The PNG without its transparent margin; `None` when there is nothing to crop (opaque, empty or already tight).
pub(crate) fn trim_png(png: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let channels = match info.color_type {
        png::ColorType::Rgba => 4,
        png::ColorType::GrayscaleAlpha => 2,
        _ => return None,
    };
    let (w, h) = (info.width as usize, info.height as usize);
    let row = w * channels;
    let visible = |x: usize, y: usize| buf[y * row + (x + 1) * channels - 1] > VISIBLE;
    let top = (0..h).find(|y| (0..w).any(|x| visible(x, *y)))?;
    let bottom = (top..h).rfind(|y| (0..w).any(|x| visible(x, *y)))?;
    let left = (0..w).find(|x| (top..=bottom).any(|y| visible(*x, y)))?;
    let right = (left..w).rfind(|x| (top..=bottom).any(|y| visible(*x, y)))?;
    let (cw, ch) = (right - left + 1, bottom - top + 1);
    if (cw, ch) == (w, h) {
        return None;
    }
    let data: Vec<u8> = (top..=bottom)
        .flat_map(|y| &buf[y * row + left * channels..y * row + (right + 1) * channels])
        .copied()
        .collect();
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, cw as u32, ch as u32);
    encoder.set_color(info.color_type);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::High);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&data).ok()?;
    writer.finish().ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logos::validate_logo_png;

    /// `w`×`h` RGBA, transparent except the inclusive box.
    fn logo(w: u32, h: u32, (x0, y0, x1, y1): (u32, u32, u32, u32)) -> Vec<u8> {
        let mut data = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let on = (x0..=x1).contains(&x) && (y0..=y1).contains(&y);
                data.extend([200, 80, 0, if on { 255 } else { 0 }]);
            }
        }
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        e.write_header().unwrap().write_image_data(&data).unwrap();
        out
    }

    #[test]
    fn crops_only_the_transparent_margin() {
        let trimmed = trim_png(&logo(20, 10, (3, 2, 12, 6))).unwrap();
        assert_eq!(validate_logo_png(&trimmed).unwrap(), (10, 5));
        assert_eq!(trim_png(&trimmed), None);
    }

    #[test]
    fn nothing_to_crop() {
        assert_eq!(trim_png(&logo(4, 4, (0, 0, 3, 3))), None);
        assert_eq!(trim_png(&logo(4, 4, (9, 9, 9, 9))), None);
        assert_eq!(trim_png(b"no es png"), None);
    }
}
