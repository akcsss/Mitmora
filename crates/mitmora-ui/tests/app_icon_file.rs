//! Keeps the desktop executable's `.ico` in sync with the procedural application icon.
//!
//! Regenerate after changing the icon with `MITMORA_UPDATE_ICON=1 cargo test -p mitmora-ui
//! --test app_icon_file`.

use std::path::PathBuf;

use mitmora_ui::app_icon_sized;

/// Sizes Windows picks from for title bars, taskbar, Start menu and Explorer.
const SIZES: [u32; 6] = [16, 24, 32, 48, 64, 256];

fn ico_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps/mitmora-desktop/assets/mitmora.ico")
}

/// A 32-bit BMP icon entry: BITMAPINFOHEADER, bottom-up BGRA rows and an all-zero AND mask.
fn bmp_entry(size: u32) -> Vec<u8> {
    let icon = app_icon_sized(size);
    let side = size as usize;
    let mask_row = side.div_ceil(32) * 4;
    let mut out = Vec::new();
    for value in [40_u32, size, size * 2] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&32_u16.to_le_bytes());
    out.extend_from_slice(&[0; 24]);
    for row in (0..side).rev() {
        for [r, g, b, a] in icon.rgba[row * side * 4..(row + 1) * side * 4]
            .as_chunks::<4>()
            .0
        {
            out.extend_from_slice(&[*b, *g, *r, *a]);
        }
    }
    out.resize(out.len() + mask_row * side, 0);
    out
}

fn ico_bytes() -> Vec<u8> {
    let entries: Vec<Vec<u8>> = SIZES.iter().map(|&size| bmp_entry(size)).collect();
    let mut out = vec![0, 0, 1, 0];
    out.extend_from_slice(&(SIZES.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * SIZES.len();
    for (&size, entry) in SIZES.iter().zip(&entries) {
        let side = if size >= 256 { 0 } else { size as u8 };
        out.extend_from_slice(&[side, side, 0, 0]);
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&32_u16.to_le_bytes());
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += entry.len();
    }
    entries
        .iter()
        .for_each(|entry| out.extend_from_slice(entry));
    out
}

#[test]
fn the_embedded_ico_matches_the_procedural_icon() {
    let expected = ico_bytes();
    let path = ico_path();
    if std::env::var_os("MITMORA_UPDATE_ICON").is_some() {
        std::fs::write(&path, &expected).unwrap();
    }
    let actual = std::fs::read(&path).unwrap_or_default();
    assert!(
        actual == expected,
        "{} is out of date; rerun with MITMORA_UPDATE_ICON=1",
        path.display()
    );
}
