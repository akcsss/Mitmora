//! Procedural Mitmora application icon (replaces the default eframe icon).

use egui::{Color32, CornerRadius, IconData, Pos2, Stroke, Ui, vec2};

/// Generates a crisp 64x64 RGBA window/taskbar icon for Mitmora.
pub fn app_icon() -> IconData {
    app_icon_sized(64)
}

/// Renders the application icon at `size` x `size` pixels (also used for the `.ico` file
/// embedded in the desktop executable).
pub fn app_icon_sized(size: u32) -> IconData {
    let size = size as usize;
    let mut rgba = vec![0u8; size * size * 4];
    let radius = size as f32 * 14.0 / 64.0;
    let half = size as f32 * 0.5;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - half).abs() - (half - radius);
            let dy = (fy - half).abs() - (half - radius);
            let outside = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - radius;
            let bg_alpha = (0.5 - outside).clamp(0.0, 1.0);
            if bg_alpha <= 0.0 {
                continue;
            }

            // Smooth indigo -> sky-blue diagonal gradient.
            let t = ((fx + fy) / (size as f32 * 2.0)).clamp(0.0, 1.0);
            let mut r = lerp(79.0, 14.0, t);
            let mut g = lerp(70.0, 165.0, t);
            let mut b = lerp(229.0, 233.0, t);

            // Stylized white "M" prism waveform in the centre.
            let glyph = m_glyph_coverage(fx / size as f32, fy / size as f32, size as f32);
            if glyph > 0.0 {
                r = lerp(r, 255.0, glyph);
                g = lerp(g, 255.0, glyph);
                b = lerp(b, 255.0, glyph);
            }

            let idx = (y * size + x) * 4;
            rgba[idx] = r.round() as u8;
            rgba[idx + 1] = g.round() as u8;
            rgba[idx + 2] = b.round() as u8;
            rgba[idx + 3] = (bg_alpha * 255.0).round() as u8;
        }
    }

    IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

/// Paints a small crisp brand emblem in the top of the left activity bar.
pub(crate) fn paint_brand_mark(ui: &mut Ui, size: f32, accent: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same((size * 0.26) as u8), accent);

    let p = |nx: f32, ny: f32| {
        Pos2::new(
            rect.left() + rect.width() * nx,
            rect.top() + rect.height() * ny,
        )
    };
    let points = [
        p(0.24, 0.72),
        p(0.24, 0.30),
        p(0.50, 0.56),
        p(0.76, 0.30),
        p(0.76, 0.72),
    ];
    painter.line(
        points.to_vec(),
        Stroke::new((size * 0.105).max(2.0), Color32::WHITE),
    );
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

/// Coverage of the "M" glyph at normalized `(nx, ny)`, anti-aliased over about one pixel.
fn m_glyph_coverage(nx: f32, ny: f32, size: f32) -> f32 {
    let segs = [
        ((0.25, 0.72), (0.25, 0.28)),
        ((0.25, 0.28), (0.50, 0.56)),
        ((0.50, 0.56), (0.75, 0.28)),
        ((0.75, 0.28), (0.75, 0.72)),
    ];
    let thickness = 0.055_f32;
    let aa = 1.25 / size;
    let mut best = 0.0_f32;
    for (a, b) in segs {
        let d = dist_segment((nx, ny), a, b);
        let cov = ((thickness - d) / aa + 0.5).clamp(0.0, 1.0);
        best = best.max(cov);
    }
    best
}

fn dist_segment(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let vx = b.0 - a.0;
    let vy = b.1 - a.1;
    let wx = p.0 - a.0;
    let wy = p.1 - a.1;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq > 0.0 {
        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = a.0 + vx * t;
    let cy = a.1 + vy * t;
    (p.0 - cx).hypot(p.1 - cy)
}
