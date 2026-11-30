//! 64x64 antialiased ARGB32 tray badge renderer using `tiny-skia`.

use tiny_skia::{
    Color, FillRule, LineCap, LineJoin, Paint, Path, PathBuilder, Pixmap, Stroke, Transform,
};

use crate::tray::format::BadgeColor;

const SIZE: u32 = 64;

/// Renders a 64x64 rounded badge with centered white vector glyphs in ARGB32 network byte order.
#[must_use]
pub fn render_badge(color: BadgeColor, text: &str) -> ksni::Icon {
    let mut pixmap = Pixmap::new(SIZE, SIZE).expect("valid 64x64 pixmap");

    // Antialiased rounded rectangle (2, 2, 60, 60) with radius 14.
    let (red, green, blue) = color.rgb();
    let mut bg_paint = Paint::default();
    bg_paint.set_color(Color::from_rgba8(red, green, blue, 255));
    bg_paint.anti_alias = true;
    if let Some(rect_path) = rounded_rect(2.0, 2.0, 60.0, 60.0, 14.0) {
        pixmap.fill_path(
            &rect_path,
            &bg_paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    draw_badge_text(&mut pixmap, text);

    // Convert premultiplied RGBA -> straight ARGB32 big-endian for StatusNotifierItem.
    let rgba = pixmap.data();
    let mut argb = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        let alpha = px[3];
        if alpha == 0 {
            argb.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            let alpha_u16 = u16::from(alpha);
            let unpremul = |chan: u8| -> u8 {
                let val = (u16::from(chan) * 255 + alpha_u16 / 2) / alpha_u16;
                val.min(255) as u8
            };
            argb.push(alpha);
            argb.push(unpremul(px[0]));
            argb.push(unpremul(px[1]));
            argb.push(unpremul(px[2]));
        }
    }

    ksni::Icon {
        width: SIZE.cast_signed(),
        height: SIZE.cast_signed(),
        data: argb,
    }
}

fn rounded_rect(left: f32, top: f32, width: f32, height: f32, radius: f32) -> Option<Path> {
    // Cubic approximation of a circular quadrant: k = 4*(sqrt(2)-1)/3 ≈ 0.55228475
    let ctrl = radius * 0.552_284_8;
    let right = left + width;
    let bottom = top + height;
    let mut pb = PathBuilder::new();
    pb.move_to(left + radius, top);
    pb.line_to(right - radius, top);
    pb.cubic_to(
        right - radius + ctrl,
        top,
        right,
        top + radius - ctrl,
        right,
        top + radius,
    );
    pb.line_to(right, bottom - radius);
    pb.cubic_to(
        right,
        bottom - radius + ctrl,
        right - radius + ctrl,
        bottom,
        right - radius,
        bottom,
    );
    pb.line_to(left + radius, bottom);
    pb.cubic_to(
        left + radius - ctrl,
        bottom,
        left,
        bottom - radius + ctrl,
        left,
        bottom - radius,
    );
    pb.line_to(left, top + radius);
    pb.cubic_to(
        left,
        top + radius - ctrl,
        left + radius - ctrl,
        top,
        left + radius,
        top,
    );
    pb.close();
    pb.finish()
}

fn draw_badge_text(pixmap: &mut Pixmap, text: &str) {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return;
    }
    let (glyph_w, glyph_h, gap, stroke_w) = match chars.len() {
        1 => (24.0_f32, 34.0_f32, 0.0_f32, 6.2_f32),
        2 => (19.0_f32, 28.0_f32, 5.0_f32, 5.2_f32),
        _ => (13.0_f32, 22.0_f32, 3.5_f32, 4.0_f32),
    };
    let total_w = glyph_w * (chars.len() as f32) + gap * ((chars.len().saturating_sub(1)) as f32);
    let start_x = (SIZE as f32 - total_w) * 0.5;
    let start_y = (SIZE as f32 - glyph_h) * 0.5;

    let mut paint = Paint::default();
    paint.set_color(Color::WHITE);
    paint.anti_alias = true;

    let stroke = Stroke {
        width: stroke_w,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Stroke::default()
    };

    for (idx, ch) in chars.into_iter().enumerate() {
        let ox = start_x + (idx as f32) * (glyph_w + gap);
        draw_glyph(pixmap, ch, ox, start_y, glyph_w, glyph_h, &paint, &stroke);
    }
}

/// Draws one geometric sans-serif glyph inside `(ox, oy, w, h)` using normalized coordinates [0,1].
#[expect(clippy::too_many_arguments)]
fn draw_glyph(
    pixmap: &mut Pixmap,
    ch: char,
    ox: f32,
    oy: f32,
    w: f32,
    h: f32,
    paint: &Paint<'_>,
    stroke: &Stroke,
) {
    let px = |u: f32| ox + u * w;
    let py = |v: f32| oy + v * h;
    let mut pb = PathBuilder::new();
    let mut dot: Option<(f32, f32, f32)> = None;

    match ch {
        '✓' => {
            pb.move_to(px(0.05), py(0.55));
            pb.line_to(px(0.38), py(0.86));
            pb.line_to(px(0.95), py(0.18));
        }
        '!' => {
            pb.move_to(px(0.50), py(0.08));
            pb.line_to(px(0.50), py(0.64));
            dot = Some((px(0.50), py(0.90), stroke.width * 0.56));
        }
        '?' => {
            pb.move_to(px(0.16), py(0.28));
            pb.cubic_to(px(0.16), py(0.04), px(0.84), py(0.04), px(0.84), py(0.28));
            pb.cubic_to(px(0.84), py(0.46), px(0.50), py(0.46), px(0.50), py(0.66));
            dot = Some((px(0.50), py(0.90), stroke.width * 0.56));
        }
        '0' => {
            pb.move_to(px(0.50), py(0.06));
            pb.cubic_to(px(0.92), py(0.06), px(0.92), py(0.94), px(0.50), py(0.94));
            pb.cubic_to(px(0.08), py(0.94), px(0.08), py(0.06), px(0.50), py(0.06));
            pb.close();
        }
        '1' => {
            pb.move_to(px(0.24), py(0.22));
            pb.line_to(px(0.54), py(0.08));
            pb.line_to(px(0.54), py(0.92));
            pb.move_to(px(0.22), py(0.92));
            pb.line_to(px(0.82), py(0.92));
        }
        '2' => {
            pb.move_to(px(0.14), py(0.28));
            pb.cubic_to(px(0.14), py(0.02), px(0.86), py(0.02), px(0.86), py(0.28));
            pb.cubic_to(px(0.86), py(0.50), px(0.42), py(0.66), px(0.14), py(0.92));
            pb.line_to(px(0.88), py(0.92));
        }
        '3' => {
            pb.move_to(px(0.16), py(0.20));
            pb.cubic_to(px(0.24), py(0.02), px(0.84), py(0.04), px(0.84), py(0.28));
            pb.cubic_to(px(0.84), py(0.44), px(0.64), py(0.48), px(0.42), py(0.48));
            pb.cubic_to(px(0.68), py(0.48), px(0.88), py(0.56), px(0.88), py(0.74));
            pb.cubic_to(px(0.88), py(0.96), px(0.22), py(0.98), px(0.14), py(0.80));
        }
        '4' => {
            pb.move_to(px(0.72), py(0.92));
            pb.line_to(px(0.72), py(0.08));
            pb.line_to(px(0.12), py(0.66));
            pb.line_to(px(0.90), py(0.66));
        }
        '5' => {
            pb.move_to(px(0.82), py(0.08));
            pb.line_to(px(0.20), py(0.08));
            pb.line_to(px(0.18), py(0.46));
            pb.cubic_to(px(0.32), py(0.36), px(0.88), py(0.40), px(0.88), py(0.68));
            pb.cubic_to(px(0.88), py(0.96), px(0.24), py(0.98), px(0.14), py(0.80));
        }
        '6' => {
            pb.move_to(px(0.78), py(0.14));
            pb.cubic_to(px(0.54), py(0.00), px(0.14), py(0.18), px(0.14), py(0.62));
            pb.cubic_to(px(0.14), py(0.96), px(0.86), py(0.96), px(0.86), py(0.68));
            pb.cubic_to(px(0.86), py(0.42), px(0.16), py(0.42), px(0.16), py(0.68));
        }
        '7' => {
            pb.move_to(px(0.14), py(0.08));
            pb.line_to(px(0.86), py(0.08));
            pb.line_to(px(0.36), py(0.92));
        }
        '8' => {
            // Top loop
            pb.move_to(px(0.50), py(0.47));
            pb.cubic_to(px(0.86), py(0.47), px(0.86), py(0.07), px(0.50), py(0.07));
            pb.cubic_to(px(0.14), py(0.07), px(0.14), py(0.47), px(0.50), py(0.47));
            // Bottom loop
            pb.cubic_to(px(0.90), py(0.47), px(0.90), py(0.93), px(0.50), py(0.93));
            pb.cubic_to(px(0.10), py(0.93), px(0.10), py(0.47), px(0.50), py(0.47));
        }
        '9' => {
            pb.move_to(px(0.22), py(0.86));
            pb.cubic_to(px(0.46), py(1.00), px(0.86), py(0.82), px(0.86), py(0.38));
            pb.cubic_to(px(0.86), py(0.04), px(0.14), py(0.04), px(0.14), py(0.32));
            pb.cubic_to(px(0.14), py(0.58), px(0.84), py(0.58), px(0.84), py(0.32));
        }
        _ => {
            pb.move_to(px(0.18), py(0.50));
            pb.line_to(px(0.82), py(0.50));
            pb.move_to(px(0.50), py(0.18));
            pb.line_to(px(0.50), py(0.82));
        }
    }

    if let Some(path) = pb.finish() {
        pixmap.stroke_path(&path, paint, stroke, Transform::identity(), None);
    }
    if let Some((cx, cy, r)) = dot
        && let Some(circle) = PathBuilder::from_circle(cx, cy, r)
    {
        pixmap.fill_path(
            &circle,
            paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_64x64_argb_icons() {
        for (color, text) in [
            (BadgeColor::Green, "✓"),
            (BadgeColor::Blue, "3"),
            (BadgeColor::Blue, "12"),
            (BadgeColor::Amber, "!"),
            (BadgeColor::Red, "!"),
            (BadgeColor::Grey, "?"),
        ] {
            let icon = render_badge(color, text);
            assert_eq!(icon.width, 64);
            assert_eq!(icon.height, 64);
            assert_eq!(icon.data.len(), 64 * 64 * 4);
            // Center region should have non-transparent pixels.
            let opaque = icon.data.chunks_exact(4).filter(|px| px[0] > 0).count();
            assert!(
                opaque > 2500,
                "badge {text} had too few opaque pixels: {opaque}"
            );
        }
    }
}
