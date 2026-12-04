//! Authentic Phosphor Icons (`fill` & `duotone` weights, MIT License) rendered on demand
//! via `tiny-skia` at exact 1:1 physical pixel size for razor-sharp HiDPI output with zero
//! `resvg` / duplicate `fontdb` overhead and zero per-frame dirty-rect damage.

use iced::widget::image;
use iced::{Color, Element};
use std::collections::HashMap;
use std::f32::consts::{FRAC_PI_2, PI};
use std::sync::{LazyLock, Mutex};
use tiny_skia::{Color as SkColor, FillRule, Paint, Path, PathBuilder, Pixmap, Transform};

/// Official Phosphor Icons (`@phosphor-icons/core`, MIT) in `duotone` (secondary / resting)
/// and `fill` (primary / active / selected) weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhosphorIcon {
    // Titlebar & mini-strip controls
    QuestionDuotone,
    GearSixDuotone,
    GearSixFill,
    InfoDuotone,
    ArrowSquareOutDuotone,
    ChatsCircleDuotone,
    PictureInPictureDuotone,
    ArrowsOutSimpleFill,
    MinusRegular,
    XRegular,
    CaretDownRegular,
    CaretLeftRegular,

    // Navigation & feedback
    ArrowLeftDuotone,
    ArrowDownFill,
    ArrowUpFill,
    CheckCircleFill,
    WarningCircleFill,
    XCircleFill,

    // Nodes & search
    LightningFill,
    SortAscendingDuotone,
    SortAscendingFill,
    MagnifyingGlassDuotone,

    // Import & profiles
    CloudArrowDownDuotone,
    CloudArrowDownFill,
    LinkSimpleDuotone,
    FileCodeDuotone,
    FolderOpenDuotone,
    ArrowsClockwiseDuotone,
    TrashDuotone,

    // Settings & theme & footer
    ShieldCheckDuotone,
    ShieldCheckFill,
    GlobeSimpleDuotone,
    GlobeSimpleFill,
    GlobeHemisphereEastFill,
    SunDuotone,
    SunFill,
    MoonStarsDuotone,
    MoonStarsFill,
    SlidersHorizontalDuotone,
    SlidersHorizontalFill,
    PlugsConnectedDuotone,
    PlugsConnectedFill,
    FoldersDuotone,
    FoldersFill,
    HeartDuotone,
}

impl PhosphorIcon {
    fn svg_source(self) -> &'static str {
        match self {
            Self::QuestionDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/question-duotone.svg")
            }
            Self::GearSixDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/gear-six-duotone.svg")
            }
            Self::GearSixFill => {
                include_str!("../../../assets/icons/phosphor/fill/gear-six-fill.svg")
            }
            Self::InfoDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/info-duotone.svg")
            }
            Self::ArrowSquareOutDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/arrow-square-out-duotone.svg")
            }
            Self::ChatsCircleDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/chats-circle-duotone.svg")
            }
            Self::PictureInPictureDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/picture-in-picture-duotone.svg")
            }
            Self::ArrowsOutSimpleFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrows-out-simple-fill.svg")
            }
            Self::MinusRegular => {
                include_str!("../../../assets/icons/phosphor/regular/minus.svg")
            }
            Self::XRegular => {
                include_str!("../../../assets/icons/phosphor/regular/x.svg")
            }
            Self::CaretDownRegular => {
                include_str!("../../../assets/icons/phosphor/regular/caret-down.svg")
            }
            Self::CaretLeftRegular => {
                include_str!("../../../assets/icons/phosphor/regular/caret-left.svg")
            }
            Self::ArrowLeftDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/arrow-left-duotone.svg")
            }
            Self::ArrowDownFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrow-down-fill.svg")
            }
            Self::ArrowUpFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrow-up-fill.svg")
            }
            Self::CheckCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/check-circle-fill.svg")
            }
            Self::WarningCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/warning-circle-fill.svg")
            }
            Self::XCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/x-circle-fill.svg")
            }
            Self::LightningFill => {
                include_str!("../../../assets/icons/phosphor/fill/lightning-fill.svg")
            }
            Self::SortAscendingDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/sort-ascending-duotone.svg")
            }
            Self::SortAscendingFill => {
                include_str!("../../../assets/icons/phosphor/fill/sort-ascending-fill.svg")
            }
            Self::MagnifyingGlassDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/magnifying-glass-duotone.svg")
            }
            Self::CloudArrowDownDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/cloud-arrow-down-duotone.svg")
            }
            Self::CloudArrowDownFill => {
                include_str!("../../../assets/icons/phosphor/fill/cloud-arrow-down-fill.svg")
            }
            Self::LinkSimpleDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/link-simple-duotone.svg")
            }
            Self::FileCodeDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/file-code-duotone.svg")
            }
            Self::FolderOpenDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/folder-open-duotone.svg")
            }
            Self::ArrowsClockwiseDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/arrows-clockwise-duotone.svg")
            }
            Self::TrashDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/trash-duotone.svg")
            }
            Self::ShieldCheckDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/shield-check-duotone.svg")
            }
            Self::ShieldCheckFill => {
                include_str!("../../../assets/icons/phosphor/fill/shield-check-fill.svg")
            }
            Self::GlobeSimpleDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/globe-simple-duotone.svg")
            }
            Self::GlobeSimpleFill => {
                include_str!("../../../assets/icons/phosphor/fill/globe-simple-fill.svg")
            }
            Self::GlobeHemisphereEastFill => {
                include_str!("../../../assets/icons/phosphor/fill/globe-hemisphere-east-fill.svg")
            }
            Self::SunDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/sun-duotone.svg")
            }
            Self::SunFill => include_str!("../../../assets/icons/phosphor/fill/sun-fill.svg"),
            Self::MoonStarsDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/moon-stars-duotone.svg")
            }
            Self::MoonStarsFill => {
                include_str!("../../../assets/icons/phosphor/fill/moon-stars-fill.svg")
            }
            Self::SlidersHorizontalDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/sliders-horizontal-duotone.svg")
            }
            Self::SlidersHorizontalFill => {
                include_str!("../../../assets/icons/phosphor/fill/sliders-horizontal-fill.svg")
            }
            Self::PlugsConnectedDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/plugs-connected-duotone.svg")
            }
            Self::PlugsConnectedFill => {
                include_str!("../../../assets/icons/phosphor/fill/plugs-connected-fill.svg")
            }
            Self::FoldersDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/folders-duotone.svg")
            }
            Self::FoldersFill => {
                include_str!("../../../assets/icons/phosphor/fill/folders-fill.svg")
            }
            Self::HeartDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/heart-duotone.svg")
            }
        }
    }
}

struct ParsedLayer {
    path: Path,
    opacity: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IconCacheKey {
    icon: PhosphorIcon,
    phys_px: u32,
    rgba: [u8; 4],
}

static PARSED_PATHS: LazyLock<Mutex<HashMap<PhosphorIcon, Vec<ParsedLayer>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static RASTER_CACHE: LazyLock<Mutex<HashMap<IconCacheKey, image::Handle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Renders an official Phosphor icon (`fill` or `duotone`) as a cached 1:1 physical-pixel
/// `iced::widget::image` element. Stable handle IDs ensure zero dirty-rect redraw overhead.
pub fn phosphor<'a, M: 'a>(
    icon: PhosphorIcon,
    logical_px: f32,
    effective_scale: f32,
    color: Color,
) -> Element<'a, M> {
    let phys_px = (logical_px * effective_scale).round().clamp(12.0, 96.0) as u32;
    let handle = cached_icon_handle(icon, phys_px, color);
    image(handle)
        .width(logical_px)
        .height(logical_px)
        .filter_method(image::FilterMethod::Linear)
        .into()
}

pub fn cached_icon_handle(icon: PhosphorIcon, phys_px: u32, color: Color) -> image::Handle {
    let rgba = color.into_rgba8();
    let key = IconCacheKey {
        icon,
        phys_px,
        rgba,
    };

    if let Ok(cache) = RASTER_CACHE.lock() {
        if let Some(h) = cache.get(&key) {
            return h.clone();
        }
    }

    let pixels = rasterize_icon(icon, phys_px, rgba);
    let handle = image::Handle::from_rgba(phys_px, phys_px, pixels);

    if let Ok(mut cache) = RASTER_CACHE.lock() {
        if cache.len() > 512 {
            cache.clear();
        }
        cache.insert(key, handle.clone());
    }
    handle
}

fn rasterize_icon(icon: PhosphorIcon, phys_px: u32, rgba: [u8; 4]) -> Vec<u8> {
    let mut pixmap = Pixmap::new(phys_px, phys_px).expect("valid icon pixmap size");
    let scale = phys_px as f32 / 256.0;
    let transform = Transform::from_scale(scale, scale);

    let mut parsed = PARSED_PATHS.lock().unwrap_or_else(|e| e.into_inner());
    let layers = parsed
        .entry(icon)
        .or_insert_with(|| parse_phosphor_svg(icon.svg_source()));

    let base_r = rgba[0] as f32 / 255.0;
    let base_g = rgba[1] as f32 / 255.0;
    let base_b = rgba[2] as f32 / 255.0;
    let base_a = rgba[3] as f32 / 255.0;

    for layer in layers.iter() {
        let a = (base_a * layer.opacity).clamp(0.0, 1.0);
        if a <= 0.001 {
            continue;
        }
        let mut paint = Paint::default();
        paint.anti_alias = true;
        if let Some(c) = SkColor::from_rgba(base_r, base_g, base_b, a) {
            paint.set_color(c);
        }
        pixmap.fill_path(&layer.path, &paint, FillRule::Winding, transform, None);
    }

    // Convert tiny-skia premultiplied RGBA into straight RGBA expected by iced::widget::image.
    let src = pixmap.data();
    let mut out = vec![0u8; src.len()];
    for (dst_px, src_px) in out.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
        let a = src_px[3];
        if a == 0 {
            dst_px.copy_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            dst_px.copy_from_slice(src_px);
        } else {
            let a_u32 = u32::from(a);
            dst_px[0] = ((u32::from(src_px[0]) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
            dst_px[1] = ((u32::from(src_px[1]) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
            dst_px[2] = ((u32::from(src_px[2]) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
            dst_px[3] = a;
        }
    }
    out
}

/* ============================================================================
   ZERO-DEPENDENCY W3C SVG PATH PARSER FOR PHOSPHOR 256x256 SVGs
   ============================================================================ */

fn parse_phosphor_svg(svg: &str) -> Vec<ParsedLayer> {
    let mut layers = Vec::with_capacity(2);
    let mut rest = svg;
    while let Some(pos) = rest.find("<path") {
        rest = &rest[pos + 5..];
        let Some(end) = rest.find('>') else { break };
        let attrs = &rest[..end];
        rest = &rest[end + 1..];

        let Some(d) = extract_attr(attrs, "d") else {
            continue;
        };
        let opacity = extract_attr(attrs, "opacity")
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(1.0);
        if let Some(path) = parse_svg_path_d(d) {
            layers.push(ParsedLayer { path, opacity });
        }
    }
    layers
}

fn extract_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let mut scan = attrs;
    while let Some(idx) = scan.find(&needle) {
        let boundary_ok = idx == 0
            || scan.as_bytes()[idx - 1].is_ascii_whitespace()
            || scan.as_bytes()[idx - 1] == b'/';
        let after = &scan[idx + needle.len()..];
        if boundary_ok {
            let end = after.find('"')?;
            return Some(&after[..end]);
        }
        scan = after;
    }
    None
}

struct PathCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PathCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_commas(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() || b == b',' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_commas();
        self.bytes.get(self.pos).copied()
    }

    fn has_next_num(&mut self) -> bool {
        matches!(self.peek(), Some(b'0'..=b'9' | b'-' | b'+' | b'.'))
    }

    fn next_cmd(&mut self) -> Option<u8> {
        let b = self.peek()?;
        if b.is_ascii_alphabetic() {
            self.pos += 1;
            Some(b)
        } else {
            None
        }
    }

    fn next_flag(&mut self) -> Option<bool> {
        let b = self.peek()?;
        match b {
            b'0' => {
                self.pos += 1;
                Some(false)
            }
            b'1' => {
                self.pos += 1;
                Some(true)
            }
            _ => None,
        }
    }

    fn next_num(&mut self) -> Option<f32> {
        self.skip_ws_and_commas();
        let start = self.pos;
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
            self.pos += 1;
        }
        let mut saw_digit = false;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            saw_digit = true;
            self.pos += 1;
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                saw_digit = true;
                self.pos += 1;
            }
        }
        if !saw_digit {
            self.pos = start;
            return None;
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            let exp_save = self.pos;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                exp_digits = true;
                self.pos += 1;
            }
            if !exp_digits {
                self.pos = exp_save;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<f32>().ok()
    }
}

fn parse_svg_path_d(d: &str) -> Option<Path> {
    let mut pb = PathBuilder::new();
    let mut cur = PathCursor::new(d);
    let mut cx = 0.0_f32;
    let mut cy = 0.0_f32;
    let mut sx = 0.0_f32;
    let mut sy = 0.0_f32;
    let mut last_ctrl_c: Option<(f32, f32)> = None;
    let mut last_ctrl_q: Option<(f32, f32)> = None;
    let mut cmd = 0u8;

    while let Some(peek) = cur.peek() {
        if peek.is_ascii_alphabetic() {
            cmd = cur.next_cmd()?;
        } else if cmd == 0 {
            break;
        }

        match cmd {
            b'M' | b'm' => {
                let rel = cmd == b'm';
                let x = cur.next_num()?;
                let y = cur.next_num()?;
                cx = if rel { cx + x } else { x };
                cy = if rel { cy + y } else { y };
                sx = cx;
                sy = cy;
                pb.move_to(cx, cy);
                last_ctrl_c = None;
                last_ctrl_q = None;
                // Subsequent coordinate pairs after M/m are implicit L/l per W3C spec
                cmd = if rel { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let rel = cmd == b'l';
                while cur.has_next_num() {
                    let x = cur.next_num()?;
                    let y = cur.next_num()?;
                    cx = if rel { cx + x } else { x };
                    cy = if rel { cy + y } else { y };
                    pb.line_to(cx, cy);
                }
                last_ctrl_c = None;
                last_ctrl_q = None;
            }
            b'H' | b'h' => {
                let rel = cmd == b'h';
                while cur.has_next_num() {
                    let x = cur.next_num()?;
                    cx = if rel { cx + x } else { x };
                    pb.line_to(cx, cy);
                }
                last_ctrl_c = None;
                last_ctrl_q = None;
            }
            b'V' | b'v' => {
                let rel = cmd == b'v';
                while cur.has_next_num() {
                    let y = cur.next_num()?;
                    cy = if rel { cy + y } else { y };
                    pb.line_to(cx, cy);
                }
                last_ctrl_c = None;
                last_ctrl_q = None;
            }
            b'C' | b'c' => {
                let rel = cmd == b'c';
                while cur.has_next_num() {
                    let x1 = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y1 = cur.next_num()? + if rel { cy } else { 0.0 };
                    let x2 = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y2 = cur.next_num()? + if rel { cy } else { 0.0 };
                    let x = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y = cur.next_num()? + if rel { cy } else { 0.0 };
                    pb.cubic_to(x1, y1, x2, y2, x, y);
                    last_ctrl_c = Some((x2, y2));
                    last_ctrl_q = None;
                    cx = x;
                    cy = y;
                }
            }
            b'S' | b's' => {
                let rel = cmd == b's';
                while cur.has_next_num() {
                    let (x1, y1) = match last_ctrl_c {
                        Some((px, py)) => (2.0 * cx - px, 2.0 * cy - py),
                        None => (cx, cy),
                    };
                    let x2 = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y2 = cur.next_num()? + if rel { cy } else { 0.0 };
                    let x = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y = cur.next_num()? + if rel { cy } else { 0.0 };
                    pb.cubic_to(x1, y1, x2, y2, x, y);
                    last_ctrl_c = Some((x2, y2));
                    last_ctrl_q = None;
                    cx = x;
                    cy = y;
                }
            }
            b'Q' | b'q' => {
                let rel = cmd == b'q';
                while cur.has_next_num() {
                    let x1 = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y1 = cur.next_num()? + if rel { cy } else { 0.0 };
                    let x = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y = cur.next_num()? + if rel { cy } else { 0.0 };
                    pb.quad_to(x1, y1, x, y);
                    last_ctrl_q = Some((x1, y1));
                    last_ctrl_c = None;
                    cx = x;
                    cy = y;
                }
            }
            b'T' | b't' => {
                let rel = cmd == b't';
                while cur.has_next_num() {
                    let (x1, y1) = match last_ctrl_q {
                        Some((px, py)) => (2.0 * cx - px, 2.0 * cy - py),
                        None => (cx, cy),
                    };
                    let x = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y = cur.next_num()? + if rel { cy } else { 0.0 };
                    pb.quad_to(x1, y1, x, y);
                    last_ctrl_q = Some((x1, y1));
                    last_ctrl_c = None;
                    cx = x;
                    cy = y;
                }
            }
            b'A' | b'a' => {
                let rel = cmd == b'a';
                while cur.has_next_num() {
                    let rx = cur.next_num()?;
                    let ry = cur.next_num()?;
                    let x_rot = cur.next_num()?;
                    let large_arc = cur.next_flag()?;
                    let sweep = cur.next_flag()?;
                    let x = cur.next_num()? + if rel { cx } else { 0.0 };
                    let y = cur.next_num()? + if rel { cy } else { 0.0 };
                    arc_to_cubics(&mut pb, cx, cy, rx, ry, x_rot, large_arc, sweep, x, y);
                    cx = x;
                    cy = y;
                    last_ctrl_c = None;
                    last_ctrl_q = None;
                }
            }
            b'Z' | b'z' => {
                pb.close();
                cx = sx;
                cy = sy;
                last_ctrl_c = None;
                last_ctrl_q = None;
                cmd = 0;
            }
            _ => break,
        }
    }

    pb.finish()
}

/// W3C SVG 1.1 F.6.5 / F.6.6 endpoint-to-center elliptical arc conversion into cubic Béziers.
#[allow(clippy::too_many_arguments)]
fn arc_to_cubics(
    pb: &mut PathBuilder,
    x1: f32,
    y1: f32,
    mut rx: f32,
    mut ry: f32,
    x_rot_deg: f32,
    large_arc: bool,
    sweep: bool,
    x2: f32,
    y2: f32,
) {
    if (x1 - x2).abs() < 1e-5 && (y1 - y2).abs() < 1e-5 {
        return;
    }
    rx = rx.abs();
    ry = ry.abs();
    if rx < 1e-5 || ry < 1e-5 {
        pb.line_to(x2, y2);
        return;
    }

    let phi = x_rot_deg.to_radians();
    let (sin_phi, cos_phi) = phi.sin_cos();

    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let x1p = cos_phi * dx2 + sin_phi * dy2;
    let y1p = -sin_phi * dx2 + cos_phi * dy2;

    let mut rx2 = rx * rx;
    let mut ry2 = ry * ry;
    let x1p2 = x1p * x1p;
    let y1p2 = y1p * y1p;

    let lambda = x1p2 / rx2 + y1p2 / ry2;
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
        rx2 = rx * rx;
        ry2 = ry * ry;
    }

    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = (rx2 * y1p2 + ry2 * x1p2).max(1e-12);
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = sign * (num / den).sqrt();
    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * (-ry * x1p / rx);

    let cx = cos_phi * cxp - sin_phi * cyp + (x1 + x2) * 0.5;
    let cy = sin_phi * cxp + cos_phi * cyp + (y1 + y2) * 0.5;

    let vec_angle = |ux: f32, uy: f32, vx: f32, vy: f32| -> f32 {
        let dot = ux * vx + uy * vy;
        let len = ((ux * ux + uy * uy) * (vx * vx + vy * vy)).sqrt().max(1e-12);
        let mut ang = (dot / len).clamp(-1.0, 1.0).acos();
        if ux * vy - uy * vx < 0.0 {
            ang = -ang;
        }
        ang
    };

    let ux = (x1p - cxp) / rx;
    let uy = (y1p - cyp) / ry;
    let vx = (-x1p - cxp) / rx;
    let vy = (-y1p - cyp) / ry;

    let theta1 = vec_angle(1.0, 0.0, ux, uy);
    let mut dtheta = vec_angle(ux, uy, vx, vy);
    if !sweep && dtheta > 0.0 {
        dtheta -= 2.0 * PI;
    } else if sweep && dtheta < 0.0 {
        dtheta += 2.0 * PI;
    }

    let segs = (dtheta.abs() / FRAC_PI_2).ceil().max(1.0) as usize;
    let delta = dtheta / segs as f32;
    let alpha = (4.0 / 3.0) * (delta * 0.25).tan();

    let mut t = theta1;
    for _ in 0..segs {
        let t_next = t + delta;
        let (st, ct) = t.sin_cos();
        let (sn, cn) = t_next.sin_cos();

        let p1x = ct - alpha * st;
        let p1y = st + alpha * ct;
        let p2x = cn + alpha * sn;
        let p2y = sn - alpha * cn;

        let map_pt = |ex: f32, ey: f32| -> (f32, f32) {
            let sx = rx * ex;
            let sy = ry * ey;
            (
                cx + cos_phi * sx - sin_phi * sy,
                cy + sin_phi * sx + cos_phi * sy,
            )
        };

        let (c1x, c1y) = map_pt(p1x, p1y);
        let (c2x, c2y) = map_pt(p2x, p2y);
        let (ex, ey) = map_pt(cn, sn);
        pb.cubic_to(c1x, c1y, c2x, c2y, ex, ey);
        t = t_next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_ICONS: &[PhosphorIcon] = &[
        PhosphorIcon::QuestionDuotone,
        PhosphorIcon::GearSixDuotone,
        PhosphorIcon::GearSixFill,
        PhosphorIcon::InfoDuotone,
        PhosphorIcon::ArrowSquareOutDuotone,
        PhosphorIcon::ChatsCircleDuotone,
        PhosphorIcon::PictureInPictureDuotone,
        PhosphorIcon::ArrowsOutSimpleFill,
        PhosphorIcon::MinusRegular,
        PhosphorIcon::XRegular,
        PhosphorIcon::CaretDownRegular,
        PhosphorIcon::CaretLeftRegular,
        PhosphorIcon::ArrowLeftDuotone,
        PhosphorIcon::ArrowDownFill,
        PhosphorIcon::ArrowUpFill,
        PhosphorIcon::CheckCircleFill,
        PhosphorIcon::WarningCircleFill,
        PhosphorIcon::XCircleFill,
        PhosphorIcon::LightningFill,
        PhosphorIcon::SortAscendingDuotone,
        PhosphorIcon::SortAscendingFill,
        PhosphorIcon::MagnifyingGlassDuotone,
        PhosphorIcon::CloudArrowDownDuotone,
        PhosphorIcon::CloudArrowDownFill,
        PhosphorIcon::LinkSimpleDuotone,
        PhosphorIcon::FileCodeDuotone,
        PhosphorIcon::FolderOpenDuotone,
        PhosphorIcon::ArrowsClockwiseDuotone,
        PhosphorIcon::TrashDuotone,
        PhosphorIcon::ShieldCheckDuotone,
        PhosphorIcon::ShieldCheckFill,
        PhosphorIcon::GlobeSimpleDuotone,
        PhosphorIcon::GlobeSimpleFill,
        PhosphorIcon::GlobeHemisphereEastFill,
        PhosphorIcon::SunDuotone,
        PhosphorIcon::SunFill,
        PhosphorIcon::MoonStarsDuotone,
        PhosphorIcon::MoonStarsFill,
        PhosphorIcon::SlidersHorizontalDuotone,
        PhosphorIcon::SlidersHorizontalFill,
        PhosphorIcon::PlugsConnectedDuotone,
        PhosphorIcon::PlugsConnectedFill,
        PhosphorIcon::FoldersDuotone,
        PhosphorIcon::FoldersFill,
        PhosphorIcon::HeartDuotone,
    ];

    #[test]
    fn all_phosphor_fill_and_duotone_icons_parse_and_rasterize_cleanly() {
        for &icon in ALL_ICONS {
            let layers = parse_phosphor_svg(icon.svg_source());
            assert!(!layers.is_empty(), "icon {:?} produced 0 layers", icon);
            for l in &layers {
                let b = l.path.bounds();
                assert!(
                    b.left() >= -2.0 && b.top() >= -2.0 && b.right() <= 258.0 && b.bottom() <= 258.0,
                    "icon {:?} bounds out of 256x256 viewBox: {:?}",
                    icon,
                    b
                );
            }
            let px = rasterize_icon(icon, 24, [37, 99, 235, 255]);
            let non_zero_alpha = px.chunks_exact(4).filter(|p| p[3] > 10).count();
            assert!(
                non_zero_alpha >= 16,
                "icon {:?} rasterized almost empty ({non_zero_alpha} pixels)",
                icon
            );
        }

        // Verify a duotone icon preserves BOTH translucent (~20% alpha) and opaque pixels!
        let shield_px = rasterize_icon(PhosphorIcon::ShieldCheckDuotone, 32, [37, 99, 235, 255]);
        let has_duotone_tint = shield_px.chunks_exact(4).any(|p| (35..=65).contains(&p[3]));
        let has_opaque_stroke = shield_px.chunks_exact(4).any(|p| p[3] >= 240);
        assert!(has_duotone_tint, "ShieldCheckDuotone missing ~20% duotone tone layer");
        assert!(has_opaque_stroke, "ShieldCheckDuotone missing opaque foreground stroke");
    }
}
