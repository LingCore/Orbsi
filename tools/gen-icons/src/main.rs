use std::fs::{self, File};
use std::path::Path;

/// Orbsi「日冕」图标：日全食 —— 纯黑月面遮住光源，只留一圈日冕与右上角的钻石环柔光。
///
/// `small = true` 生成 ≤32px 用的简化版：去掉星点，把日食整体放大并加一道清晰的亮环，
/// 保证任务栏 / 托盘尺寸下仍能看清「黑盘 + 光环 + 亮点」。
fn build_orbsi_svg(small: bool) -> String {
    let stars = if small {
        ""
    } else {
        r##"<g fill="#fff"><circle cx="70" cy="96" r="1.6" opacity="0.7"/><circle cx="118" cy="410" r="1.2" opacity="0.5"/><circle cx="432" cy="398" r="1.5" opacity="0.6"/><circle cx="452" cy="300" r="1" opacity="0.45"/><circle cx="92" cy="236" r="1" opacity="0.4"/><circle cx="196" cy="60" r="1.2" opacity="0.5"/><circle cx="398" cy="470" r="1" opacity="0.4"/><circle cx="60" cy="330" r="1.3" opacity="0.5"/></g>"##
    };
    let (zoom, crisp_ring) = if small {
        (
            r#"<g transform="translate(256 256) scale(1.26) translate(-256 -256)">"#,
            r##"<circle cx="254" cy="258" r="128" fill="none" stroke="#fff" stroke-width="13"/>"##,
        )
    } else {
        ("<g>", "")
    };
    let core = if small {
        r##"<circle cx="346" cy="175" r="30" fill="#fff"/>"##
    } else {
        ""
    };

    format!(
        r##"<svg width="1024" height="1024" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <clipPath id="sq"><rect width="512" height="512" rx="120"/></clipPath>
    <filter id="b1" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="1.2"/></filter>
    <filter id="b3" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3"/></filter>
    <filter id="b10" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="10"/></filter>
    <filter id="b18" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="18"/></filter>
    <radialGradient id="hBg" cx="50%" cy="50%" r="72%"><stop offset="0" stop-color="#0a1030"/><stop offset=".62" stop-color="#03040b"/><stop offset="1" stop-color="#000"/></radialGradient>
    <radialGradient id="hDisc" cx="38%" cy="40%" r="70%"><stop offset="0" stop-color="#0e1118"/><stop offset="1" stop-color="#010102"/></radialGradient>
    <radialGradient id="hHalo" gradientUnits="userSpaceOnUse" cx="254" cy="258" r="256"><stop offset=".45" stop-color="#6f95ff" stop-opacity=".5"/><stop offset=".62" stop-color="#3f63d8" stop-opacity=".26"/><stop offset=".82" stop-color="#2440a8" stop-opacity=".09"/><stop offset="1" stop-color="#1b2f86" stop-opacity="0"/></radialGradient>
    <radialGradient id="hWarm"><stop offset="0" stop-color="#bcd0ff" stop-opacity=".34"/><stop offset=".5" stop-color="#7f9eff" stop-opacity=".1"/><stop offset="1" stop-color="#7f9eff" stop-opacity="0"/></radialGradient>
    <radialGradient id="hInner" gradientUnits="userSpaceOnUse" cx="254" cy="258" r="150"><stop offset=".8" stop-color="#fff" stop-opacity=".85"/><stop offset=".9" stop-color="#e6edff" stop-opacity=".32"/><stop offset="1" stop-color="#cfdcff" stop-opacity="0"/></radialGradient>
    <radialGradient id="hBloom"><stop offset="0" stop-color="#fff" stop-opacity=".95"/><stop offset=".18" stop-color="#f4f7ff" stop-opacity=".6"/><stop offset=".5" stop-color="#bcd0ff" stop-opacity=".16"/><stop offset="1" stop-color="#bcd0ff" stop-opacity="0"/></radialGradient>
    <radialGradient id="hRay" gradientUnits="userSpaceOnUse" cx="0" cy="0" r="120"><stop offset="0" stop-color="#fff"/><stop offset=".35" stop-color="#fff" stop-opacity=".75"/><stop offset="1" stop-color="#cfdcff" stop-opacity="0"/></radialGradient>
  </defs>
  <rect width="512" height="512" rx="120" fill="url(#hBg)"/>
  <g clip-path="url(#sq)">
    {stars}
    {zoom}
    <circle cx="254" cy="258" r="256" fill="url(#hHalo)"/>
    <circle cx="318" cy="200" r="210" fill="url(#hWarm)"/>
    <ellipse cx="256" cy="256" rx="250" ry="50" transform="rotate(-33 256 256)" fill="#cfe0ff" opacity=".30" filter="url(#b18)"/>
    <ellipse cx="256" cy="256" rx="216" ry="38" transform="rotate(52 256 256)" fill="#cfe0ff" opacity=".17" filter="url(#b18)"/>
    <ellipse cx="256" cy="256" rx="196" ry="30" transform="rotate(8 256 256)" fill="#e8eeff" opacity=".14" filter="url(#b18)"/>
    <circle cx="256" cy="256" r="142" fill="#fff" opacity=".4" filter="url(#b18)"/>
    <circle cx="254" cy="258" r="150" fill="url(#hInner)"/>
    <circle cx="257" cy="255" r="127" fill="#fff6e2" filter="url(#b3)"/>
    {crisp_ring}
    <circle cx="346" cy="175" r="58" fill="#dfe8ff" opacity=".55" filter="url(#b18)"/>
    <circle cx="255.2" cy="257" r="123" fill="#fff" filter="url(#b1)"/>
    <circle cx="252" cy="260" r="123" fill="url(#hDisc)"/>
    <circle cx="346" cy="175" r="74" fill="url(#hBloom)"/>
    <g transform="translate(346 175) rotate(-14)" fill="url(#hRay)" filter="url(#b3)" opacity=".7">
      <ellipse cx="22" cy="0" rx="104" ry="5"/>
      <ellipse cx="0" cy="-20" rx="5" ry="92"/>
    </g>
    <circle cx="346" cy="175" r="34" fill="#fff" opacity=".75" filter="url(#b10)"/>
    <circle cx="346" cy="175" r="15" fill="#fff" filter="url(#b3)"/>
    {core}
    </g>
  </g>
</svg>
"##
    )
}

fn render_rgba(tree: &resvg::usvg::Tree, size: u32) -> Vec<u8> {
    // 2x supersampling + box average for razor-sharp small icon anti-aliasing!
    let ss = if size <= 64 { 2 } else { 1 };
    let render_sz = size * ss;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(render_sz, render_sz).expect("pixmap");
    let scale = render_sz as f32 / tree.size().width();
    let transform = resvg::tiny_skia::Transform::from_scale(scale, scale);
    resvg::render(tree, transform, &mut pixmap.as_mut());

    let mut out = vec![0u8; (size * size * 4) as usize];
    if ss == 1 {
        for (dst, src) in out.chunks_exact_mut(4).zip(pixmap.data().chunks_exact(4)) {
            unpremultiply(dst, src[0] as f32, src[1] as f32, src[2] as f32, src[3] as f32);
        }
    } else {
        let data = pixmap.data();
        let stride = (render_sz * 4) as usize;
        for y in 0..size as usize {
            for x in 0..size as usize {
                let mut pr = 0.0_f32;
                let mut pg = 0.0_f32;
                let mut pb = 0.0_f32;
                let mut pa = 0.0_f32;
                for dy in 0..2 {
                    for dx in 0..2 {
                        let idx = (y * 2 + dy) * stride + (x * 2 + dx) * 4;
                        pr += data[idx] as f32;
                        pg += data[idx + 1] as f32;
                        pb += data[idx + 2] as f32;
                        pa += data[idx + 3] as f32;
                    }
                }
                let dst = &mut out[(y * size as usize + x) * 4..(y * size as usize + x + 1) * 4];
                unpremultiply(dst, pr * 0.25, pg * 0.25, pb * 0.25, pa * 0.25);
            }
        }
    }
    out
}

fn unpremultiply(dst: &mut [u8], pr: f32, pg: f32, pb: f32, pa: f32) {
    let a = pa.round().clamp(0.0, 255.0) as u8;
    if a == 0 {
        dst.copy_from_slice(&[0, 0, 0, 0]);
    } else {
        let af = pa / 255.0;
        dst[0] = (pr / af).round().clamp(0.0, 255.0) as u8;
        dst[1] = (pg / af).round().clamp(0.0, 255.0) as u8;
        dst[2] = (pb / af).round().clamp(0.0, 255.0) as u8;
        dst[3] = a;
    }
}

fn to_dormant_grayscale(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        let luma = (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32) as u8;
        let r = ((luma as f32) * 0.92).min(255.0) as u8;
        let g = ((luma as f32) * 0.96).min(255.0) as u8;
        let b = ((luma as f32) * 1.04).min(255.0) as u8;
        let a = ((px[3] as f32) * 0.72).round() as u8;
        out.extend_from_slice(&[r, g, b, a]);
    }
    out
}

fn write_png(path: &Path, size: u32, straight_rgba: &[u8]) {
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size).expect("pixmap");
    for (dst, src) in pixmap.data_mut().chunks_exact_mut(4).zip(straight_rgba.chunks_exact(4)) {
        let af = src[3] as f32 / 255.0;
        dst[0] = (src[0] as f32 * af).round() as u8;
        dst[1] = (src[1] as f32 * af).round() as u8;
        dst[2] = (src[2] as f32 * af).round() as u8;
        dst[3] = src[3];
    }
    pixmap.save_png(path).expect("save png");
}

fn main() {
    let assets_dir = Path::new(r"D:\orbsi\assets");
    fs::create_dir_all(assets_dir).expect("mkdir assets");

    let svg = build_orbsi_svg(false);
    fs::write(assets_dir.join("orbsi.svg"), svg.as_bytes()).expect("write orbsi.svg");

    let opts = resvg::usvg::Options::default();
    let tree_full = resvg::usvg::Tree::from_data(svg.as_bytes(), &opts).expect("parse svg");
    let tree_small = resvg::usvg::Tree::from_data(build_orbsi_svg(true).as_bytes(), &opts).expect("parse small svg");
    // ≤32px 用简化放大版，其余用完整版。
    let pick = |sz: u32| if sz <= 32 { &tree_small } else { &tree_full };

    // 1. Multi-resolution Windows .ico covering EVERY Windows 100%-250% DPI taskbar/titlebar size!
    let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
    for &sz in &[256u32, 128, 64, 48, 40, 32, 24, 20, 16] {
        let rgba = render_rgba(pick(sz), sz);
        let img = ico::IconImage::from_rgba_data(sz, sz, rgba);
        icon_dir.add_entry(ico::IconDirEntry::encode(&img).expect("encode ico entry"));
    }
    let mut ico_file = File::create(assets_dir.join("orbsi.ico")).expect("create orbsi.ico");
    icon_dir.write(&mut ico_file).expect("write orbsi.ico");

    // 2. Exact DPI-bucketed supersampled PNGs for crisp titlebar logo (zero >1.3x GPU downscale!)
    for &sz in &[24u32, 32, 40, 48, 64, 256] {
        let rgba = render_rgba(pick(sz), sz);
        write_png(&assets_dir.join(format!("orbsi-{sz}.png")), sz, &rgba);
    }

    // 3. System tray active & dormant 32px RGBA + preview PNG
    let rgba_32 = render_rgba(pick(32), 32);
    write_png(&assets_dir.join("orbsi-tray-on.png"), 32, &rgba_32);
    let gray_32 = to_dormant_grayscale(&rgba_32);
    write_png(&assets_dir.join("orbsi-tray-off.png"), 32, &gray_32);
    fs::write(assets_dir.join("tray-on-32.rgba"), &rgba_32).expect("write tray-on");
    fs::write(assets_dir.join("tray-off-32.rgba"), &gray_32).expect("write tray-off");

    println!("Generated Orbsi corona icons successfully!");
}
