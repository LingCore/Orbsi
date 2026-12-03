use std::f64::consts::PI;
use std::fs::{self, File};
use std::path::Path;

const REAL_CONTINENTS_GEO: &[&[(f64, f64)]] = &[
    // Europe
    &[(70.0,28.0),(65.0,42.0),(56.0,42.0),(47.0,40.0),(45.0,29.0),(41.0,28.0),(37.0,23.0),(40.0,18.0),(44.0,12.0),(43.0,4.0),(36.0,-5.0),(43.0,-9.0),(48.0,-5.0),(51.0,2.0),(55.0,8.0),(60.0,5.0),(68.0,15.0)],
    // Africa
    &[(36.0,-6.0),(37.0,10.0),(32.0,15.0),(31.0,32.0),(22.0,37.0),(12.0,44.0),(11.0,51.0),(2.0,45.0),(-10.0,40.0),(-24.0,35.0),(-34.0,25.0),(-34.0,18.0),(-20.0,13.0),(-6.0,12.0),(4.0,9.0),(5.0,-4.0),(14.0,-17.0),(28.0,-13.0)],
    // Madagascar
    &[(-13.0,49.0),(-18.0,49.0),(-25.0,46.0),(-22.0,44.0),(-16.0,45.0)],
    // Asia (Siberia, China, Korea, Indochina, India, Arabia)
    &[(66.0,42.0),(72.0,72.0),(74.0,105.0),(70.0,138.0),(65.0,168.0),(59.0,162.0),(53.0,140.0),(44.0,135.0),(39.0,128.0),(35.0,129.0),(38.0,121.0),(31.0,122.0),(22.0,114.0),(19.0,106.0),(10.0,106.0),(1.0,104.0),(10.0,99.0),(17.0,97.0),(22.0,90.0),(15.0,80.0),(8.0,77.0),(22.0,69.0),(25.0,62.0),(29.0,48.0),(22.0,59.0),(13.0,45.0),(28.0,35.0),(37.0,27.0),(41.0,29.0),(42.0,41.0),(52.0,42.0)],
    // Japan
    &[(44.0,145.0),(40.0,141.0),(35.0,140.0),(33.0,131.0),(36.0,136.0),(41.0,140.0)],
    // Taiwan
    &[(25.3,122.0),(21.9,121.0),(24.0,120.0)],
    // Philippines
    &[(18.5,122.5),(13.0,124.0),(7.0,126.0),(9.5,122.0),(15.5,120.0)],
    // Indonesia
    &[(5.0,96.0),(-5.0,105.0),(-7.5,114.0),(-8.5,106.0),(-1.0,100.0)],
    &[(6.5,118.0),(1.0,118.5),(-3.5,115.0),(-2.5,110.0),(3.5,112.0)],
    // Australia
    &[(-12.0,131.0),(-12.0,136.0),(-16.0,141.0),(-11.0,143.0),(-20.0,149.0),(-28.0,153.0),(-37.0,150.0),(-38.0,141.0),(-32.0,132.0),(-35.0,118.0),(-32.0,115.0),(-22.0,114.0),(-15.0,124.0)],
    // New Zealand
    &[(-36.0,175.0),(-41.0,176.0),(-46.0,168.0),(-42.0,171.0),(-37.0,174.0)],
];

fn build_continents_path(cx: f64, cy: f64, r: f64, center_lon: f64, tilt_deg: f64) -> String {
    let deg = PI / 180.0;
    let rot_y = -center_lon * deg;
    let tilt_x = tilt_deg * deg;
    let (cos_t, sin_t) = (tilt_x.cos(), tilt_x.sin());
    let mut out = String::new();

    for raw in REAL_CONTINENTS_GEO {
        let mut sub = Vec::new();
        for i in 0..raw.len() {
            let (la1, lo1) = raw[i];
            let (la2, lo2) = raw[(i + 1) % raw.len()];
            let steps = (((la2 - la1).hypot(lo2 - lo1) / 6.0).ceil() as usize).max(1);
            for s in 0..steps {
                let t = s as f64 / steps as f64;
                sub.push(((la1 + (la2 - la1) * t) * deg, (lo1 + (lo2 - lo1) * t) * deg));
            }
        }
        let mut any_front = false;
        let mut proj = Vec::with_capacity(sub.len());
        for (lat, lon) in sub {
            let (cl, sl) = (lat.cos(), lat.sin());
            let x0 = cl * (lon + rot_y).sin();
            let y0 = -sl;
            let z0 = cl * (lon + rot_y).cos();
            let y1 = y0 * cos_t - z0 * sin_t;
            let z1 = y0 * sin_t + z0 * cos_t;
            if z1 > 0.04 {
                any_front = true;
            }
            if z1 >= 0.0 {
                proj.push((cx + x0 * r, cy + y1 * r));
            } else {
                let len = x0.hypot(y1).max(1e-6);
                proj.push((cx + (x0 / len) * (r * 1.04), cy + (y1 / len) * (r * 1.04)));
            }
        }
        if !any_front {
            continue;
        }
        let n = proj.len();
        let mx0 = (proj[n - 1].0 + proj[0].0) * 0.5;
        let my0 = (proj[n - 1].1 + proj[0].1) * 0.5;
        out.push_str(&format!("M {mx0:.1} {my0:.1}"));
        for i in 0..n {
            let cur = proj[i];
            let nxt = proj[(i + 1) % n];
            let mx = (cur.0 + nxt.0) * 0.5;
            let my = (cur.1 + nxt.0 * 0.0 + nxt.1) * 0.5;
            out.push_str(&format!(" Q {:.1} {:.1} {:.1} {:.1}", cur.0, cur.1, mx, my));
        }
        out.push_str(" Z ");
    }
    out
}

fn orbit_pt(cx: f64, cy: f64, rx: f64, ry: f64, rot_deg: f64, ang_deg: f64) -> (f64, f64) {
    let a = ang_deg.to_radians();
    let r = rot_deg.to_radians();
    let (ex, ey) = (rx * a.cos(), ry * a.sin());
    (cx + ex * r.cos() - ey * r.sin(), cy + ex * r.sin() + ey * r.cos())
}

fn star_path(x: f64, y: f64, outer_r: f64, inner_r: f64) -> String {
    let mut s = String::new();
    for i in 0..8 {
        let r = if i % 2 == 0 { outer_r } else { inner_r };
        let a = i as f64 * PI / 4.0;
        let cmd = if i == 0 { "M" } else { "L" };
        s.push_str(&format!("{cmd} {:.1} {:.1} ", x + a.cos() * r, y + a.sin() * r));
    }
    s.push('Z');
    s
}

/// Full-bleed transparent borderless Orbsi globe (fills ~93% x 80% of 1024x1024 canvas
/// so taskbar & titlebar icons match standard Windows 11 visual weight and stay razor-sharp).
fn build_orbsi_svg() -> String {
    let cx = 492.0; // Optical center balanced with right-side 4-point star
    let cy = 514.0;
    let r = 408.0; // Diameter 816 / 1024 = 79.7% vertical presence!
    let rx = 458.0;
    let ry = 170.0;
    let rot = -24.0;

    let cont = build_continents_path(cx, cy, r, 96.0, 17.0);
    let (sx, sy) = orbit_pt(cx, cy, rx, ry, rot, 16.0);
    let (bx, by) = orbit_pt(cx, cy, rx, ry, rot, 164.0);
    let star_outer = star_path(sx, sy, 88.0, 29.0);
    let star_inner = star_path(sx, sy, 54.0, 17.0);
    let x_left = cx - rx;
    let x_right = cx + rx;

    format!(
        r##"<svg width="1024" height="1024" viewBox="0 0 1024 1024" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <radialGradient id="oc" cx="33%" cy="27%" r="72%">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="52%" stop-color="#0284C7"/>
      <stop offset="100%" stop-color="#0A2968"/>
    </radialGradient>
    <radialGradient id="sh" cx="30%" cy="24%" r="54%">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.30"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>
    </radialGradient>
    <clipPath id="clip"><circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}"/></clipPath>
  </defs>
  <g transform="rotate({rot:.1} {cx:.1} {cy:.1})">
    <path d="M {x_left:.1} {cy:.1} A {rx:.1} {ry:.1} 0 0 1 {x_right:.1} {cy:.1}" stroke="#0EA5E9" stroke-width="46" stroke-linecap="round"/>
  </g>
  <circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}" fill="url(#oc)"/>
  <g clip-path="url(#clip)">
    <path d="{cont}" fill="#34D399"/>
    <circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}" fill="url(#sh)"/>
  </g>
  <circle cx="{cx:.1}" cy="{cy:.1}" r="{r_rim:.1}" stroke="#7DD3FC" stroke-opacity="0.35" stroke-width="10"/>
  <g transform="rotate({rot:.1} {cx:.1} {cy:.1})">
    <path d="M {x_left:.1} {cy:.1} A {rx:.1} {ry:.1} 0 0 0 {x_right:.1} {cy:.1}" stroke="#38BDF8" stroke-width="46" stroke-linecap="round"/>
  </g>
  <path d="{star_outer}" fill="#0EA5E9"/>
  <path d="{star_inner}" fill="#FFFFFF"/>
  <circle cx="{bx:.1}" cy="{by:.1}" r="46" fill="#22C58B"/>
</svg>
"##,
        r_rim = r - 5.0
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

    let svg = build_orbsi_svg();
    fs::write(assets_dir.join("orbsi.svg"), svg.as_bytes()).expect("write orbsi.svg");

    let opts = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg.as_bytes(), &opts).expect("parse svg");

    // 1. Multi-resolution Windows .ico covering EVERY Windows 100%-250% DPI taskbar/titlebar size!
    let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
    for &sz in &[256u32, 128, 64, 48, 40, 32, 24, 20, 16] {
        let rgba = render_rgba(&tree, sz);
        let img = ico::IconImage::from_rgba_data(sz, sz, rgba);
        icon_dir.add_entry(ico::IconDirEntry::encode(&img).expect("encode ico entry"));
    }
    let mut ico_file = File::create(assets_dir.join("orbsi.ico")).expect("create orbsi.ico");
    icon_dir.write(&mut ico_file).expect("write orbsi.ico");

    // 2. Exact DPI-bucketed supersampled PNGs for crisp titlebar logo (zero >1.3x GPU downscale!)
    for &sz in &[24u32, 32, 40, 48, 64, 256] {
        let rgba = render_rgba(&tree, sz);
        write_png(&assets_dir.join(format!("orbsi-{sz}.png")), sz, &rgba);
    }

    // 3. System tray active & dormant 32px RGBA + preview PNG
    let rgba_32 = render_rgba(&tree, 32);
    write_png(&assets_dir.join("orbsi-tray-on.png"), 32, &rgba_32);
    let gray_32 = to_dormant_grayscale(&rgba_32);
    write_png(&assets_dir.join("orbsi-tray-off.png"), 32, &gray_32);
    fs::write(assets_dir.join("tray-on-32.rgba"), &rgba_32).expect("write tray-on");
    fs::write(assets_dir.join("tray-off-32.rgba"), &gray_32).expect("write tray-off");

    println!("Generated full-bleed supersampled Orbsi icons successfully!");
}
