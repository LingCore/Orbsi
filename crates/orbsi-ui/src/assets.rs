use iced::font::{self, Family, Weight};
use iced::widget::image;
use iced::Font;
use std::path::PathBuf;

const SARASA_FONT_FILES: &[&str] = &["SarasaUiSC-Regular.ttf", "SarasaUiSC-SemiBold.ttf"];

/// Locates `assets/fonts` alongside the executable (installed/portable layout) or in the
/// workspace root (`target/release/orbsi.exe` -> `../../assets/fonts`).
fn locate_font_dir() -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("assets").join("fonts"));
            candidates.push(dir.join("fonts"));
            if let Some(root) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(root.join("assets").join("fonts"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("assets").join("fonts"));
    }

    for dir in &candidates {
        if SARASA_FONT_FILES.iter().all(|f| dir.join(f).is_file()) {
            return Ok(dir.clone());
        }
    }

    Err(format!(
        "未找到更纱黑体字库（{}），请确认 assets/fonts 目录完整。",
        SARASA_FONT_FILES.join("、")
    ))
}

/// Registers Sarasa UI SC Regular (400) and SemiBold (600) directly into `cosmic-text` via
/// OS read-only `mmap` (`fontdb::Database::load_font_file`), avoiding `iced`'s `bytes.into_owned()`
/// 45.8 MiB heap duplication and keeping `orbsi.exe` lightweight.
pub fn register_sarasa_fonts() -> Result<(), String> {
    let dir = locate_font_dir()?;
    let fs_lock = iced::advanced::graphics::text::font_system();
    let mut fs = fs_lock
        .write()
        .map_err(|_| "初始化字体系统失败：写锁不可用".to_string())?;
    let db = fs.raw().db_mut();
    for file in SARASA_FONT_FILES {
        let path = dir.join(file);
        db.load_font_file(&path)
            .map_err(|e| format!("加载字体文件 {} 失败: {e}", path.display()))?;
    }
    Ok(())
}

/// Default body font (weight 400). Sarasa UI SC has full TrueType hinting and natively tabular 0-9 figures.
pub const FONT_REGULAR: Font = Font {
    family: Family::Name("Sarasa UI SC"),
    weight: Weight::Normal,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};

/// Emphasis & heading font (weight 600).
pub const FONT_SEMIBOLD: Font = Font {
    family: Family::Name("Sarasa UI SC"),
    weight: Weight::Semibold,
    stretch: font::Stretch::Normal,
    style: font::Style::Normal,
};

/// DPI-bucketed 2x-supersampled titlebar PNGs (eliminates GPU mipmap-less downscale blur!).
const ORBSI_24_PNG: &[u8] = include_bytes!("../../../assets/orbsi-24.png");
const ORBSI_32_PNG: &[u8] = include_bytes!("../../../assets/orbsi-32.png");
const ORBSI_40_PNG: &[u8] = include_bytes!("../../../assets/orbsi-40.png");
const ORBSI_48_PNG: &[u8] = include_bytes!("../../../assets/orbsi-48.png");
const ORBSI_64_PNG: &[u8] = include_bytes!("../../../assets/orbsi-64.png");

/// Picks the exact supersampled raster PNG closest to the rendered physical pixel size
/// so GPU bilinear sampling stays near 1:1 (razor-sharp titlebar logo across 100%-250% DPI).
pub fn logo_handle_for_physical_px(phys_px: u32) -> image::Handle {
    let bytes = if phys_px <= 25 {
        ORBSI_24_PNG
    } else if phys_px <= 33 {
        ORBSI_32_PNG
    } else if phys_px <= 42 {
        ORBSI_40_PNG
    } else if phys_px <= 54 {
        ORBSI_48_PNG
    } else {
        ORBSI_64_PNG
    };
    image::Handle::from_bytes(bytes)
}

const GLEANING_AVATAR_PNG: &[u8] = include_bytes!("../../../assets/gleaning/avatar.png");
const GLEANING_WINSHUN_PNG: &[u8] = include_bytes!("../../../assets/gleaning/winshun.png");
const GLEANING_MACSHUN_PNG: &[u8] = include_bytes!("../../../assets/gleaning/macshun.png");

pub fn gleaning_avatar_handle() -> image::Handle {
    image::Handle::from_bytes(GLEANING_AVATAR_PNG)
}

pub fn gleaning_winshun_handle() -> image::Handle {
    image::Handle::from_bytes(GLEANING_WINSHUN_PNG)
}

pub fn gleaning_macshun_handle() -> image::Handle {
    image::Handle::from_bytes(GLEANING_MACSHUN_PNG)
}
