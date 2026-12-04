use iced::alignment::Vertical;
use iced::border::Radius;
use iced::widget::{button, canvas, column, container, row, scrollable, text, text_input, Space};
use iced::{Background, Border, Color, Element, Length, Shadow};

use crate::assets::{FONT_REGULAR, FONT_SEMIBOLD};
use crate::globe::ToggleSwitchCanvas;
use crate::icons::{phosphor, PhosphorIcon};
use crate::theme::OrbsiPalette;

pub fn hairline<'a, M: 'a>(col: Color) -> Element<'a, M> {
    container(Space::new().width(Length::Fill).height(1.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(col)),
            ..Default::default()
        })
        .into()
}

pub fn vline<'a, M: 'a>(col: Color) -> Element<'a, M> {
    container(Space::new().width(1.0).height(Length::Fill))
        .style(move |_| container::Style {
            background: Some(Background::Color(col)),
            ..Default::default()
        })
        .into()
}

pub fn card_style(pal: OrbsiPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(pal.surface_card)),
        border: Border {
            width: 1.0,
            color: pal.border,
            radius: Radius::from(8.0),
        },
        ..Default::default()
    }
}

pub fn banner_box<'a, M: Clone + 'a>(
    is_err: bool,
    msg: &'a str,
    pal: OrbsiPalette,
    effective_scale: f32,
    on_dismiss: Option<M>,
) -> Element<'a, M> {
    let fg = if is_err { pal.danger } else { pal.success };
    let lead_icon = if is_err {
        PhosphorIcon::WarningCircleFill
    } else {
        PhosphorIcon::CheckCircleFill
    };
    let mut content = row![
        phosphor(lead_icon, 14.0, effective_scale, fg),
        text(msg)
            .font(FONT_REGULAR)
            .size(12)
            .color(fg)
            .wrapping(text::Wrapping::WordOrGlyph)
            .width(Length::Fill),
    ]
    .spacing(6)
    .align_y(Vertical::Center);

    if let Some(dismiss_msg) = on_dismiss {
        let close_btn = button(
            container(phosphor(PhosphorIcon::XRegular, 12.0, effective_scale, fg))
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(iced::alignment::Horizontal::Center)
                .align_y(Vertical::Center),
        )
        .width(18)
        .height(18)
        .padding(0)
        .style(move |_, status| {
            let bg = match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Some(Background::Color(Color { a: 0.14, ..fg }))
                }
                _ => None,
            };
            button::Style {
                background: bg,
                text_color: fg,
                border: Border {
                    radius: Radius::from(4.0),
                    ..Default::default()
                },
                shadow: Shadow::default(),
                snap: true,
            }
        })
        .on_press(dismiss_msg);
        content = content.push(close_btn);
    }

    container(content)
        .padding([5, 9])
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(if is_err {
                pal.danger_soft
            } else {
                pal.success_soft
            })),
            border: Border {
                radius: Radius::from(6.0),
                ..Default::default()
            },
            ..Default::default()
        })
        .into()
}

pub fn toggle_card<'a, M: Clone + 'a>(
    icon: PhosphorIcon,
    title: &'a str,
    subtitle: &'a str,
    on: bool,
    anim_t: f32,
    pal: OrbsiPalette,
    effective_scale: f32,
    msg: M,
) -> Element<'a, M> {
    let icon_col = if on { pal.accent } else { pal.text_secondary };
    let switch_pill = canvas(ToggleSwitchCanvas {
        progress: anim_t,
        off_bg: pal.toggle_off_bg,
        on_bg: pal.accent,
        is_dark: pal.is_dark,
    })
    .width(36)
    .height(20);

    button(
        row![
            column![
                row![
                    phosphor(icon, 16.0, effective_scale, icon_col),
                    text(title)
                        .font(FONT_SEMIBOLD)
                        .size(14)
                        .color(pal.text_primary),
                ]
                .spacing(6)
                .align_y(Vertical::Center),
                text(subtitle)
                    .font(FONT_REGULAR)
                    .size(12)
                    .color(pal.text_muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(1)
            .width(Length::Fill),
            switch_pill,
        ]
        .spacing(10)
        .align_y(Vertical::Center),
    )
    .padding([5, 10])
    .width(Length::Fill)
    .style(move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => pal.surface_hover,
            _ => pal.surface_card,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: pal.text_primary,
            border: Border {
                width: 1.0,
                color: pal.border,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    })
    .on_press(msg)
    .into()
}

pub fn flat_icon_btn_style(
    pal: OrbsiPalette,
    status: button::Status,
    danger_hover: bool,
) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if danger_hover {
                (Some(Background::Color(pal.danger_soft)), pal.danger)
            } else {
                (Some(Background::Color(pal.surface_hover)), pal.text_primary)
            }
        }
        button::Status::Disabled => (None, pal.text_muted),
        button::Status::Active => (None, pal.text_secondary),
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(5.0),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn seg_btn_style(pal: OrbsiPalette, active: bool, status: button::Status) -> button::Style {
    let (bg, fg) = if active {
        (
            Some(Background::Color(pal.seg_active_bg)),
            pal.seg_active_text,
        )
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => (None, pal.text_primary),
            button::Status::Disabled => (None, pal.text_muted),
            button::Status::Active => (None, pal.text_secondary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(4.0),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Transparent-active button style paired with `ModeSliderCanvas` (which glides the active pill underneath).
pub fn mode_slider_btn_style(
    pal: OrbsiPalette,
    active: bool,
    status: button::Status,
) -> button::Style {
    let (bg, fg) = if active {
        (None, pal.seg_active_text)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => (
                Some(Background::Color(Color {
                    a: if pal.is_dark { 0.08 } else { 0.06 },
                    ..pal.text_primary
                })),
                pal.text_primary,
            ),
            button::Status::Disabled => (None, pal.text_muted),
            button::Status::Active => (None, pal.text_secondary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(4.5),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn small_outline_btn_style(
    pal: OrbsiPalette,
    status: button::Status,
    highlighted: bool,
) -> button::Style {
    let (bg, border_col, fg) = match status {
        button::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        button::Status::Hovered | button::Status::Pressed => {
            (pal.surface_hover, pal.accent, pal.text_primary)
        }
        button::Status::Active => {
            if highlighted {
                (pal.row_selected_bg, pal.accent, pal.accent)
            } else {
                (pal.surface_card, pal.border, pal.text_secondary)
            }
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            width: 1.0,
            color: border_col,
            radius: Radius::from(4.5),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn primary_btn_style(pal: OrbsiPalette, status: button::Status) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Disabled => (
            Color {
                a: 0.45,
                ..pal.accent
            },
            Color {
                a: 0.85,
                ..Color::WHITE
            },
        ),
        button::Status::Hovered | button::Status::Pressed => (pal.accent_hover, Color::WHITE),
        button::Status::Active => (pal.accent, Color::WHITE),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            radius: Radius::from(6.0),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn secondary_btn_style(pal: OrbsiPalette, status: button::Status) -> button::Style {
    let (bg, bcol, fg) = match status {
        button::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        button::Status::Hovered | button::Status::Pressed => {
            (pal.surface_hover, pal.accent, pal.text_primary)
        }
        button::Status::Active => (pal.window_bg, pal.border, pal.text_primary),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            width: 1.0,
            color: bcol,
            radius: Radius::from(6.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn node_row_style(pal: OrbsiPalette, active: bool, status: button::Status) -> button::Style {
    let bg = if active {
        pal.row_selected_bg
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => pal.surface_hover,
            _ => pal.window_bg,
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: pal.text_primary,
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn tokline_segment_style(
    pal: OrbsiPalette,
    radius: Radius,
    active: bool,
    enabled: bool,
    status: button::Status,
) -> button::Style {
    let (bg, fg) = if !enabled {
        (
            None,
            Color {
                a: if pal.is_dark { 0.36 } else { 0.42 },
                ..pal.text_muted
            },
        )
    } else if active {
        (
            Some(Background::Color(Color {
                a: if pal.is_dark { 0.18 } else { 0.12 },
                ..pal.accent
            })),
            pal.accent,
        )
    } else {
        match status {
            button::Status::Pressed => (
                Some(Background::Color(Color {
                    a: if pal.is_dark { 0.22 } else { 0.15 },
                    ..pal.accent
                })),
                pal.text_primary,
            ),
            button::Status::Hovered => (
                Some(Background::Color(Color {
                    a: if pal.is_dark { 0.12 } else { 0.08 },
                    ..pal.accent
                })),
                pal.text_primary,
            ),
            _ => (None, pal.text_primary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            width: 0.0,
            color: Color::TRANSPARENT,
            radius,
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn custom_input_style(pal: OrbsiPalette, status: text_input::Status) -> text_input::Style {
    let (bg, border_col, value_col) = match status {
        text_input::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        text_input::Status::Focused { .. } => (pal.input_bg, pal.accent, pal.text_primary),
        text_input::Status::Hovered => (pal.input_bg, pal.text_muted, pal.text_primary),
        text_input::Status::Active => (pal.input_bg, pal.border, pal.text_primary),
    };
    text_input::Style {
        background: Background::Color(bg),
        border: Border {
            width: 1.0,
            color: border_col,
            radius: Radius::from(6.0),
        },
        icon: pal.text_muted,
        placeholder: pal.text_muted,
        value: value_col,
        selection: pal.accent_soft,
    }
}

pub fn thin_v_scroll() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(4)
            .scroller_width(4)
            .margin(1),
    )
}

pub fn thin_scrollbar_style(pal: OrbsiPalette) -> scrollable::Style {
    let rail = scrollable::Rail {
        background: None,
        border: Border::default(),
        scroller: scrollable::Scroller {
            background: Background::Color(Color {
                a: 0.35,
                ..pal.text_muted
            }),
            border: Border {
                radius: Radius::from(99.0),
                ..Default::default()
            },
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(pal.surface_card),
            border: Border {
                width: 1.0,
                color: pal.border,
                radius: Radius::from(99.0),
            },
            shadow: Shadow::default(),
            icon: pal.text_secondary,
        },
    }
}

pub fn infer_name_from_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    "远程订阅".to_string()
}

pub fn format_speed(bps: u64) -> String {
    let (num, unit) = format_speed_parts(bps);
    format!("{num} {unit}")
}

/// Splits throughput into a compact figure (`<= 4` chars, e.g. `"0"`, `"17"`, `"12.4"`, `"512"`)
/// and unit (`"B/s"`, `"KB/s"`, `"MB/s"`, `"GB/s"`) for two-tone typography in the compact mini bar.
pub fn format_speed_parts(bps: u64) -> (String, &'static str) {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bps < KB {
        (bps.to_string(), "B/s")
    } else if bps < 100 * KB {
        let kb = bps as f64 / KB as f64;
        if kb < 10.0 {
            (format!("{kb:.1}"), "KB/s")
        } else {
            (format!("{}", kb.round() as u64), "KB/s")
        }
    } else if bps < MB {
        (format!("{}", bps / KB), "KB/s")
    } else if bps < 100 * MB {
        (format!("{:.1}", bps as f64 / MB as f64), "MB/s")
    } else if bps < GB {
        (format!("{}", bps / MB), "MB/s")
    } else {
        (format!("{:.1}", bps as f64 / GB as f64), "GB/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Visual-width truncation calibrated for proportional `Microsoft YaHei UI` (in tenths of a
/// lowercase ASCII width so wide uppercase letters like `W`/`M`/`S` never overflow narrow slots).
/// `max_units` keeps the familiar half-CJK scale (e.g. `20` ≈ 10 CJK, ~15 uppercase, ~20 lowercase).
pub fn truncate_visual(s: &str, max_units: usize) -> String {
    let limit = max_units * 10;
    let total: usize = s.chars().map(char_visual_tenths).sum();
    if total <= limit {
        return s.to_string();
    }
    let budget = limit.saturating_sub(14);
    let mut used = 0usize;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let w = char_visual_tenths(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn char_visual_tenths(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_ascii_uppercase() {
        13
    } else if matches!(ch, ' ' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | 'i' | 'l' | 'I' | '·' | '•')
    {
        6
    } else if ch.is_ascii() || matches!(ch, '—' | '–' | '…') {
        10
    } else if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
    {
        20
    } else {
        10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_visual_respects_cjk_and_ascii_widths() {
        assert_eq!(truncate_visual("Singapore 01", 22), "Singapore 01");
        assert_eq!(truncate_visual("US · Silicon Valley 01", 22), "US · Silicon Valley 01");
        assert_eq!(truncate_visual("日本 · 东京高速节点 01", 22), "日本 · 东京高速节点 01");
        let upper = truncate_visual("US-SILICON-VALLEY-PREMIUM-GIA-02", 20);
        assert!(upper.ends_with('…'));
        assert!(upper.chars().map(char_visual_tenths).sum::<usize>() <= 200);
        let clipped = truncate_visual("超长中文节点名称测试一下会不会越界", 16);
        assert!(clipped.ends_with('…'));
        assert!(clipped.chars().map(char_visual_tenths).sum::<usize>() <= 160);
    }
}
