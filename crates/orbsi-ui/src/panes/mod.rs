mod about;
#[cfg(target_os = "android")]
mod app_proxy;
mod diagnostics;
mod nodes;
mod settings;
mod subscriptions;

pub use about::about;
#[cfg(target_os = "android")]
pub use app_proxy::app_proxy;
pub use diagnostics::diagnostics;
pub use nodes::nodes;
pub use settings::settings;
pub use subscriptions::subscriptions;

use crate::{
    app::{ActivePane, BannerKind, Message},
    controls::Style,
    desktop::Ui,
    globe::ToggleSwitchCanvas,
    icons::PhosphorIcon as I,
    theme::OrbsiPalette,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::{AppSettings, DelayError};

#[inline]
fn hash_key(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn delay_color(ms: Option<u32>, p: OrbsiPalette) -> Rgba {
    match ms {
        Some(0..=300) => p.success,
        Some(301..=600) => p.warning,
        Some(_) => p.delay_slow,
        None => p.text_muted,
    }
}

pub fn delay_result_color(ms: Option<u32>, err: Option<DelayError>, p: OrbsiPalette) -> Rgba {
    match (ms, err) {
        (Some(_), _) => delay_color(ms, p),
        (None, Some(DelayError::TimedOut)) => p.warning,
        (None, Some(DelayError::Failed)) => p.danger,
        (None, None) => p.text_muted,
    }
}
fn heading(s: Style, icon: I, label: &str) -> View {
    s.row(6.)
        .child(s.image(icon, 15., s.pal.accent))
        .child(s.text(label, 13., s.pal.text_primary, true))
}
fn header(s: Style, title: &str) -> View {
    sub_header(s, title, "返回节点", ActivePane::Nodes)
}

fn sub_header(s: Style, title: &str, back_label: &str, back_pane: ActivePane) -> View {
    let p = s.pal;
    view()
        .relative()
        .h(s.p(34.))
        .flex_none()
        .items_center()
        .justify_center()
        .border_b(s.hairline())
        .border_b_color(p.border_subtle)
        .child(s.text(title, 13.5, p.text_primary, true))
        .child(
            view()
                .absolute()
                .left(s.p(10.))
                .h_full()
                .justify_center()
                .child(
                    button()
                        .accessibility_label(back_label.to_owned())
                        .h(s.p(24.))
                        .px(s.p(6.))
                        .rounded(s.p(5.))
                        .items_center()
                        .flex_row()
                        .gap(s.p(4.))
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(Ui::get().action(Message::Navigate(back_pane)))
                        .child(s.image(I::ArrowLeftDuotone, 13., p.accent))
                        .child(s.text(back_label, 11.5, p.accent, true)),
                ),
        )
}
fn banner(s: Style, nodes: bool) -> AnyElement {
    let read = move |a: &crate::app::OrbsiApp| {
        a.banner_msg
            .clone()
            .map(|(kind, txt)| (kind, txt, true, false, a.banner_action))
            .or_else(|| {
                if nodes {
                    a.active_node_probe_banner()
                        .map(|txt| (BannerKind::Error, txt, false, true, None))
                } else {
                    None
                }
            })
    };
    let msg = if nodes {
        Ui::get().observe_delays(read)
    } else {
        Ui::get().observe(read)
    };
    dynamic(move || {
        msg.get().map(|(kind, txt, dismiss, is_probe_err, extra_action)| {
            let p = s.pal;
            let (fg, bg, icon) = match kind {
                BannerKind::Error => (p.danger, p.danger_soft, I::WarningCircleFill),
                BannerKind::Success => (p.success, p.success_soft, I::CheckCircleFill),
                BannerKind::Info => (p.accent, p.accent_soft, I::ArrowsClockwiseDuotone),
            };
            let item = s
                .row(6.)
                .px(s.p(9.))
                .py(s.p(5.))
                .bg(bg)
                .rounded(s.p(6.))
                .child(s.image(icon, 14., fg))
                .child(s.text(txt, 12., fg, false).flex_1())
                .child(extra_action.map(|action| {
                    chip(s, action.label_zh(), None, action.into_message(), true, true)
                }))
                .child(is_probe_err.then(|| {
                    chip(
                        s,
                        "切最快",
                        Some(I::LightningFill),
                        Message::SelectFastestNode,
                        true,
                        true,
                    )
                }))
                .child(dismiss.then(|| {
                    button()
                        .accessibility_label("关闭提示")
                        .on_press(Ui::get().action(Message::DismissBanner))
                        .child(s.image(I::XRegular, 12., fg))
                }));
            #[cfg(not(target_os = "android"))]
            let item = item.child((nodes && is_probe_err).then(|| export_button(s)));
            if nodes {
                view().px(s.p(12.)).py(s.p(3.)).child(item)
            } else {
                view().px(s.p(14.)).pt(s.p(6.)).child(item)
            }
        })
    })
}
fn chip(
    s: Style,
    label: &str,
    icon: Option<I>,
    msg: Message,
    active: bool,
    enabled: bool,
) -> AnyElement {
    let p = s.pal;
    let ink = if !enabled {
        p.text_muted
    } else if active {
        p.accent
    } else {
        p.text_secondary
    };
    button()
        .accessibility_label(label.to_owned())
        .disabled(!enabled)
        .h(s.p(23.))
        .px(s.p(8.))
        .rounded(s.p(6.))
        .border(s.hairline())
        .border_color(if active { p.accent } else { p.border })
        .bg(if active {
            p.row_selected_bg
        } else {
            p.surface_card
        })
        .hover(move |v| v.bg(p.surface_hover))
        .flex_row()
        .gap(s.p(4.))
        .items_center()
        .justify_center()
        .on_press(Ui::get().action(msg))
        .child(icon.map(|i| {
            s.image(
                i,
                11.5,
                if matches!(i, I::LightningFill) && enabled {
                    p.warning
                } else if matches!(i, I::TrashDuotone) {
                    p.danger
                } else {
                    ink
                },
            )
        }))
        .child(s.text(
            label,
            11.5,
            ink,
            active || label == "测速" || label == "取消",
        ))
        .into_element()
}

fn toggle(
    s: Style,
    title: &'static str,
    subtitle: &'static str,
    icons: (I, I),
    read: fn(&AppSettings) -> bool,
    msg: Message,
) -> AnyElement {
    let state = Ui::get().observe(move |a| read(&a.settings));
    let p = s.pal;
    let progress = signal(if state.get_untracked() { 1f32 } else { 0. });
    let anim_gen = signal(0u64);
    effect(move || {
        let to = if state.get() { 1f32 } else { 0. };
        let epoch = anim_gen.get_untracked().wrapping_add(1);
        anim_gen.set(epoch);
        if progress.get_untracked() != to {
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
                    if anim_gen.get_untracked() != epoch {
                        break;
                    }
                    let x = progress.get_untracked();
                    if (to - x).abs() < 0.005 {
                        progress.set(to);
                        break;
                    }
                    progress.set(x + (to - x) * 0.35);
                }
            });
        }
    });
    s.card()
        .role(AccessibilityRole::Switch)
        .label(title)
        .accessibility_state(move || nsh_core::AccessibilityState {
            checked: Some(if state.get() {
                nsh_core::Checked::True
            } else {
                nsh_core::Checked::False
            }),
            ..Default::default()
        })
        .flex_row()
        .items_center()
        .gap(s.p(12.))
        .px(s.p(12.))
        .py(s.p(8.))
        .on_press(Ui::get().action(msg))
        .hover(move |v| v.bg(p.surface_hover))
        .child(
            view()
                .flex_1()
                .gap(s.p(3.))
                .child(dynamic(move || {
                    s.row(6.)
                        .child(s.image(
                            if state.get() { icons.1 } else { icons.0 },
                            15.,
                            if state.get() {
                                p.accent
                            } else {
                                p.text_secondary
                            },
                        ))
                        .child(s.text(title, 13., p.text_primary, true))
                }))
                .child(s.text(subtitle, 11.5, p.text_muted, false)),
        )
        .child(
            canvas(move || {
                ToggleSwitchCanvas {
                    progress: progress.get(),
                    off_bg: p.toggle_off_bg,
                    on_bg: p.accent,
                    is_dark: p.is_dark,
                }
                .paint(36., 20., s.scale)
            })
            .w(s.p(36.))
            .h(s.p(20.)),
        )
        .into_element()
}
fn setting_title(s: Style, icon: I, title: &str, sub: &str) -> View {
    view()
        .flex_1()
        .gap(s.p(3.))
        .child(heading(s, icon, title))
        .child(s.text(sub, 11.5, s.pal.text_muted, false))
}
#[cfg(not(target_os = "android"))]
fn export_button(s: Style) -> AnyElement {
    let exporting = Ui::get().observe(|a| a.exporting());
    dynamic(move || {
        let busy = exporting.get();
        chip(s, if busy { "正在导出…" } else { "导出日志 ZIP" }, None,
            Message::Network(crate::app::network::Action::Export), true, !busy)
    }).into_element()
}

