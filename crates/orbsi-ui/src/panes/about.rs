use super::{chip, header};
use crate::{
    app::{APP_VERSION, ActivePane, Message, SITE_URL, UpdateStage},
    controls::{Style, spacer},
    desktop::Ui,
    format::format_bytes,
    globe::OrbsiLogoCanvas,
    icons::PhosphorIcon as I,
};
use nsh_core::prelude::*;
use orbsi_core::updater::DOWNLOADS_PAGE_URL;

pub fn about(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let build = ui.observe(|a| {
        (
            a.install_kind.label_zh(),
            a.core_version_label.clone().unwrap_or_default(),
            a.update_checking,
        )
    });
    let author = dynamic(move || {
        let (kind, core, checking) = build.get();
        let tile = view()
            .w(s.p(40.))
            .h(s.p(40.))
            .items_center()
            .justify_center()
            .bg(p.window_bg)
            .border(s.p(1.))
            .border_color(p.border_subtle)
            .rounded(s.p(9.))
            .child(
                canvas(
                    OrbsiLogoCanvas {
                        is_dark: p.is_dark,
                        connected: false,
                    }
                    .paint(34., 34., s.scale),
                )
                .w(s.p(34.))
                .h(s.p(34.)),
            );
        s.card()
            .px(s.p(12.))
            .py(s.p(11.))
            .gap(s.p(10.))
            .child(
                s.row(10.).child(tile).child(
                    view()
                        .flex_1()
                        .gap(s.p(3.))
                        .child(
                            s.row(6.)
                                .child(s.text("Orbsi", 14.5, p.text_primary, true))
                                .child(spacer())
                                .child(s.text(
                                    format!("v{APP_VERSION} · {kind}"),
                                    11.5,
                                    p.text_muted,
                                    false,
                                )),
                        )
                        .child(
                            s.row(6.)
                                .flex_wrap()
                                .child(s.text("维护者：LingCore", 11.5, p.text_secondary, false))
                                .child(spacer())
                                .child(s.text(core, 11., p.text_muted, false)),
                        ),
                ),
            )
            .child(
                s.row(6.)
                    .flex_wrap()
                    .child(chip(
                        s,
                        "官网",
                        Some(I::GlobeSimpleDuotone),
                        Message::OpenExternalUrl(SITE_URL),
                        false,
                        true,
                    ))
                    .child(chip(
                        s,
                        "免责声明",
                        Some(I::ShieldCheckDuotone),
                        Message::OpenDisclaimerPreview,
                        false,
                        true,
                    ))
                    .child(chip(
                        s,
                        "诊断",
                        Some(I::MagnifyingGlassDuotone),
                        Message::Navigate(ActivePane::Diagnostics),
                        false,
                        true,
                    ))
                    .child(spacer())
                    .child(chip(
                        s,
                        if checking {
                            "检查中…"
                        } else {
                            "检查更新"
                        },
                        Some(I::ArrowsClockwiseDuotone),
                        Message::CheckForUpdates(true),
                        true,
                        !checking,
                    )),
            )
    });
    let portable = ui.observe(|a| a.install_kind.is_portable());
    let info = ui.observe(|a| {
        (
            a.update_stage,
            a.update_status_msg.clone(),
            a.update_error.clone(),
            a.update_available
                .as_ref()
                .filter(|_| a.has_unskipped_update())
                .cloned(),
            a.install_kind.can_self_update(),
        )
    });
    let update = dynamic(move || {
        let (stage, stat, err, release, self_update) = info.get();
        if release.is_none() && err.is_none() && stat.is_none() {
            return None;
        }
        let mut card = s.card().px(s.p(10.)).py(s.p(8.)).gap(s.p(5.));
        if let Some((rel, asset)) = &release {
            card = card.child(s.text(
                format!("发现新版本 v{}", rel.version),
                14.,
                p.text_primary,
                true,
            ));
            if rel.urgent {
                card = card.child(s.text("重要", 12., p.danger, true));
            }
            if !rel.summary.is_empty() {
                card = card.child(s.text(&rel.summary, 12., p.text_secondary, false));
            }
            for h in &rel.highlights {
                card = card.child(s.text(format!("· {h}"), 12., p.text_secondary, false));
            }
            if let Some(asset) = asset {
                card = card.child(s.text(format_bytes(asset.size), 12., p.text_muted, false));
            }
        }
        if let Some(msg) = err.or(stat) {
            card = card.child(s.text(msg, 12., p.text_secondary, false));
        }
        card = match stage {
            UpdateStage::Downloading { received, total } => {
                let fraction = if total > 0 {
                    (received as f32 / total as f32).min(1.)
                } else {
                    0.
                };
                card.child(
                    view().h(s.p(4.)).bg(p.pill_bg).rounded(s.p(2.)).child(
                        view()
                            .w(nsh_core::geometry::Percentage(fraction))
                            .h_full()
                            .bg(p.accent),
                    ),
                )
                .child(
                    s.row(6.)
                        .child(s.text(
                            format!(
                                "下载中 {} / {}",
                                format_bytes(received),
                                format_bytes(total)
                            ),
                            12.,
                            p.text_secondary,
                            true,
                        ))
                        .child(chip(
                            s,
                            "取消",
                            None,
                            Message::CancelUpdateDownload,
                            false,
                            true,
                        )),
                )
            }
            UpdateStage::Installing => card,
            UpdateStage::Idle if release.is_some() => card.child(
                s.row(6.)
                    .child(s.action(
                        if self_update && portable.get() {
                            "下载并更新"
                        } else if self_update {
                            "下载并安装"
                        } else {
                            "前往官网下载"
                        },
                        None,
                        Message::StartUpdateDownload,
                        26.,
                        8.,
                        true,
                        true,
                    ))
                    .child(chip(
                        s,
                        "手动下载",
                        None,
                        Message::OpenExternalUrl(DOWNLOADS_PAGE_URL),
                        false,
                        true,
                    ))
                    .child(chip(
                        s,
                        "跳过",
                        None,
                        Message::SkipAvailableUpdate,
                        false,
                        true,
                    )),
            ),
            _ => card,
        };
        Some(card)
    });
    let compatibility = ui.observe(|a| a.settings.use_mihomo);
    let tech = move |icon, title: &str, tag: &str, desc: &str| {
        let first = title.ends_with(" 内核");
        let ink = if first { p.accent } else { p.text_secondary };
        s.card()
            .flex_row()
            .items_center()
            .px(s.p(12.))
            .py(s.p(8.))
            .gap(s.p(10.))
            .child(
                view()
                    .w(s.p(30.))
                    .h(s.p(30.))
                    .rounded(s.p(7.))
                    .bg(if first { p.accent_soft } else { p.pill_bg })
                    .items_center()
                    .justify_center()
                    .child(s.image(icon, 15.5, ink)),
            )
            .child(
                view()
                    .flex_1()
                    .gap(s.p(3.))
                    .child(
                        s.row(6.)
                            .child(s.text(title, 12.5, p.text_primary, true))
                            .child(
                                view()
                                    .px(s.p(6.))
                                    .py(s.p(1.))
                                    .rounded(s.p(9.))
                                    .bg(if first { p.accent_soft } else { p.pill_bg })
                                    .child(s.text(
                                        tag,
                                        10.,
                                        if first { p.accent } else { p.pill_text },
                                        false,
                                    )),
                            ),
                    )
                    .child(s.text(desc, 11.5, p.text_muted, false)),
            )
    };
    let body = view()
        .px(s.p(14.))
        .py(s.p(10.))
        .gap(s.p(8.))
        .child(author)
        .child(cfg!(target_os = "android").then(|| s.action(
            "使用引导", None, Message::OpenTutorial, 48., 12., false, true,
        )))
        .child(update)
        .child(
            s.row(6.)
                .child(s.text("技术架构", 12., p.text_secondary, true))
                .child(spacer())
                .child(s.text(if cfg!(target_os = "android") { "纯 TUN · Android" } else { "纯 TUN · 原生桌面" }, 12., p.text_muted, false)),
        )
        .child(dynamic(move || {
            tech(
                I::PlugsConnectedDuotone,
                if compatibility.get() { "Mihomo 内核" } else { "Orbsi Rust 内核" },
                "纯 TUN 网卡",
                "透明接管流量、不改系统代理，内核经 SHA-256 校验",
            )
        }))
        .child(tech(
            I::FileCodeDuotone,
            "Rust + Native Shell",
            "原生渲染",
            if cfg!(target_os = "macos") {
                "AppKit 原生窗口与系统字体排版"
            } else if cfg!(target_os = "android") {
                "Android 原生视图与系统字体排版"
            } else {
                "Direct2D 矢量绘制与微软雅黑原生排版"
            },
        ))
        .child(tech(
            I::SlidersHorizontalDuotone,
            "全局分流规则",
            "MRS 规则集",
            "内置 global-rules.yaml，国内外与 AI 防风控自动分流",
        ))
        .child(tech(
            I::ShieldCheckDuotone,
            "安全与隔离",
            "零残留退出",
            if cfg!(target_os = "macos") {
                "LaunchDaemon 独立提权，断开与退出自动清理路由与 DNS"
            } else {
                "独立 Helper 按需提权，断开与退出自动回收虚拟网卡"
            },
        ))
        .child(s.text(
            "仅供学习交流与科研用途 · 请遵守当地法律法规",
            12.,
            p.text_muted,
            false,
        ));
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "关于 Orbsi"))
        .child(crate::controls::scroll_body(s, body))
        .into_element()
}
