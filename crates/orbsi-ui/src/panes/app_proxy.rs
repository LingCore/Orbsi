use super::{banner, chip, hash_key, sub_header};
use crate::{
    app::{ActivePane, Message},
    controls::Style,
    desktop::Ui,
    icons::PhosphorIcon as I,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::AppProxyMode;
use std::collections::HashSet;

pub fn app_proxy(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let mode = ui.observe(|a| a.settings.android_app_proxy_mode);
    let selected_pkgs = ui.observe(|a| a.settings.android_app_proxy_packages.clone());
    let apps = ui.observe(|a| a.installed_apps.clone());
    let loading = ui.observe(|a| a.installed_apps_loading);
    let show_sys = ui.observe(|a| a.app_proxy_show_system);
    let dirty = ui.observe(|a| a.app_proxy_dirty && a.is_connected());
    let query = ui.observe(|a| a.app_proxy_query.clone());

    let chosen_set_memo = computed(move || {
        selected_pkgs.with(|chosen| chosen.iter().cloned().collect::<HashSet<String>>())
    });

    let rows = computed(move || {
        let all = apps.get();
        let chosen = chosen_set_memo.get();
        let include_sys = show_sys.get();
        let q = query.with(|t| t.trim().to_lowercase());
        let mut order: Vec<usize> = (0..all.len())
            .filter(|&i| {
                let app = &all[i];
                let sel = chosen.contains(&app.package_name);
                if !include_sys && app.is_system && !sel {
                    return false;
                }
                q.is_empty()
                    || app.label.to_lowercase().contains(&q)
                    || app.package_name.to_lowercase().contains(&q)
            })
            .collect();
        if q.is_empty() {
            order.sort_by_cached_key(|&i| (!chosen.contains(&all[i].package_name), all[i].is_system));
        }
        (all, order)
    });

    let mode_card = dynamic(move || {
        let cur = mode.get();
        let mut segs = s.row(3.).p(s.p(2.)).rounded(s.p(6.)).bg(p.seg_track);
        for m in [
            AppProxyMode::All,
            AppProxyMode::BypassSelected,
            AppProxyMode::OnlySelected,
        ] {
            let active = cur == m;
            let ink = if active { p.seg_active_text } else { p.text_secondary };
            segs = segs.child(
                button()
                    .flex_1()
                    .h(s.p(28.))
                    .rounded(s.p(4.))
                    .items_center()
                    .justify_center()
                    .bg(if active { p.seg_active_bg } else { p.seg_track })
                    .selected(active)
                    .accessibility_label(m.label_zh())
                    .on_press(Ui::get().action(Message::SetAppProxyMode(m)))
                    .child(s.text(m.label_zh(), 12., ink, active)),
            );
        }
        s.card()
            .px(s.p(9.))
            .py(s.p(7.))
            .gap(s.p(5.))
            .child(segs)
            .child(s.text(cur.hint_zh(), 11.5, p.text_muted, false))
    });

    let reconnect_bar = when(
        move || dirty.get(),
        move || {
            s.row(6.)
                .px(s.p(9.))
                .py(s.p(6.))
                .rounded(s.p(6.))
                .bg(p.accent_soft)
                .child(
                    s.text("分应用规则已修改，重连后生效", 12., p.accent, true)
                        .flex_1()
                        .number_of_lines(1),
                )
                .child(s.action(
                    "立即重连",
                    None,
                    Message::ReconnectForAppProxy,
                    24.,
                    10.,
                    true,
                    true,
                ))
        },
    );

    let top = view()
        .px(s.p(12.))
        .pt(s.p(8.))
        .pb(s.p(6.))
        .gap(s.p(6.))
        .child(mode_card)
        .child(reconnect_bar);

    let selector = when(
        move || mode.get() != AppProxyMode::All,
        move || {
            let row_height = s.p(50.);
            let controls_bar = dynamic(move || {
                let count = selected_pkgs.with(|v| v.len());
                let sys = show_sys.get();
                let busy = loading.get();
                s.row(5.)
                    .child(s.text(format!("已选 {count} 个应用"), 11.5, p.text_secondary, true).flex_1())
                    .child(chip(
                        s,
                        "系统应用",
                        None,
                        Message::ToggleAppProxyShowSystem,
                        sys,
                        true,
                    ))
                    .child((count > 0).then(|| {
                        chip(
                            s,
                            "清空",
                            None,
                            Message::ClearAppProxyPackages,
                            false,
                            true,
                        )
                    }))
                    .child(chip(
                        s,
                        if busy { "加载中" } else { "刷新" },
                        Some(I::ArrowsClockwiseDuotone),
                        Message::LoadInstalledApps,
                        false,
                        !busy,
                    ))
            });
            // Keep the search field outside `controls_bar` so tapping an app row does not dismiss
            // the Android soft keyboard.
            let controls = view()
                .px(s.p(12.))
                .pb(s.p(6.))
                .gap(s.p(6.))
                .border_b(s.p(1.))
                .border_b_color(p.border_subtle)
                .child(
                    s.row(6.)
                        .child(s.image(I::MagnifyingGlassDuotone, 14., p.text_muted))
                        .child(s.field(
                            "筛选应用名称或包名…",
                            query,
                            Message::AppProxyQueryChanged,
                            None,
                        ))
                        .child(when(
                            move || !query.get().is_empty(),
                            move || {
                                button()
                                    .w(s.p(24.))
                                    .accessibility_label("清除筛选")
                                    .on_press(Ui::get().action(Message::ClearAppProxyQuery))
                                    .child(s.image(I::XCircleFill, 14., p.text_muted))
                            },
                        )),
                )
                .child(controls_bar);

            let list = virtual_list(
                move || rows.with(|(_, order)| order.len()),
                move |at| {
                    let item = computed(move || {
                        rows.with(|(all, order)| order.get(at.index()).map(|&i| all[i].clone()))
                    });
                    let checked_m = computed(move || {
                        item.with(|a| {
                            a.as_ref().is_some_and(|app| {
                                chosen_set_memo.with(|chosen| chosen.contains(&app.package_name))
                            })
                        })
                    });
                    let ui_app = Ui::get();
                    button()
                        .h(row_height)
                        .px(s.p(12.))
                        .flex_row()
                        .items_center()
                        .gap(s.p(8.))
                        .border_b(s.p(1.))
                        .border_b_color(p.border_subtle)
                        .bg(move || if checked_m.get() { p.row_selected_bg } else { p.window_bg })
                        .selected(move || checked_m.get())
                        .accessibility_label(move || {
                            item.with(|a| {
                                a.as_ref().map(|app| {
                                    SharedString::from(format!("{} {}", app.label, app.package_name))
                                })
                            })
                        })
                        .on_press(move || {
                            if let Some(pkg) = item.with_untracked(|a| a.as_ref().map(|app| app.package_name.clone())) {
                                ui_app.send(Message::ToggleAppProxyPackage(pkg));
                            }
                        })
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.))
                                .gap(s.p(2.))
                                .child(
                                    s.row(5.)
                                        .min_w(px(0.))
                                        .child(
                                            s.dyn_text(
                                                move || {
                                                    item.with(|a| {
                                                        a.as_ref()
                                                            .map(|app| SharedString::from(app.label.clone()))
                                                            .unwrap_or_default()
                                                    })
                                                },
                                                13.,
                                                p.text_primary,
                                                false,
                                            )
                                            .style_when(
                                                move || checked_m.get(),
                                                |st| st.font_weight(FontWeight::BOLD),
                                            )
                                            .flex_shrink(1.)
                                            .min_w(px(0.))
                                            .number_of_lines(1),
                                        )
                                        .child(when(
                                            move || item.with(|a| a.as_ref().is_some_and(|app| app.is_system)),
                                            move || {
                                                view()
                                                    .px(s.p(4.))
                                                    .py(s.p(1.))
                                                    .rounded(s.p(4.))
                                                    .flex_none()
                                                    .bg(p.pill_bg)
                                                    .child(s.text("系统", 10., p.text_muted, false))
                                            },
                                        )),
                                )
                                .child(
                                    s.dyn_text(
                                        move || {
                                            item.with(|a| {
                                                a.as_ref()
                                                    .map(|app| SharedString::from(app.package_name.clone()))
                                                    .unwrap_or_default()
                                            })
                                        },
                                        11.,
                                        p.text_muted,
                                        false,
                                    )
                                    .min_w(px(0.))
                                    .number_of_lines(1),
                                ),
                        )
                        .child(dynamic(move || {
                            if checked_m.get() {
                                s.image(I::CheckCircleFill, 18., p.accent).into_element()
                            } else {
                                view()
                                    .w(s.p(16.))
                                    .h(s.p(16.))
                                    .rounded(s.p(8.))
                                    .border(s.p(1.5))
                                    .border_color(p.border)
                                    .into_element()
                            }
                        }))
                },
            )
            .keys(move || {
                rows.with(|(all, order)| {
                    order
                        .iter()
                        .map(|&i| hash_key(&all[i].package_name))
                        .collect::<Vec<_>>()
                })
            })
            .estimated_item_size(row_height)
            .empty(dynamic(move || {
                let msg = if loading.get() {
                    "正在扫描已安装应用…"
                } else {
                    "没有匹配的应用（可尝试开启「系统应用」）"
                };
                s.text(msg, 12., p.text_muted, false).p(s.p(16.))
            }))
            .flex_1();

            view().flex_1().min_h(px(0.)).child(controls).child(list)
        },
    );

    view()
        .flex_1()
        .min_h(px(0.))
        .child(sub_header(s, "分应用代理", "返回设置", ActivePane::Settings))
        .child(banner(s, false))
        .child(top)
        .child(selector)
        .into_element()
}
