use crate::{
    app::{APP_VERSION, ActivePane, DiagFilter, Message, SITE_URL, UpdateStage},
    controls::{Style, layer, spacer},
    desktop::Ui,
    format::{format_bytes, format_delay, subscription_expiry, subscription_quota, truncate_visual},
    globe::{ModeSliderCanvas, OrbsiLogoCanvas, ToggleSwitchCanvas},
    icons::PhosphorIcon as I,
    theme::OrbsiPalette,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::{
    config::{AppSettings, ProfileSource, ProxyMode, ThemeMode},
    updater::DOWNLOADS_PAGE_URL,
};
#[cfg(target_os = "android")]
use orbsi_core::config::AppProxyMode;

#[cfg(any(windows, target_os = "macos"))]
use orbsi_core::win_net::{HelperServiceState, is_process_elevated};

pub fn delay_color(ms: Option<u32>, p: OrbsiPalette) -> Rgba {
    match ms {
        Some(0..=300) => p.success,
        Some(301..=600) => p.warning,
        Some(_) => p.delay_slow,
        None => p.text_muted,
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
    let msg = Ui::get().observe(move |a| {
        a.banner_msg
            .clone()
            .map(|(err, txt)| (err, txt, true))
            .or_else(|| {
                if nodes {
                    a.active_node_probe_banner().map(|txt| (true, txt, false))
                } else {
                    None
                }
            })
    });
    dynamic(move || {
        msg.get().map(|(err, txt, dismiss)| {
            let p = s.pal;
            let fg = if err { p.danger } else { p.success };
            let bg = if err { p.danger_soft } else { p.success_soft };
            let item = s
                .row(6.)
                .px(s.p(9.))
                .py(s.p(5.))
                .bg(bg)
                .rounded(s.p(6.))
                .child(s.image(
                    if err {
                        I::WarningCircleFill
                    } else {
                        I::CheckCircleFill
                    },
                    14.,
                    fg,
                ))
                .child(s.text(txt, 12., fg, false).flex_1())
                .child(dismiss.then(|| {
                    button()
                        .accessibility_label("关闭提示")
                        .on_press(Ui::get().action(Message::DismissBanner))
                        .child(s.image(I::XRegular, 12., fg))
                }));
            #[cfg(not(target_os = "android"))]
            let item = item.child((nodes && !dismiss).then(|| export_button(s)));
            if nodes {
                view().px(s.p(12.)).py(s.p(3.)).child(item)
            } else {
                view().child(item)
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
pub fn nodes(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let mode = ui.observe(|a| a.settings.mode);
    let subhead = ui.observe(|a| {
        let fav_count = a
            .nodes
            .iter()
            .filter(|n| a.settings.is_favorite_node(&n.name))
            .count();
        (
            a.active_profile()
                .map(|p| truncate_visual(&p.name, 20))
                .unwrap_or_else(|| "未导入配置".into()),
            a.nodes.len(),
            a.delay_progress(),
            a.loading_initial,
            a.nodes.iter().any(|n| n.delay_ms.is_some()),
            a.sort_by_delay,
            fav_count,
            a.favorites_only,
        )
    });
    let modes = [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct];
    let pill = signal(
        modes
            .iter()
            .position(|m| *m == mode.get_untracked())
            .unwrap_or(0) as f32,
    );
    effect(move || {
        let target = modes.iter().position(|m| *m == mode.get()).unwrap_or(0) as f32;
        if target != pill.get_untracked() {
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
                    let n = pill.get_untracked();
                    if (n - target).abs() < 0.005 {
                        pill.set(target);
                        break;
                    }
                    pill.set(n + (target - n) * 0.3);
                }
            });
        }
    });
    let mode_row = s
        .row(0.)
        .h(s.p(36.))
        .px(s.p(14.))
        .flex_none()
        .bg(p.mode_bar_bg)
        .border_b(s.hairline())
        .border_b_color(p.border)
        .child(
            view()
                .relative()
                .w(s.p(140.))
                .h(s.p(26.))
                .child(
                    canvas(move || {
                        ModeSliderCanvas {
                            palette: p,
                            pill_pos: pill.get(),
                        }
                        .paint(140., 26., s.scale)
                    })
                    .w_full()
                    .h_full(),
                )
                .child(
                    layer()
                        .p(s.p(2.))
                        .flex_row()
                        .gap(s.p(2.))
                        .child(modes.map(|m| {
                            let active = move || mode.get() == m;
                            button()
                                .w(s.p(44.))
                                .h_full()
                                .selected(active)
                                .items_center()
                                .justify_center()
                                .accessibility_label(m.label_zh())
                                .on_press(Ui::get().action(Message::SelectMode(m)))
                                .child(s.text(m.label_zh(), 11.5, p.text_secondary, false)
                                    .style_when(active, move |v| {
                                        v.text_color(p.seg_active_text).font_weight(FontWeight::BOLD)
                                    }))
                        })),
                ),
        )
        .child(spacer())
        .child(s.dyn_text(
            move || mode.get().hint_zh().to_string(),
            11.5,
            p.text_muted,
            false,
        ));
    let sub = dynamic(move || {
        let (name, n, progress, loading, delays, sort, fav_count, fav_only) = subhead.get();
        let busy = progress.is_some();
        let title = match progress {
            Some((_, done)) => format!("测速中  {done}/{n}"),
            None if loading => "正在加载订阅…".into(),
            None => format!("{name} ({n})"),
        };
        s.row(6.)
            .h(s.p(32.))
            .px(s.p(14.))
            .flex_none()
            .border_b(s.hairline())
            .border_b_color(p.border_subtle)
            .child(
                s.text(title, 12., p.text_secondary, true)
                    .flex_1()
                    .number_of_lines(1),
            )
            .child((fav_count > 0 && !busy).then(|| {
                chip(
                    s,
                    if fav_only { "仅收藏" } else { "收藏" },
                    Some(I::HeartDuotone),
                    Message::ToggleFavoritesOnly,
                    fav_only,
                    true,
                )
            }))
            .child(chip(
                s,
                if busy { "取消" } else { "测速" },
                (!busy).then_some(I::LightningFill),
                progress.map_or(Message::StartDelayTest, |(id, _)| Message::CancelDelayTest(id)),
                false,
                n > 0,
            ))
            .child((delays && !busy).then(|| {
                chip(
                    s,
                    if sort { "按延迟" } else { "排序" },
                    Some(if sort {
                        I::SortAscendingFill
                    } else {
                        I::SortAscendingDuotone
                    }),
                    Message::ToggleSortByDelay,
                    sort,
                    true,
                )
            }))
    });
    let count = ui.observe(|a| a.nodes.len());
    let has = computed(move || count.get() > 0);
    let loading = ui.observe(|a| a.loading_initial);
    view()
        .flex_1()
        .min_h(px(0.))
        .child(mode_row)
        .child(ai_outlet_bar(s))
        .child(sub)
        .child(banner(s, true))
        .child(when(
            move || !has.get() && !loading.get(),
            move || {
                view()
                    .flex_1()
                    .justify_center()
                    .items_center()
                    .gap(s.p(8.))
                    .child(s.text("先导入订阅或本地 YAML", 14., p.text_primary, true))
                    .child(s.text("纯 TUN 虚拟网卡 · 不改系统代理", 12., p.text_muted, false))
                    .child(view().h(s.p(4.)))
                    .child(
                        s.row(8.)
                            .child(s.action(
                                "导入订阅链接",
                                Some(I::CloudArrowDownFill),
                                Message::Navigate(ActivePane::Import),
                                32.,
                                14.,
                                true,
                                true,
                            ))
                            .child(s.action(
                                "导入本地 YAML",
                                Some(I::FileCodeDuotone),
                                Message::PickLocalYaml,
                                32.,
                                12.,
                                false,
                                true,
                            )),
                    )
            },
        ))
        .child(when(move || has.get(), move || node_list(s, count)))
        .into_element()
}
fn ai_outlet_bar(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let state = ui.observe(|a| {
        (
            a.profiles.clone(),
            a.settings.ai_profile_id.clone(),
            a.active_ai_node().cloned(),
            a.ai_nodes.clone(),
            a.ai_picker_open,
            a.ai_delay_progress(),
            a.settings.use_global_rules,
        )
    });
    dynamic(move || {
        let (profiles, ai_profile_id, ai_node, ai_nodes, open, progress, use_global_rules) =
            state.get();
        if profiles.is_empty() {
            return view();
        }
        let active_ai = ai_profile_id.is_some();
        let ai_prof_name = ai_profile_id
            .as_deref()
            .and_then(|id| profiles.iter().find(|p| p.id == id))
            .map(|p| p.name.as_str());
        let summary = match (ai_prof_name, ai_node.as_ref()) {
            (Some(pname), Some(node)) => {
                let delay = node
                    .delay_ms
                    .map(|ms| format!(" · {ms}ms"))
                    .unwrap_or_default();
                format!("{pname} · {}{delay}", node.name)
            }
            (Some(pname), None) => format!("{pname} · 加载中…"),
            _ => "跟随日常节点（可指定独立 AI 订阅）".to_string(),
        };
        let badge = view()
            .px(s.p(5.))
            .py(s.p(1.))
            .rounded(s.p(4.))
            .bg(if active_ai { p.geo_active_bg } else { p.pill_bg })
            .child(s.text(
                "AI 专线",
                10.5,
                if active_ai { p.geo_active_text } else { p.text_muted },
                true,
            ));
        let summary_btn = button()
            .flex_1()
            .min_w(px(0.))
            .flex_row()
            .items_center()
            .gap(s.p(5.))
            .rounded(s.p(4.))
            .accessibility_label(if open { "收起 AI 专线设置" } else { "展开 AI 专线设置" })
            .on_press(Ui::get().action(Message::ToggleAiPicker))
            .child(badge)
            .child(
                s.text(
                    summary.clone(),
                    11.5,
                    if active_ai { p.text_primary } else { p.text_muted },
                    active_ai,
                )
                .flex_1()
                .number_of_lines(1),
            );
        let top = s
            .row(6.)
            .px(s.p(14.))
            .py(s.p(4.))
            .child(summary_btn)
            .child(active_ai.then(|| {
                chip(
                    s,
                    "关闭",
                    None,
                    Message::SetAiProfile(None),
                    false,
                    true,
                )
            }))
            .child(chip(
                s,
                if open {
                    "收起"
                } else if active_ai {
                    "展开"
                } else {
                    "设置"
                },
                None,
                Message::ToggleAiPicker,
                open,
                true,
            ));
        let mut wrap = view()
            .flex_none()
            .border_b(s.hairline())
            .border_b_color(p.border_subtle)
            .bg(if active_ai || open {
                p.surface_card
            } else {
                p.window_bg
            })
            .child(top);
        if open {
            let mut prof_row = s.row(4.).flex_wrap().child(chip(
                s,
                "跟随日常",
                None,
                Message::SetAiProfile(None),
                ai_profile_id.is_none(),
                true,
            ));
            for prof in &profiles {
                let selected = ai_profile_id.as_deref() == Some(prof.id.as_str());
                prof_row = prof_row.child(chip(
                    s,
                    &truncate_visual(&prof.name, 14),
                    None,
                    Message::SetAiProfile(Some(prof.id.clone())),
                    selected,
                    true,
                ));
            }
            let mut drawer = view()
                .px(s.p(12.))
                .pb(s.p(7.))
                .pt(s.p(2.))
                .gap(s.p(5.))
                .child(s.text(
                    "选择专门处理 Claude / OpenAI / Gemini 的订阅（日常流量仍走下方主节点）",
                    11.,
                    p.text_muted,
                    false,
                ))
                .child(prof_row);
            if active_ai && !use_global_rules {
                drawer = drawer.child(s.text(
                    "提示：当前已关闭「全局分流规则」，请先到设置中开启以启用内置 AI 分流。",
                    11.,
                    p.warning,
                    false,
                ));
            }
            if active_ai {
                let busy = progress.is_some();
                let n = ai_nodes.len();
                let header_label = match progress {
                    Some((_, done)) => format!("AI 出口节点 · 测速中 {done}/{n}"),
                    None => format!("AI 出口节点 ({n})"),
                };
                drawer = drawer.child(
                    s.row(5.)
                        .child(s.text(header_label, 11.5, p.text_secondary, true).flex_1())
                        .child(chip(
                            s,
                            if busy { "取消" } else { "测速" },
                            (!busy).then_some(I::LightningFill),
                            progress.map_or(Message::StartAiDelayTest, |(id, _)| {
                                Message::CancelAiDelayTest(id)
                            }),
                            false,
                            n > 0,
                        )),
                );
                let sel_name = ai_node.as_ref().map(|n| n.name.as_str());
                let mut list_col = view().gap(s.p(3.));
                for node in ai_nodes.iter() {
                    let is_sel = sel_name == Some(node.name.as_str());
                    let geo = if node.region_code == "GLOBAL" {
                        "GL"
                    } else {
                        &node.region_code
                    };
                    let delay = format_delay(node.delay_ms, node.delay_error);
                    let node_name = node.name.clone();
                    list_col = list_col.child(
                        button()
                            .h(s.p(28.))
                            .px(s.p(7.))
                            .rounded(s.p(5.))
                            .border(s.p(1.))
                            .border_color(if is_sel { p.accent } else { p.border_subtle })
                            .bg(if is_sel { p.row_selected_bg } else { p.window_bg })
                            .flex_row()
                            .items_center()
                            .gap(s.p(5.))
                            .hover(move |v| v.bg(p.surface_hover))
                            .accessibility_label(format!("AI 节点 {}", node.name))
                            .on_press(Ui::get().action(Message::SelectAiNode(node_name)))
                            .child(
                                view()
                                    .w(s.p(24.))
                                    .h(s.p(16.))
                                    .rounded(s.p(3.))
                                    .bg(if is_sel { p.geo_active_bg } else { p.geo_bg })
                                    .items_center()
                                    .justify_center()
                                    .child(s.text(
                                        geo,
                                        10.,
                                        if is_sel { p.geo_active_text } else { p.geo_text },
                                        true,
                                    )),
                            )
                            .child(
                                s.text(
                                    truncate_visual(&node.name, 24),
                                    11.5,
                                    if is_sel { p.text_primary } else { p.text_secondary },
                                    is_sel,
                                )
                                .flex_1()
                                .number_of_lines(1),
                            )
                            .child(s.text(&node.protocol, 10., p.text_muted, false))
                            .child(view().w(s.p(38.)).items_end().child(s.text(
                                delay,
                                11.,
                                delay_color(node.delay_ms, p),
                                node.delay_ms.is_some(),
                            ))),
                    );
                }
                if n > 5 {
                    drawer = drawer.child(scroll().max_h(s.p(156.)).child(list_col));
                } else {
                    drawer = drawer.child(list_col);
                }
            }
            wrap = wrap.child(drawer);
        }
        wrap
    })
    .into_element()
}
fn node_list(s: Style, count: Memo<usize>) -> View {
    let ui = Ui::get();
    let p = s.pal;
    // Fractional desktop row heights accumulate rounding error over thousands of rows.
    // Desktop uses a sleek 38pt row height (showing ~7 nodes at once); Android keeps 44pt touch rows.
    #[cfg(not(target_os = "android"))]
    let row_height = px(s.p(38.).0.round());
    #[cfg(target_os = "android")]
    let row_height = s.p(44.);
    let query = ui.observe(|a| a.node_query.clone());
    let nodes = ui.observe(|a| a.nodes.clone());
    let sort = ui.observe(|a| a.sort_by_delay);
    let favorites = ui.observe(|a| a.settings.favorite_nodes.clone());
    let fav_only = ui.observe(|a| a.favorites_only);
    // Keep only indices for the filtered order; the model and the visible rows share one snapshot.
    let rows = computed(move || {
        let q = query.with(|text| text.trim().to_lowercase());
        let all = nodes.get();
        let favs = favorites.get();
        let only_fav = fav_only.get();
        let is_fav = |name: &str| favs.iter().any(|f| f == name);
        let mut order: Vec<_> = (0..all.len())
            .filter(|&i| {
                let n = &all[i];
                if only_fav && !is_fav(&n.name) {
                    return false;
                }
                q.is_empty()
                    || [&n.name, &n.region_code, &n.protocol]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&q))
            })
            .collect();
        let by_delay = sort.get();
        if by_delay || !favs.is_empty() {
            order.sort_by_key(|&i| {
                let n = &all[i];
                let pinned = is_fav(&n.name);
                if by_delay {
                    (!pinned, n.delay_ms.is_none(), n.delay_error.is_some(), n.delay_ms)
                } else {
                    (!pinned, false, false, None)
                }
            });
        }
        (all, order)
    });
    let selected = ui.observe(|a| a.active_node().map(|n| n.name.clone()));
    let list_ref = element_ref();
    let idx = computed(move || {
        selected.with(|sel| {
            rows.with(|(all, order)| {
                order
                    .iter()
                    .position(|&i| Some(&all[i].name) == sel.as_ref())
            })
        })
    });
    let reveal = move |i: usize| {
        #[cfg(not(target_os = "android"))]
        if i + 1 == rows.with_untracked(|(_, order)| order.len()) {
            list_ref.scroll_to_end(false);
            return;
        }
        list_ref.scroll_to_index(i as u32, nsh_core::geometry::Percentage(0.5), px(0.), false);
    };
    effect(move || {
        if let Some(i) = idx.get() { reveal(i); }
    });
    let list = virtual_list(
        move || rows.with(|(_, order)| order.len()),
        move |at| {
            let row = computed(move || {
                rows.with(|(all, order)| order.get(at.index()).map(|&i| all[i].clone()))
            });
            let active = computed(move || {
                selected.with(|sel| {
                    row.with(|n| n.as_ref().is_some_and(|n| sel.as_ref() == Some(&n.name)))
                })
            });
            dynamic(move || {
                row.get().map(|n| {
                    let active = active.get();
                    let name = n.name;
                    let geo = if n.region_code == "GLOBAL" {
                        "GL"
                    } else {
                        &n.region_code
                    };
                    let fg = if active {
                        p.geo_active_text
                    } else {
                        p.geo_text
                    };
                    let bg = if active { p.geo_active_bg } else { p.geo_bg };
                    let delay = format_delay(n.delay_ms, n.delay_error);
                    let geo = view()
                        .w(s.p(28.))
                        .h(s.p(19.))
                        .rounded(s.p(4.))
                        .bg(bg)
                        .items_center()
                        .justify_center()
                        .child(s.text(geo, 10.5, fg, true));
                    let is_fav = favorites.with(|favs| favs.iter().any(|f| f == &name));
                    let fav_name = name.clone();
                    let content = s
                        .row(7.)
                        .flex_1()
                        .pl(s.p(11.))
                        .pr(s.p(4.))
                        .child(geo.mr(s.p(1.)))
                        .child(
                            s.text(
                                truncate_visual(&name, 34),
                                12.5,
                                if active {
                                    p.text_primary
                                } else {
                                    p.text_secondary
                                },
                                active,
                            )
                            .number_of_lines(1)
                            .flex_1(),
                        )
                        .child(
                            view()
                                .px(s.p(6.))
                                .py(s.p(1.5))
                                .rounded(s.p(4.))
                                .bg(p.pill_bg)
                                .child(s.text(n.protocol, 10., p.text_muted, false)),
                        )
                        .child(view().w(s.p(46.)).items_end().child(s.text(
                            delay,
                            11.5,
                            delay_color(n.delay_ms, p),
                            n.delay_ms.is_some(),
                        )));
                    let select_btn = button()
                        .selected(active)
                        .accessibility_label(name.clone())
                        .when(truncate_visual(&name, 34) != name, |v| {
                            v.tooltip(
                                s.text(name.clone(), 11.5, p.text_primary, false)
                                    .bg(p.surface_card)
                                    .px(s.p(6.))
                                    .py(s.p(2.)),
                            )
                        })
                        .flex_1()
                        .h_full()
                        .flex_row()
                        .items_center()
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(Ui::get().action(Message::SelectNode(name)))
                        .child(view().h_full().w(s.p(3.)).bg(if active {
                            p.accent
                        } else {
                            p.window_bg
                        }))
                        .child(content);
                    let fav_btn = button()
                        .w(s.p(28.))
                        .h_full()
                        .mr(s.p(8.))
                        .items_center()
                        .justify_center()
                        .accessibility_label(if is_fav { "取消收藏节点" } else { "收藏节点" })
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(Ui::get().action(Message::ToggleFavoriteNode(fav_name)))
                        .child(s.image(
                            I::HeartDuotone,
                            13.,
                            if is_fav {
                                p.danger
                            } else {
                                p.text_muted.opacity(0.45)
                            },
                        ));
                    view()
                        .h(row_height)
                        .border_b(s.hairline())
                        .border_b_color(p.border_subtle)
                        .flex_row()
                        .items_center()
                        .bg(if active {
                            p.row_selected_bg
                        } else {
                            p.window_bg
                        })
                        .child(select_btn)
                        .child(fav_btn)
                })
            })
        },
    )
    .keys(move || {
        rows.with(|(all, order)| {
            order
                .iter()
                .map(|&i| all[i].name.clone())
                .collect::<Vec<_>>()
        })
    });
    // Desktop mounts can run the selection effect before the list ref is attached.
    #[cfg(not(target_os = "android"))]
    let list = match idx.get_untracked() {
        Some(i) if i > 0 && i + 1 == rows.with_untracked(|(_, order)| order.len()) => list.initial_scroll_at_end(),
        Some(i) if i > 0 => list.initial_scroll_index(i),
        _ => list,
    };
    #[cfg(not(target_os = "android"))]
    let list = {
        // Scroll once with the measured viewport. The first render may still have
        // the provisional height from mounting the asynchronous profile.
        let mounted = std::cell::Cell::new(false);
        list.follow_end(px(1.)).on_layout(move |b: &nsh_core::Bounds<Points>| {
            if b.size.height.0 > 0. && !mounted.replace(true) && let Some(i) = idx.get_untracked() {
                request_animation_frame(move |_| {
                    if idx.get_untracked() == Some(i) { reveal(i); }
                });
            }
        })
    };
    let list = list.element_ref(&list_ref)
        .estimated_item_size(row_height)
        .empty(s.text("无匹配节点", 12., p.text_muted, false).p(s.p(12.)))
        .flex_1();
    view()
        .min_h(px(0.))
        .flex_1()
        .child(when(
            move || count.get() > 8,
            move || {
                s.row(7.)
                    .px(s.p(14.))
                    .py(s.p(5.))
                    .child(s.image(I::MagnifyingGlassDuotone, 13.5, p.text_muted))
                    .child(s.field(
                        "筛选节点（名称 / 地区 / 协议）…",
                        query,
                        Message::NodeSearchChanged,
                        None,
                    ))
                    .child(when(
                        move || !query.get().is_empty(),
                        move || {
                            button()
                                .w(s.p(24.))
                                .accessibility_label("清除筛选")
                                .on_press(Ui::get().action(Message::ClearNodeSearch))
                                .child(s.image(I::XCircleFill, 14., p.text_muted))
                        },
                    ))
            },
        ))
        .child(list)
}
const UA_PRESETS: [(&str, Option<&str>); 5] = [
    ("默认", None),
    ("Clash Meta", Some("clash.meta")),
    ("Mihomo", Some("mihomo/1.19.34")),
    ("v2rayN", Some("v2rayN/6.33")),
    ("Shadowrocket", Some("Shadowrocket/2122")),
];

const AUTO_UPDATE_PRESETS: [(&str, Option<u64>); 5] = [
    ("跟随订阅", None),
    ("6 小时", Some(6)),
    ("12 小时", Some(12)),
    ("24 小时", Some(24)),
    ("关闭", Some(0)),
];

pub fn subscriptions(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let draft = ui.observe(|a| a.url_draft.clone());
    let ua_open = ui.observe(|a| a.import_ua_open);
    let ua_draft = ui.observe(|a| a.import_ua_draft.clone());
    let global_ua = ui.observe(|a| a.settings.subscription_user_agent.clone());
    let busy = ui.observe(|a| a.importing_busy);
    let profiles = ui.observe(|a| {
        (
            a.profiles.clone(),
            a.settings.active_profile_id.clone(),
            a.settings.ai_profile_id.clone(),
        )
    });
    let editing_id = ui.observe(|a| a.editing_profile_id.clone());
    let edit_name = ui.observe(|a| a.edit_profile_name.clone());
    let edit_url = ui.observe(|a| a.edit_profile_url.clone());
    let edit_auto = ui.observe(|a| a.edit_profile_auto_hours);
    let edit_ua = ui.observe(|a| a.edit_profile_ua.clone());
    let ua_section = view()
        .gap(s.p(5.))
        .child(dynamic(move || {
            let open = ua_open.get();
            let draft_val = ua_draft.get();
            let trimmed = draft_val.trim();
            let summary = if !trimmed.is_empty() {
                format!("自定义 UA：{}", truncate_visual(trimmed, 24))
            } else if let Some(def) = global_ua.get() {
                format!("自定义 UA（当前沿用默认：{}）", truncate_visual(&def, 18))
            } else {
                "自定义 User-Agent（可选）".to_string()
            };
            let active = !trimmed.is_empty();
            button()
                .accessibility_label("自定义 User-Agent")
                .h(s.p(22.))
                .px(s.p(4.))
                .rounded(s.p(4.))
                .flex_row()
                .items_center()
                .gap(s.p(4.))
                .hover(move |v| v.bg(p.surface_hover))
                .on_press(Ui::get().action(Message::ToggleImportUa))
                .child(s.image(
                    I::SlidersHorizontalDuotone,
                    12.,
                    if active || open { p.accent } else { p.text_muted },
                ))
                .child(
                    s.text(
                        summary,
                        11.5,
                        if active { p.accent } else { p.text_muted },
                        active,
                    )
                    .flex_1()
                    .number_of_lines(1),
                )
                .child(s.text(
                    if open { "收起" } else { "设置" },
                    11.5,
                    p.accent,
                    false,
                ))
        }))
        .child(when(
            move || ua_open.get(),
            move || {
                view()
                    .gap(s.p(5.))
                    .child(s.field(
                        "留空使用默认 UA，如 clash.meta / v2rayN…",
                        ua_draft,
                        Message::ImportUaChanged,
                        Some(Message::SubmitUrlImport),
                    ))
                    .child(dynamic(move || {
                        let cur = ua_draft.get();
                        let cur_trimmed = cur.trim();
                        let mut row = s.row(4.).flex_wrap();
                        for (label, value) in UA_PRESETS {
                            let active = match value {
                                None => cur_trimmed.is_empty(),
                                Some(v) => cur_trimmed == v,
                            };
                            row = row.child(chip(
                                s,
                                label,
                                None,
                                Message::ApplyImportUaPreset(value),
                                active,
                                !busy.get(),
                            ));
                        }
                        row
                    }))
            },
        ));
    let url = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .gap(s.p(7.))
        .child(heading(s, I::LinkSimpleDuotone, "订阅链接 / 节点 URI"))
        .child(
            s.row(7.)
                .child(s.field(
                    "粘贴订阅链接或节点 URI…",
                    draft,
                    Message::UrlInputChanged,
                    Some(Message::SubmitUrlImport),
                ))
                .child(dynamic(move || {
                    s.action(
                        if busy.get() { "导入中" } else { "导入" },
                        None,
                        Message::SubmitUrlImport,
                        30.,
                        14.,
                        true,
                        !busy.get(),
                    )
                })),
        )
        .child(ua_section);
    let local = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .flex_row()
        .items_center()
        .gap(s.p(8.))
        .child(
            view()
                .flex_1()
                .gap(s.p(3.))
                .child(heading(s, I::FolderOpenDuotone, "导入本地 YAML 配置文件"))
                .child(s.text(
                    "支持 Clash / Mihomo .yaml 与 .yml 文件",
                    11.5,
                    p.text_muted,
                    false,
                )),
        )
        .child(dynamic(move || {
            s.action(
                "选择文件",
                None,
                Message::PickLocalYaml,
                28.,
                12.,
                false,
                !busy.get(),
            )
        }));
    let saved = dynamic(move || {
        let (items, active, ai_active) = profiles.get();
        if items.is_empty() {
            return view();
        }
        let mut col = view().gap(s.p(8.)).child(s.text(
            format!("已保存配置 ({})", items.len()),
            12.,
            p.text_secondary,
            true,
        ));
        for prof in items {
            let selected = active.as_ref() == Some(&prof.id);
            let is_ai = ai_active.as_ref() == Some(&prof.id);
            let is_editing = editing_id.get().as_deref() == Some(prof.id.as_str());
            let is_url = matches!(prof.source, ProfileSource::Url { .. });
            let (kind, orig_url, custom_ua, refresh) = match prof.source {
                ProfileSource::Url { url, user_agent } => (
                    "订阅",
                    Some(url),
                    user_agent,
                    Some(chip(
                        s,
                        "更新",
                        Some(I::ArrowsClockwiseDuotone),
                        Message::RefreshUrlProfile(prof.id.clone()),
                        false,
                        !busy.get(),
                    )),
                ),
                ProfileSource::LocalFile { .. } => ("本地", None, None, None),
            };
            let name = truncate_visual(&prof.name, 28);
            let role_badge = match (selected, is_ai) {
                (true, true) => Some(("日常 + AI", p.accent, p.accent_soft)),
                (true, false) => Some(("日常主用", p.accent, p.accent_soft)),
                (false, true) => Some(("AI 专线", p.geo_active_text, p.geo_active_bg)),
                (false, false) => None,
            };
            let auto_label = match prof.auto_update_hours {
                Some(0) => " · 自动更新关".to_string(),
                Some(h) => format!(" · 每 {h}h 更新"),
                None => String::new(),
            };
            let meta_line = format!("{kind} · {} 个节点{auto_label}", prof.node_count);
            let prof_id_for_ai = prof.id.clone();
            let activate = button()
                .w_full()
                .py(s.p(2.))
                .px(s.p(2.))
                .items_start()
                .gap(s.p(3.))
                .accessibility_label(prof.name)
                .on_press(Ui::get().action(Message::ActivateProfile(prof.id.clone())))
                .child(
                    s.row(6.)
                        .w_full()
                        .child(
                            s.text(name, 13., p.text_primary, true)
                                .flex_1()
                                .number_of_lines(1),
                        )
                        .child(role_badge.map(|(label, fg, bg)| {
                            view()
                                .px(s.p(6.))
                                .py(s.p(1.5))
                                .rounded(s.p(4.))
                                .bg(bg)
                                .flex_none()
                                .child(s.text(label, 10., fg, true))
                        })),
                )
                .child(
                    s.text(meta_line, 11.5, p.text_muted, false)
                        .number_of_lines(1),
                );
            let action_bar = s
                .row(5.)
                .w_full()
                .child(chip(
                    s,
                    if is_ai { "取消 AI 专线" } else { "设为 AI 专线" },
                    None,
                    if is_ai {
                        Message::SetAiProfile(None)
                    } else {
                        Message::SetAiProfile(Some(prof_id_for_ai))
                    },
                    is_ai,
                    !busy.get(),
                ))
                .child(spacer())
                .child(refresh)
                .child(chip(
                    s,
                    if is_editing { "收起" } else { "编辑" },
                    None,
                    Message::StartEditProfile(prof.id.clone()),
                    is_editing,
                    !busy.get(),
                ))
                .child(chip(
                    s,
                    "删除",
                    Some(I::TrashDuotone),
                    Message::DeleteProfile(prof.id),
                    false,
                    true,
                ));
            let mut card = s.card()
                .px(s.p(12.))
                .py(s.p(9.))
                .gap(s.p(7.))
                .bg(if selected { p.row_selected_bg } else { p.surface_card })
                .border_color(if selected || is_editing || is_ai { p.accent } else { p.border })
                .child(activate)
                .child(action_bar);
            if is_editing {
                let mut editor = view()
                    .pt(s.p(5.))
                    .gap(s.p(5.))
                    .border_t(s.p(1.))
                    .border_t_color(p.border_subtle)
                    .child(s.text("订阅名称", 11.5, p.text_muted, false))
                    .child(s.field(
                        "输入自定义名称…",
                        edit_name,
                        Message::EditProfileNameChanged,
                        Some(Message::SaveEditProfile),
                    ));
                if is_url {
                    editor = editor
                        .child(s.text("订阅链接 (URL)", 11.5, p.text_muted, false))
                        .child(s.field(
                            "https://…（修改后保存将立即更新该订阅）",
                            edit_url,
                            Message::EditProfileUrlChanged,
                            Some(Message::SaveEditProfile),
                        ))
                        .child(s.text("自动更新间隔", 11.5, p.text_muted, false))
                        .child(dynamic(move || {
                            let cur = edit_auto.get();
                            let mut row = s.row(4.).flex_wrap();
                            for (label, value) in AUTO_UPDATE_PRESETS {
                                row = row.child(chip(
                                    s,
                                    label,
                                    None,
                                    Message::SetEditProfileAutoHours(value),
                                    cur == value,
                                    true,
                                ));
                            }
                            row
                        }))
                        .child(s.text("单条订阅 User-Agent（留空沿用全局默认）", 11.5, p.text_muted, false))
                        .child(s.field(
                            "留空使用全局默认 UA…",
                            edit_ua,
                            Message::EditProfileUaChanged,
                            Some(Message::SaveEditProfile),
                        ))
                        .child(dynamic(move || {
                            let cur = edit_ua.get();
                            let cur_trimmed = cur.trim();
                            let mut row = s.row(4.).flex_wrap();
                            for (label, value) in UA_PRESETS {
                                let preset_active = match value {
                                    None => cur_trimmed.is_empty(),
                                    Some(v) => cur_trimmed == v,
                                };
                                row = row.child(chip(
                                    s,
                                    label,
                                    None,
                                    Message::ApplyEditProfileUaPreset(value),
                                    preset_active,
                                    true,
                                ));
                            }
                            row
                        }));
                }
                let saved_url = orig_url.clone().unwrap_or_default();
                let saved_ua = custom_ua.clone().unwrap_or_default();
                editor = editor.child(
                    s.row(6.)
                        .child(spacer())
                        .child(s.action(
                            "取消",
                            None,
                            Message::CancelEditProfile,
                            26.,
                            10.,
                            false,
                            true,
                        ))
                        .child(dynamic(move || {
                            let will_refresh = is_url
                                && (edit_url.get().trim() != saved_url.as_str()
                                    || edit_ua.get().trim() != saved_ua.as_str());
                            s.action(
                                if will_refresh { "保存并更新" } else { "保存更改" },
                                None,
                                Message::SaveEditProfile,
                                26.,
                                12.,
                                true,
                                true,
                            )
                        })),
                );
                card = card.child(editor);
            }
            if let Some(ua) = custom_ua {
                card = card.child(
                    s.row(4.)
                        .px(s.p(4.))
                        .child(s.text(
                            format!("自定义 UA：{}", truncate_visual(&ua, 32)),
                            11.5,
                            p.text_muted,
                            false,
                        )),
                );
            }
            if let Some(info) = &prof.subscription {
                let quota = subscription_quota(info);
                let expiry = subscription_expiry(info.expire, orbsi_core::config::now_epoch_secs());
                if quota.is_some() || expiry.is_some() {
                    let mut details = s.row(6.).flex_wrap().justify_between().px(s.p(4.)).pb(s.p(2.));
                    if let Some(quota) = quota {
                        details = details.child(s.text(quota, 12., p.text_secondary, false));
                    }
                    if let Some((label, expired)) = expiry {
                        let color = if expired { p.danger } else { p.text_secondary };
                        details = details.child(s.text(label, 12., color, false));
                    }
                    card = card.child(details);
                }
            }
            col = col.child(card);
        }
        col
    });
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "配置导入与管理"))
        .child(
            scroll().flex_1().child(
                view()
                    .px(s.p(14.))
                    .py(s.p(10.))
                    .gap(s.p(10.))
                    .child(banner(s, false))
                    .child(url)
                    .child(local)
                    .child(saved),
            ),
        )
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
    effect(move || {
        let to = if state.get() { 1f32 } else { 0. };
        if progress.get_untracked() != to {
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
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

pub fn settings(s: Style) -> AnyElement {
    let p = s.pal;
    let ui = Ui::get();
    let rules = ui.observe(|a| a.settings.use_global_rules);
    let default_ua_draft = ui.observe(|a| a.default_ua_draft.clone());
    let saved_default_ua = ui.observe(|a| a.settings.subscription_user_agent.clone());
    #[cfg(not(target_os = "android"))]
    let pref = ui.observe(|a| a.settings.ui_scale_percent);
    #[cfg(not(target_os = "android"))]
    let scale = ui.observe(|a| {
        #[cfg(target_os = "macos")]
        {
            a.display_plan.summary_macos_zh()
        }
        #[cfg(not(target_os = "macos"))]
        {
            a.display_plan.summary_zh()
        }
    });
    #[cfg(any(windows, target_os = "macos"))]
    let helper = ui.observe(|a| (a.helper_state.clone(), a.helper_busy));
    #[cfg(any(windows, target_os = "macos"))]
    let warn = ui.observe(|a| a.system_proxy_warning.clone());
    let rule_section = when(
        move || rules.get(),
        move || {
            let action = |name: &str, icon: Option<I>, msg: Message| {
                button()
                    .h(s.p(24.))
                    .px(s.p(7.))
                    .flex_row()
                    .items_center()
                    .gap(s.p(4.))
                    .rounded(s.p(5.))
                    .border(s.hairline())
                    .border_color(p.border)
                    .bg(p.input_bg)
                    .hover(move |v| v.bg(p.surface_hover))
                    .accessibility_label(name.to_owned())
                    .on_press(Ui::get().action(msg))
                    .child(icon.map(|i| s.image(i, 12., p.text_secondary)))
                    .child(
                        s.text(name, 11.5, p.text_secondary, false)
                            .number_of_lines(1),
                    )
            };
            s.card()
                .px(s.p(12.))
                .py(s.p(7.))
                .flex_row()
                .items_center()
                .gap(s.p(6.))
                .child(
                    s.text(if cfg!(target_os = "android") { "自定义 YAML 分流规则" } else { "支持外部编辑 global-rules.yaml" }, 11.5, p.text_muted, false)
                        .flex_1()
                        .number_of_lines(1),
                )
                .child(action(
                    if cfg!(target_os = "android") { "导入规则" } else { "打开规则文件" },
                    Some(I::FileCodeDuotone),
                    Message::OpenGlobalRulesFile,
                ))
                .child(action("恢复默认", None, Message::ResetGlobalRulesFile))
        },
    );
    let segment = move |label: &str, icon: Option<I>, msg: Message, active: bool| {
        let ink = if active {
            p.seg_active_text
        } else {
            p.text_secondary
        };
        button()
            .h(s.p(24.))
            .px(s.p(8.))
            .rounded(s.p(5.))
            .flex_row()
            .gap(s.p(4.))
            .items_center()
            .justify_center()
            .bg(if active { p.seg_active_bg } else { p.seg_track })
            .selected(active)
            .accessibility_label(label.to_owned())
            .on_press(Ui::get().action(msg))
            .child(icon.map(|i| s.image(i, 12., ink)))
            .child(s.text(label, 11.5, ink, active))
    };
    let theme = s
        .card()
        .px(s.p(12.))
        .py(s.p(8.))
        .flex_row()
        .items_center()
        .gap(s.p(8.))
        .child(setting_title(
            s,
            if p.is_dark {
                I::MoonStarsDuotone
            } else {
                I::SunDuotone
            },
            "昼 / 夜主题",
            "瓷白钴蓝 · 赤曜红陆",
        ))
        .child(
            s.row(2.)
                .p(s.p(2.))
                .bg(p.seg_track)
                .rounded(s.p(6.))
                .child(segment(
                    "瓷白 · 浅色",
                    Some(if !p.is_dark {
                        I::SunFill
                    } else {
                        I::SunDuotone
                    }),
                    Message::SetTheme(ThemeMode::Light),
                    !p.is_dark,
                ))
                .child(segment(
                    "赤曜 · 暗色",
                    Some(if p.is_dark {
                        I::MoonStarsFill
                    } else {
                        I::MoonStarsDuotone
                    }),
                    Message::SetTheme(ThemeMode::Dark),
                    p.is_dark,
                )),
        );
    #[cfg(not(target_os = "android"))]
    let zoom = s
        .card()
        .px(s.p(12.))
        .py(s.p(8.))
        .gap(s.p(6.))
        .child(
            s.row(6.)
                .child(heading(s, I::SlidersHorizontalDuotone, "界面缩放"))
                .child(spacer())
                .child(
                    s.row(2.)
                        .p(s.p(2.))
                        .rounded(s.p(6.))
                        .bg(p.seg_track)
                        .child(dynamic(move || {
                            crate::window_plan::SCALE_PRESETS
                                .into_iter()
                                .map(|(v, l)| segment(l, None, Message::SetScale(v), v == pref.get()))
                                .collect::<Vec<_>>()
                        })),
                ),
        )
        .child(s.dyn_text(move || scale.get(), 11., p.text_muted, false));
    #[cfg(any(windows, target_os = "macos"))]
    let service = dynamic(move || {
        let (state, busy) = helper.get();
        let status = match state {
            HelperServiceState::Running { port: 0 } => "运行中 (LaunchDaemon)".into(),
            HelperServiceState::Running { port } => format!("运行中 (:{port})"),
            HelperServiceState::InstalledStopped => "已安装未启动".into(),
            HelperServiceState::NotInstalled if is_process_elevated() => "管理员模式".into(),
            _ if cfg!(target_os = "macos") => "未安装（首次需授权）".into(),
            _ => "未安装（首次 UAC）".into(),
        };
        let subtitle = if cfg!(target_os = "macos") {
            "LaunchDaemon 常驻权限服务 · 首次安装后开关免输密码 · 永不改系统代理"
        } else {
            "纯 TUN 虚拟网卡 · 永不写系统代理"
        };
        s.card()
            .py(s.p(9.))
            .px(s.p(12.))
            .gap(s.p(6.))
            .child(
                s.row(6.)
                    .child(s.image(I::PlugsConnectedDuotone, 15., p.accent))
                    .child(s.text("TUN 权限服务", 13., p.text_primary, true))
                    .child(spacer())
                    .child(s.text(status, 11.5, p.text_secondary, true)),
            )
            .child(s.text(subtitle, 11.5, p.text_muted, false))
            .child(
                s.row(6.)
                    .child(chip(
                        s,
                        if busy {
                            "处理中…"
                        } else {
                            "安装 / 修复服务"
                        },
                        Some(I::PlugsConnectedDuotone),
                        Message::InstallHelper,
                        false,
                        !busy,
                    ))
                    .child(chip(
                        s,
                        "卸载服务",
                        Some(I::TrashDuotone),
                        Message::UninstallHelper,
                        false,
                        !busy && state != HelperServiceState::NotInstalled,
                    )),
            )
    });
    let ua_card = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .gap(s.p(7.))
        .child(setting_title(
            s,
            I::LinkSimpleDuotone,
            "默认订阅 User-Agent",
            "拉取订阅与节点集时默认携带 · 留空使用内置默认",
        ))
        .child(
            s.row(7.)
                .child(s.field(
                    "默认：clash-verge / mihomo（可手填或点预设）",
                    default_ua_draft,
                    Message::DefaultUaChanged,
                    Some(Message::SaveDefaultUa),
                ))
                .child(dynamic(move || {
                    let cur = default_ua_draft.get();
                    let saved = saved_default_ua.get().unwrap_or_default();
                    let changed = cur.trim() != saved.as_str();
                    s.action(
                        "保存",
                        None,
                        Message::SaveDefaultUa,
                        30.,
                        12.,
                        changed,
                        changed,
                    )
                })),
        )
        .child(dynamic(move || {
            let saved = saved_default_ua.get();
            let mut row = s.row(4.).flex_wrap();
            for (label, value) in UA_PRESETS {
                let active = saved.as_deref() == value;
                row = row.child(chip(
                    s,
                    label,
                    None,
                    Message::ApplyDefaultUaPreset(value),
                    active,
                    true,
                ));
            }
            row
        }));
    #[cfg(target_os = "android")]
    let app_proxy_summary = ui.observe(|a| {
        a.settings
            .android_app_proxy_mode
            .summary_zh(a.settings.android_app_proxy_packages.len())
    });
    #[cfg(target_os = "android")]
    let app_proxy_card = s
        .card()
        .px(s.p(12.))
        .py(s.p(8.))
        .flex_row()
        .items_center()
        .gap(s.p(8.))
        .child(
            view()
                .flex_1()
                .gap(s.p(3.))
                .child(heading(s, I::FoldersDuotone, "分应用代理"))
                .child(s.dyn_text(
                    move || app_proxy_summary.get(),
                    11.5,
                    p.text_muted,
                    false,
                )),
        )
        .child(chip(
            s,
            "配置…",
            None,
            Message::Navigate(ActivePane::AppProxy),
            false,
            true,
        ));
    let diag_actions = s.row(6.).flex_wrap()
        .child(chip(s, "查看连接命中", Some(I::ArrowSquareOutDuotone),
            Message::Navigate(ActivePane::Diagnostics), false, true))
        .child(chip(s, "复制脱敏诊断", None, Message::CopyDiagnosticSummary, false, true));
    #[cfg(not(target_os = "android"))]
    let diag_actions = diag_actions.child(export_button(s));
    let diag_card = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .gap(s.p(8.))
        .child(setting_title(
            s,
            I::MagnifyingGlassDuotone,
            "连接与排障诊断",
            if cfg!(target_os = "android") {
                "查看实时分流命中规则，或一键复制脱敏诊断摘要"
            } else {
                "导出的 ZIP 不含订阅地址、节点名称或访问记录"
            },
        ))
        .child(diag_actions);
    let body = view()
        .px(s.p(14.))
        .pt(s.p(10.))
        .pb(s.p(14.))
        .gap(s.p(8.))
        .child(banner(s, false))
        .child(toggle(
            s,
            "全局分流规则",
            "默认开 · 国内直连、海外与 AI 防风控自动分流",
            (I::SlidersHorizontalDuotone, I::SlidersHorizontalFill),
            |a| a.use_global_rules,
            Message::ToggleGlobalRules,
        ))
        .child(rule_section)
        .child(toggle(
            s,
            "覆写 DNS",
            "默认关 · 开启加密 DoH（默认已防 Fake-IP 抽风）",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.override_dns,
            Message::ToggleOverrideDns,
        ))
        .child(toggle(
            s,
            "启用 IPv6",
            "默认关 · 仅走 IPv4 防解析超时",
            (I::GlobeSimpleDuotone, I::GlobeSimpleFill),
            |a| a.ipv6,
            Message::ToggleIpv6,
        ));
    #[cfg(target_os = "android")]
    let body = body.child(app_proxy_card);
    let body = body
        .child(diag_card)
        .child(ua_card)
        .child(theme);
    #[cfg(not(target_os = "android"))]
    let body = body.child(zoom);
    let body = body
        .child(cfg!(any(windows, target_os = "macos")).then(|| toggle(
            s,
            "开机静默自启",
            if cfg!(target_os = "macos") {
                "随 macOS 登录静默驻留菜单栏，自动恢复上次连接状态"
            } else {
                "随 Windows 登录静默驻留托盘，自动恢复上次连接状态"
            },
            (I::PlugsConnectedDuotone, I::PlugsConnectedFill),
            |a| a.launch_on_startup,
            Message::ToggleLaunchOnStartup,
        )))
        .child(toggle(
            s,
            "自动检查更新",
            "启动时静默检查新版本 · 校验 SHA-256 后更新",
            (I::ArrowsClockwiseDuotone, I::CloudArrowDownFill),
            |a| a.auto_check_updates,
            Message::ToggleAutoCheckUpdates,
        ));
    #[cfg(any(windows, target_os = "macos"))]
    let body = body.child(service)
        .child(dynamic(move || {
            warn.get().map(|txt| s.text(txt, 12., p.warning, false))
        }));
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "偏好设置"))
        .child(crate::controls::scroll_body(s, body))
        .into_element()
}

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
                                .child(s.text("维护者：LingCore", 11.5, p.text_secondary, false))
                                .child(spacer())
                                .child(s.text(core, 11., p.text_muted, false)),
                        ),
                ),
            )
            .child(
                s.row(6.)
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
    let tech = move |icon, title: &str, tag: &str, desc: &str| {
        let first = title == "Mihomo 内核";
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
                "Mihomo 内核",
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

pub fn diagnostics(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let state = ui.observe(|a| {
        (
            a.diag_connections.clone(),
            a.diag_loading,
            a.diag_error.clone(),
            a.diag_filter,
            a.is_connected(),
        )
    });
    let query = ui.observe(|a| a.diag_query.clone());
    let rows = computed(move || {
        let (all, _, _, filter, _) = state.get();
        let q = query.with(|t| t.trim().to_lowercase());
        let indices: Vec<usize> = (0..all.len())
            .filter(|&i| {
                let c = &all[i];
                let pass_filter = match filter {
                    DiagFilter::All => true,
                    DiagFilter::Proxy => !c.is_direct && !c.is_reject,
                    DiagFilter::Direct => c.is_direct,
                    DiagFilter::Reject => c.is_reject,
                };
                if !pass_filter {
                    return false;
                }
                q.is_empty()
                    || c.target.to_lowercase().contains(&q)
                    || c.rule.to_lowercase().contains(&q)
                    || c.outbound.to_lowercase().contains(&q)
            })
            .collect();
        (all, indices)
    });

    let toolbar = dynamic(move || {
        let (all, loading, _, filter, connected) = state.get();
        let direct = all.iter().filter(|c| c.is_direct).count();
        let reject = all.iter().filter(|c| c.is_reject).count();
        let proxy = all.len().saturating_sub(direct + reject);
        let active_n = all.iter().filter(|c| c.is_active).count();
        let stats = if connected {
            format!(
                "记录 {} (活动 {active_n}) · 代理 {proxy} · 直连 {direct} · 拦截 {reject}",
                all.len()
            )
        } else {
            "未连接 · 连接后自动展示实时与近期规则命中".to_string()
        };
        let mut filter_row = s.row(4.).flex_wrap();
        for f in [
            DiagFilter::All,
            DiagFilter::Proxy,
            DiagFilter::Direct,
            DiagFilter::Reject,
        ] {
            filter_row = filter_row.child(chip(
                s,
                f.label_zh(),
                None,
                Message::DiagFilterChanged(f),
                filter == f,
                true,
            ));
        }
        let actions = s.row(6.).flex_wrap()
            .child(chip(s, if loading { "刷新中" } else { "刷新" },
                Some(I::ArrowsClockwiseDuotone), Message::RefreshDiagnostics, false, connected && !loading))
            .child(chip(s, "复制诊断", None, Message::CopyDiagnosticSummary, false, true));
        #[cfg(not(target_os = "android"))]
        let actions = actions
            .child(connected.then(|| chip(s, "重新连接", None,
                Message::Network(crate::app::network::Action::Reconnect), false, true)))
            .child(export_button(s));
        view()
            .px(s.p(14.))
            .pt(s.p(10.))
            .pb(s.p(8.))
            .gap(s.p(7.))
            .border_b(s.hairline())
            .border_b_color(p.border_subtle)
            .child(banner(s, false))
            .child(s.text(stats, 11.5, p.text_secondary, true))
            .child(actions)
            .child(filter_row)
            .child(
                s.row(6.)
                    .child(s.image(I::MagnifyingGlassDuotone, 14., p.text_muted))
                    .child(s.field(
                        "筛选域名 / 规则 / 出口…",
                        query,
                        Message::DiagQueryChanged,
                        None,
                    ))
                    .child(when(
                        move || !query.get().is_empty(),
                        move || {
                            button()
                                .w(s.p(24.))
                                .accessibility_label("清除筛选")
                                .on_press(Ui::get().action(Message::ClearDiagQuery))
                                .child(s.image(I::XCircleFill, 14., p.text_muted))
                        },
                    )),
            )
    });

    #[cfg(not(target_os = "android"))]
    let row_height = px(s.p(48.).0.round());
    #[cfg(target_os = "android")]
    let row_height = s.p(52.);

    let list = virtual_list(
        move || rows.with(|(_, idx)| idx.len()),
        move |at| {
            let item = computed(move || {
                rows.with(|(all, idx)| idx.get(at.index()).map(|&i| all[i].clone()))
            });
            dynamic(move || {
                item.get().map(|c| {
                    let (badge_fg, badge_bg) = if c.is_reject {
                        (p.danger, p.danger_soft)
                    } else if c.is_direct {
                        (p.success, p.success_soft)
                    } else {
                        (p.accent, p.accent_soft)
                    };
                    let outbound_label = truncate_visual(&c.outbound, 12);
                    let (traffic, traffic_ink) = if c.is_active {
                        (
                            format!(
                                "↓{} ↑{}",
                                format_bytes(c.download),
                                format_bytes(c.upload)
                            ),
                            p.text_muted,
                        )
                    } else if c.is_reject {
                        ("已拦截".to_string(), p.danger)
                    } else {
                        ("已结束".to_string(), p.text_muted)
                    };
                    view()
                        .h(row_height)
                        .px(s.p(14.))
                        .justify_center()
                        .gap(s.p(3.))
                        .border_b(s.hairline())
                        .border_b_color(p.border_subtle)
                        .child(
                            s.row(5.)
                                .child(
                                    s.text(truncate_visual(&c.target, 38), 12., p.text_primary, true)
                                        .flex_1()
                                        .number_of_lines(1),
                                )
                                .child(
                                    view()
                                        .px(s.p(5.))
                                        .py(s.p(1.))
                                        .rounded(s.p(4.))
                                        .bg(p.pill_bg)
                                        .child(s.text(c.network, 10., p.text_muted, false)),
                                )
                                .child(
                                    view()
                                        .px(s.p(5.))
                                        .py(s.p(1.))
                                        .rounded(s.p(4.))
                                        .bg(badge_bg)
                                        .child(s.text(outbound_label, 10., badge_fg, true)),
                                ),
                        )
                        .child(
                            s.row(6.)
                                .child(
                                    s.text(truncate_visual(&c.rule, 34), 11., p.text_muted, false)
                                        .flex_1()
                                        .number_of_lines(1),
                                )
                                .child(s.text(traffic, 11., traffic_ink, !c.is_active && c.is_reject)),
                        )
                })
            })
        },
    )
    .keys(move || {
        rows.with(|(all, idx)| idx.iter().map(|&i| all[i].id.clone()).collect::<Vec<_>>())
    })
    .estimated_item_size(row_height)
    .empty(dynamic(move || {
        let (_, loading, err, _, connected) = state.get();
        let msg = if !connected && !cfg!(target_os = "android") {
            "断网或重启后仍可导出近期日志。压缩包保存在下载文件夹，不会自动上传。".to_string()
        } else if let Some(err) = err {
            err
        } else if loading {
            "正在读取活动连接…".to_string()
        } else if !connected {
            "连接 VPN 后可在此查看每条流量的规则命中情况".to_string()
        } else {
            "暂无匹配的活动连接（浏览网页后将自动刷新）".to_string()
        };
        s.text(msg, 12., p.text_muted, false).p(s.p(16.))
    }))
    .flex_1();

    view()
        .flex_1()
        .min_h(px(0.))
        .child(sub_header(s, "连接与排障诊断", "返回设置", ActivePane::Settings))
        .child(toolbar)
        .child(list)
        .into_element()
}

#[cfg(target_os = "android")]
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

    let rows = computed(move || {
        let all = apps.get();
        let chosen = selected_pkgs.get();
        let include_sys = show_sys.get();
        let q = query.with(|t| t.trim().to_lowercase());
        let is_selected = |pkg: &str| chosen.binary_search_by(|p| p.as_str().cmp(pkg)).is_ok()
            || chosen.iter().any(|p| p == pkg);
        let mut order: Vec<usize> = (0..all.len())
            .filter(|&i| {
                let app = &all[i];
                let sel = is_selected(&app.package_name);
                if !include_sys && app.is_system && !sel {
                    return false;
                }
                q.is_empty()
                    || app.label.to_lowercase().contains(&q)
                    || app.package_name.to_lowercase().contains(&q)
            })
            .collect();
        if q.is_empty() {
            order.sort_by_key(|&i| (!is_selected(&all[i].package_name), all[i].is_system));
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
        .child(banner(s, false))
        .child(mode_card)
        .child(reconnect_bar);

    let selector = when(
        move || mode.get() != AppProxyMode::All,
        move || {
            let row_height = s.p(50.);
            let controls = dynamic(move || {
                let count = selected_pkgs.with(|v| v.len());
                let sys = show_sys.get();
                let busy = loading.get();
                view()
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
                    .child(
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
                            )),
                    )
            });

            let list = virtual_list(
                move || rows.with(|(_, order)| order.len()),
                move |at| {
                    let item = computed(move || {
                        rows.with(|(all, order)| order.get(at.index()).map(|&i| all[i].clone()))
                    });
                    dynamic(move || {
                        item.get().map(|app| {
                            let checked = selected_pkgs
                                .with(|chosen| chosen.iter().any(|p| p == &app.package_name));
                            let pkg = app.package_name.clone();
                            button()
                                .h(row_height)
                                .px(s.p(12.))
                                .flex_row()
                                .items_center()
                                .gap(s.p(8.))
                                .border_b(s.p(1.))
                                .border_b_color(p.border_subtle)
                                .bg(if checked { p.row_selected_bg } else { p.window_bg })
                                .selected(checked)
                                .accessibility_label(format!("{} {}", app.label, app.package_name))
                                .on_press(Ui::get().action(Message::ToggleAppProxyPackage(pkg)))
                                .child(
                                    view()
                                        .flex_1()
                                        .gap(s.p(2.))
                                        .child(
                                            s.row(5.)
                                                .child(
                                                    s.text(
                                                        truncate_visual(&app.label, 24),
                                                        13.,
                                                        p.text_primary,
                                                        checked,
                                                    )
                                                    .number_of_lines(1),
                                                )
                                                .child(app.is_system.then(|| {
                                                    view()
                                                        .px(s.p(4.))
                                                        .py(s.p(1.))
                                                        .rounded(s.p(4.))
                                                        .bg(p.pill_bg)
                                                        .child(s.text("系统", 10., p.text_muted, false))
                                                })),
                                        )
                                        .child(
                                            s.text(
                                                truncate_visual(&app.package_name, 34),
                                                11.,
                                                p.text_muted,
                                                false,
                                            )
                                            .number_of_lines(1),
                                        ),
                                )
                                .child(if checked {
                                    s.image(I::CheckCircleFill, 18., p.accent).into_element()
                                } else {
                                    view()
                                        .w(s.p(16.))
                                        .h(s.p(16.))
                                        .rounded(s.p(8.))
                                        .border(s.p(1.5))
                                        .border_color(p.border)
                                        .into_element()
                                })
                        })
                    })
                },
            )
            .keys(move || {
                rows.with(|(all, order)| {
                    order
                        .iter()
                        .map(|&i| all[i].package_name.clone())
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
        .child(top)
        .child(selector)
        .into_element()
}
