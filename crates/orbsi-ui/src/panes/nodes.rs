use super::{banner, chip, delay_result_color, hash_key};
use crate::{
    app::{ActivePane, Message, NodeDelay},
    controls::{Style, layer, spacer},
    desktop::Ui,
    format::{
        format_delay, is_visually_truncated, subscription_expiry, subscription_quota,
        truncate_visual,
    },
    globe::ModeSliderCanvas,
    icons::PhosphorIcon as I,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::ProxyMode;
use std::collections::HashSet;

pub fn nodes(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let mode = ui.observe(|a| a.displayed_mode());
    let progress_sig = ui.observe_delays(|a| a.delay_progress());
    let subhead = ui.observe_delays(|a| {
        let fav_set: HashSet<&str> = a
            .settings
            .favorite_nodes
            .iter()
            .map(String::as_str)
            .collect();
        let fav_count = if fav_set.is_empty() {
            0
        } else {
            a.nodes
                .iter()
                .filter(|n| fav_set.contains(n.name.as_str()))
                .count()
        };
        let quota_hint = a
            .active_profile()
            .and_then(|p| p.subscription.as_ref())
            .and_then(|info| {
                subscription_quota(info).or_else(|| {
                    subscription_expiry(info.expire, orbsi_core::config::now_epoch_secs())
                        .map(|(l, _)| l)
                })
            });
        (
            a.active_profile()
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "未导入配置".into()),
            quota_hint,
            a.nodes.len(),
            a.delay_progress().map(|(id, _)| id),
            a.batch_total,
            a.loading_initial,
            a.node_delays.iter().any(|d| d.ms.is_some()),
            a.sort_by_delay,
            fav_count,
            a.favorites_only,
            a.importing_busy,
        )
    });
    let modes = [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct];
    let pill = signal(
        modes
            .iter()
            .position(|m| *m == mode.get_untracked())
            .unwrap_or(0) as f32,
    );
    let anim_gen = signal(0u64);
    effect(move || {
        let target = modes.iter().position(|m| *m == mode.get()).unwrap_or(0) as f32;
        let epoch = anim_gen.get_untracked().wrapping_add(1);
        anim_gen.set(epoch);
        if target != pill.get_untracked() {
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
                    if anim_gen.get_untracked() != epoch {
                        break;
                    }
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
        let (name, quota_hint, n, progress_id, batch_total, loading, delays, sort, fav_count, fav_only, _imp_busy) =
            subhead.get();
        let busy = progress_id.is_some();
        let total = if batch_total > 0 { batch_total } else { n };
        let title_btn = button()
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .flex_row()
            .items_center()
            .gap(s.p(5.))
            .rounded(s.p(4.))
            .hover(move |v| v.bg(p.surface_hover))
            .accessibility_label("管理或切换订阅")
            .on_press(Ui::get().action(Message::Navigate(ActivePane::Import)))
            .child(
                s.dyn_text(
                    move || match progress_sig.get() {
                        Some((_, done)) => format!("测速中 {done}/{total}"),
                        None if loading => "正在加载订阅…".into(),
                        None => format!("{name} ({n})"),
                    },
                    12.,
                    p.text_secondary,
                    true,
                )
                .flex_shrink(1.)
                .min_w(px(0.))
                .number_of_lines(1),
            )
            .child(quota_hint.filter(|_| !busy).map(|q| {
                s.text(q, 10.5, p.text_muted, false)
                    .flex_1()
                    .min_w(px(0.))
                    .number_of_lines(1)
            }));
        s.row(5.)
            .h(s.p(32.))
            .px(s.p(14.))
            .flex_none()
            .border_b(s.hairline())
            .border_b_color(p.border_subtle)
            .child(title_btn)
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
            .child((n > 1 && !busy).then(|| {
                chip(
                    s,
                    "选优",
                    None,
                    Message::SelectFastestNode,
                    false,
                    true,
                )
            }))
            .child(chip(
                s,
                if busy { "取消" } else { "测速" },
                (!busy).then_some(I::LightningFill),
                progress_id.map_or(Message::StartDelayTest, Message::CancelDelayTest),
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
    let importing_busy = ui.observe(|a| a.importing_busy);
    let workspace = view()
        .relative()
        .flex_1()
        .min_h(px(0.))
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
                    .px(s.p(16.))
                    .child(s.text("先导入订阅或本地 YAML", 14., p.text_primary, true))
                    .child(s.text("纯 TUN 虚拟网卡 · 支持 clash:// 链接、剪贴板与拖拽 YAML", 11.5, p.text_muted, false))
                    .child(view().h(s.p(4.)))
                    .child(dynamic(move || {
                        let busy = importing_busy.get();
                        s.row(7.)
                            .flex_wrap()
                            .justify_center()
                            .child(s.action(
                                "剪贴板一键导入",
                                Some(I::LinkSimpleDuotone),
                                Message::ImportFromClipboard,
                                32.,
                                12.,
                                true,
                                !busy,
                            ))
                            .child(s.action(
                                "导入链接",
                                Some(I::CloudArrowDownFill),
                                Message::Navigate(ActivePane::Import),
                                32.,
                                12.,
                                false,
                                !busy,
                            ))
                            .child(s.action(
                                "本地 YAML",
                                Some(I::FileCodeDuotone),
                                Message::PickLocalYaml,
                                32.,
                                12.,
                                false,
                                !busy,
                            ))
                    }))
            },
        ))
        .child(when(move || has.get(), move || node_list(s, count)))
        .child(ai_picker_overlay(s));
    view()
        .flex_1()
        .min_h(px(0.))
        .child(mode_row)
        .child(ai_summary_bar(s))
        .child(workspace)
        .into_element()
}

fn ai_summary_bar(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let state = ui.observe(|a| {
        (
            a.profiles
                .iter()
                .map(|p| (p.id.clone(), p.name.clone()))
                .collect::<Vec<_>>(),
            a.settings.ai_profile_id.clone(),
            a.ai_picker_open,
        )
    });
    let ai_selected_name = ui.observe(|a| a.displayed_ai_node().map(|n| n.name.clone()));
    let ai_active_delay = ui.observe_delays(|a| a.displayed_ai_node_delay());
    dynamic(move || {
        let (profiles, ai_profile_id, open) = state.get();
        if profiles.is_empty() {
            return view();
        }
        let active_ai = ai_profile_id.is_some();
        let ai_prof_name = ai_profile_id
            .as_deref()
            .and_then(|id| profiles.iter().find(|(pid, _)| pid == id))
            .map(|(_, name)| name.clone());
        let badge = view()
            .px(s.p(5.))
            .py(s.p(1.))
            .rounded(s.p(4.))
            .flex_none()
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
            .overflow_hidden()
            .flex_row()
            .items_center()
            .gap(s.p(5.))
            .rounded(s.p(4.))
            .accessibility_label(if open {
                "收起 AI 专线"
            } else {
                "展开 AI 专线"
            })
            .on_press(Ui::get().action(Message::ToggleAiPicker))
            .child(badge)
            .child(
                s.dyn_text(
                    move || {
                        let nd = ai_active_delay.get();
                        let sel_name = ai_selected_name.get();
                        match (ai_prof_name.as_deref(), sel_name.as_deref()) {
                            (Some(pname), Some(node_name)) => {
                                let suffix = if nd.ms.is_some() || nd.err.is_some() {
                                    format!(" · {}", format_delay(nd.ms, nd.err))
                                } else {
                                    String::new()
                                };
                                SharedString::from(format!("{pname} · {node_name}{suffix}"))
                            }
                            (Some(pname), None) => SharedString::from(format!("{pname} · 加载中…")),
                            _ => SharedString::from("跟随日常（可指定同订阅或独立订阅 AI 节点）"),
                        }
                    },
                    11.5,
                    if active_ai { p.text_primary } else { p.text_muted },
                    active_ai,
                )
                .flex_1()
                .min_w(px(0.))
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
                    "配置"
                },
                None,
                Message::ToggleAiPicker,
                open,
                true,
            ));
        view()
            .flex_none()
            .border_b(s.hairline())
            .border_b_color(p.border_subtle)
            .bg(if active_ai || open {
                p.surface_card
            } else {
                p.window_bg
            })
            .child(top)
    })
    .into_element()
}

fn ai_picker_overlay(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let open_sig = ui.observe(|a| a.ai_picker_open && !a.profiles.is_empty());
    let profile_header_state = ui.observe(|a| {
        (
            a.profiles
                .iter()
                .map(|p| (p.id.clone(), p.name.clone()))
                .collect::<Vec<_>>(),
            a.settings.ai_profile_id.clone(),
            a.settings.use_global_rules,
        )
    });
    let ai_profile_active = ui.observe(|a| a.settings.ai_profile_id.is_some());
    let ai_nodes_sig = ui.observe(|a| a.ai_nodes.clone());
    let ai_selected_name = ui.observe(|a| a.displayed_ai_node().map(|n| n.name.clone()));
    let ai_query = ui.observe(|a| a.ai_node_query.clone());
    let ai_sort = ui.observe(|a| a.ai_sort_by_delay);
    let ai_hide_dead = ui.observe(|a| a.ai_hide_dead);
    let ai_delays_sig = ui.observe_delays(|a| a.ai_delays.clone());
    let ai_progress_id = ui.observe_delays(|a| a.ai_delay_progress().map(|(id, _)| id));
    let ai_progress_sig = ui.observe_delays(|a| a.ai_delay_progress());
    let ai_has_delays = ui.observe_delays(|a| a.ai_delays.iter().any(|d| d.ms.is_some()));
    let ai_has_dead = ui.observe_delays(|a| a.ai_delays.iter().any(|d| d.err.is_some()));

    when(
        move || open_sig.get(),
        move || {
            // Keep profile chips in a tiny header `dynamic` while hoisting the search `input()`
            // and `virtual_list` outside so background profile refreshes, rule toggles, selection
            // changes, or 400ms latency ticks NEVER drop input focus or reset scroll position.
            let profile_section = dynamic(move || {
                let (profiles, ai_profile_id, use_global_rules) = profile_header_state.get();
                let active_ai = ai_profile_id.is_some();
                let mut prof_row = s.row(4.).flex_wrap().flex_none().child(chip(
                    s,
                    "跟随日常",
                    None,
                    Message::SetAiProfile(None),
                    ai_profile_id.is_none(),
                    true,
                ));
                for (prof_id, prof_name) in &profiles {
                    let selected = ai_profile_id.as_deref() == Some(prof_id.as_str());
                    prof_row = prof_row.child(chip(
                        s,
                        &truncate_visual(prof_name, 14),
                        None,
                        Message::SetAiProfile(Some(prof_id.clone())),
                        selected,
                        true,
                    ));
                }
                let mut head = view().flex_none().gap(s.p(5.)).child(prof_row);
                if active_ai && !use_global_rules {
                    head = head.child(
                        s.row(6.)
                            .flex_none()
                            .child(
                                s.text(
                                    "提示：当前已关闭「全局分流规则」，需开启后 AI 分流才生效",
                                    11.,
                                    p.warning,
                                    false,
                                )
                                .flex_1()
                                .min_w(px(0.)),
                            )
                            .child(chip(
                                s,
                                "立即开启",
                                None,
                                Message::ToggleGlobalRules,
                                true,
                                true,
                            )),
                    );
                }
                head
            });

            let controls_bar = when(
                move || ai_profile_active.get(),
                move || {
                    view().flex_none().child(dynamic(move || {
                        let n = ai_nodes_sig.with(|v| v.len());
                        let progress_id = ai_progress_id.get();
                        let busy = progress_id.is_some();
                        let sort = ai_sort.get();
                        let hide_dead = ai_hide_dead.get();
                        let has_d = ai_has_delays.get();
                        let has_dead = ai_has_dead.get();
                        s.row(5.)
                            .child(
                                s.dyn_text(
                                    move || {
                                        let count = ai_nodes_sig.with(|v| v.len());
                                        match ai_progress_sig.get() {
                                            Some((_, done)) => {
                                                format!("AI 出口节点 · 测速中 {done}/{count}")
                                            }
                                            None => format!("AI 出口节点 ({count})"),
                                        }
                                    },
                                    11.5,
                                    p.text_secondary,
                                    true,
                                )
                                .flex_1()
                                .min_w(px(0.))
                                .number_of_lines(1),
                            )
                            .child((n > 1 && !busy).then(|| {
                                chip(
                                    s,
                                    "选优",
                                    None,
                                    Message::SelectBestAiNode,
                                    false,
                                    true,
                                )
                            }))
                            .child(chip(
                                s,
                                if busy { "取消" } else { "测速" },
                                (!busy).then_some(I::LightningFill),
                                progress_id
                                    .map_or(Message::StartAiDelayTest, Message::CancelAiDelayTest),
                                false,
                                n > 0,
                            ))
                            .child((has_dead && !busy).then(|| {
                                chip(
                                    s,
                                    if hide_dead { "已隐藏超时" } else { "隐藏超时" },
                                    None,
                                    Message::ToggleAiHideDead,
                                    hide_dead,
                                    true,
                                )
                            }))
                            .child((has_d && !busy).then(|| {
                                chip(
                                    s,
                                    if sort { "按延迟" } else { "排序" },
                                    Some(if sort {
                                        I::SortAscendingFill
                                    } else {
                                        I::SortAscendingDuotone
                                    }),
                                    Message::ToggleAiSortByDelay,
                                    sort,
                                    true,
                                )
                            }))
                    }))
                },
            );

            let search_bar = when(
                move || ai_profile_active.get() && ai_nodes_sig.with(|v| v.len() > 6),
                move || {
                    s.row(6.)
                        .flex_none()
                        .child(s.image(I::MagnifyingGlassDuotone, 12.5, p.text_muted))
                        .child(s.field(
                            "筛选 AI 节点（名称 / 地区 / 协议）…",
                            ai_query,
                            Message::AiNodeSearchChanged,
                            None,
                        ))
                        .child(when(
                            move || !ai_query.get().is_empty(),
                            move || {
                                button()
                                    .w(s.p(22.))
                                    .accessibility_label("清除筛选")
                                    .on_press(Ui::get().action(Message::ClearAiNodeSearch))
                                    .child(s.image(I::XCircleFill, 13., p.text_muted))
                            },
                        ))
                },
            );

            let node_list = when(
                move || ai_profile_active.get(),
                move || {
                    let ai_rows = computed(move || {
                        let nodes = ai_nodes_sig.get();
                        let q = ai_query.with(|t| t.trim().to_lowercase());
                        let skip_dead = ai_hide_dead.get();
                        let by_delay = ai_sort.get();
                        let sel_name = if skip_dead { ai_selected_name.get() } else { None };
                        let ds_snap = (skip_dead || by_delay).then(|| ai_delays_sig.get());
                        let mut order: Vec<usize> = (0..nodes.len())
                            .filter(|&i| {
                                let node = &nodes[i];
                                if node.is_info_placeholder() {
                                    return false;
                                }
                                if skip_dead
                                    && sel_name.as_deref() != Some(node.name.as_str())
                                    && ds_snap
                                        .as_ref()
                                        .and_then(|ds| ds.get(i))
                                        .is_some_and(|nd| nd.err.is_some())
                                {
                                    return false;
                                }
                                q.is_empty()
                                    || node.name.to_lowercase().contains(&q)
                                    || node.region_code.to_lowercase().contains(&q)
                                    || node.protocol.to_lowercase().contains(&q)
                            })
                            .collect();
                        if by_delay && let Some(ref ds) = ds_snap {
                            order.sort_by_cached_key(|&i| {
                                let nd = ds.get(i).copied().unwrap_or_default();
                                (nd.ms.is_none(), nd.err.is_some(), nd.ms)
                            });
                        }
                        order
                    });
                    let ai_row_h = px(s.p(31.).0.round());
                    let ai_list_ref = element_ref();
                    let ai_sel_idx = computed(move || {
                        ai_selected_name.with(|sel| {
                            ai_nodes_sig.with(|nodes| {
                                ai_rows.with(|ord| {
                                    ord.iter().position(|&i| {
                                        nodes
                                            .get(i)
                                            .is_some_and(|n| sel.as_deref() == Some(n.name.as_str()))
                                    })
                                })
                            })
                        })
                    });
                    let ai_mounted = std::cell::Cell::new(false);
                    let list_ref_for_layout = ai_list_ref;
                    virtual_list(
                        move || ai_rows.with(|ord| ord.len()),
                        move |at| {
                            let real_idx =
                                computed(move || ai_rows.with(|ord| ord.get(at.index()).copied()));
                            let item = computed(move || {
                                real_idx.get().and_then(|i| {
                                    ai_nodes_sig.with(|nodes| nodes.get(i).cloned())
                                })
                            });
                            let delay_m = computed(move || {
                                real_idx
                                    .get()
                                    .map(|i| {
                                        ai_delays_sig.with(|ds| ds.get(i).copied().unwrap_or_default())
                                    })
                                    .unwrap_or_default()
                            });
                            let is_sel_m = computed(move || {
                                ai_selected_name.with(|sel| {
                                    item.with(|n| {
                                        n.as_ref()
                                            .is_some_and(|n| sel.as_deref() == Some(n.name.as_str()))
                                    })
                                })
                            });
                            let ui_btn = Ui::get();
                            view()
                                .h(ai_row_h)
                                .pb(s.p(3.))
                                .pr(s.p(9.))
                                .child(
                                    button()
                                        .h(s.p(28.))
                                        .w_full()
                                        .min_w(px(0.))
                                        .px(s.p(7.))
                                        .rounded(s.p(5.))
                                        .border(s.p(1.))
                                        .border_color(move || {
                                            if is_sel_m.get() {
                                                p.accent
                                            } else {
                                                p.border_subtle
                                            }
                                        })
                                        .bg(move || {
                                            if is_sel_m.get() {
                                                p.row_selected_bg
                                            } else {
                                                p.window_bg
                                            }
                                        })
                                        .flex_row()
                                        .items_center()
                                        .gap(s.p(5.))
                                        .hover(move |v| v.bg(p.surface_hover))
                                        .accessibility_label(move || {
                                            item.with(|n| {
                                                n.as_ref().map(|n| {
                                                    SharedString::from(format!("AI 节点 {}", n.name))
                                                })
                                            })
                                        })
                                        .on_press(move || {
                                            if let Some(name) = item
                                                .with_untracked(|n| n.as_ref().map(|n| n.name.clone()))
                                            {
                                                ui_btn.send(Message::SelectAiNode(name));
                                            }
                                        })
                                        .child(
                                            view()
                                                .w(s.p(24.))
                                                .h(s.p(16.))
                                                .rounded(s.p(3.))
                                                .flex_none()
                                                .bg(move || {
                                                    if is_sel_m.get() {
                                                        p.geo_active_bg
                                                    } else {
                                                        p.geo_bg
                                                    }
                                                })
                                                .items_center()
                                                .justify_center()
                                                .child(
                                                    s.dyn_text(
                                                        move || {
                                                            item.with(|n| {
                                                                n.as_ref()
                                                                    .map(|n| {
                                                                        if n.region_code == "GLOBAL" {
                                                                            SharedString::from("GL")
                                                                        } else {
                                                                            SharedString::from(
                                                                                n.region_code.clone(),
                                                                            )
                                                                        }
                                                                    })
                                                                    .unwrap_or_default()
                                                            })
                                                        },
                                                        10.,
                                                        p.geo_text,
                                                        true,
                                                    )
                                                    .text_color(move || {
                                                        if is_sel_m.get() {
                                                            p.geo_active_text
                                                        } else {
                                                            p.geo_text
                                                        }
                                                    }),
                                                ),
                                        )
                                        .child(
                                            s.dyn_text(
                                                move || {
                                                    item.with(|n| {
                                                        n.as_ref()
                                                            .map(|n| SharedString::from(n.name.clone()))
                                                            .unwrap_or_default()
                                                    })
                                                },
                                                11.5,
                                                p.text_secondary,
                                                false,
                                            )
                                            .text_color(move || {
                                                if is_sel_m.get() {
                                                    p.text_primary
                                                } else {
                                                    p.text_secondary
                                                }
                                            })
                                            .style_when(move || is_sel_m.get(), |st| {
                                                st.font_weight(FontWeight::BOLD)
                                            })
                                            .flex_1()
                                            .min_w(px(0.))
                                            .number_of_lines(1),
                                        )
                                        .child(
                                            s.dyn_text(
                                                move || {
                                                    item.with(|n| {
                                                        n.as_ref()
                                                            .map(|n| SharedString::from(n.protocol.clone()))
                                                            .unwrap_or_default()
                                                    })
                                                },
                                                10.,
                                                p.text_muted,
                                                false,
                                            )
                                            .flex_none(),
                                        )
                                        .child(
                                            view()
                                                .w(s.p(38.))
                                                .flex_none()
                                                .items_end()
                                                .child(
                                                    s.dyn_text(
                                                        move || {
                                                            let d = delay_m.get();
                                                            SharedString::from(format_delay(d.ms, d.err))
                                                        },
                                                        11.,
                                                        p.text_muted,
                                                        false,
                                                    )
                                                    .text_color(move || {
                                                        let d = delay_m.get();
                                                        delay_result_color(d.ms, d.err, p)
                                                    })
                                                    .style_when(
                                                        move || delay_m.get().ms.is_some(),
                                                        |st| st.font_weight(FontWeight::BOLD),
                                                    ),
                                                ),
                                        ),
                                )
                        },
                    )
                    .keys(move || {
                        ai_nodes_sig.with(|nodes| {
                            ai_rows.with(|ord| {
                                ord.iter()
                                    .filter_map(|&i| nodes.get(i))
                                    .map(|n| hash_key(&n.name))
                                    .collect::<Vec<_>>()
                            })
                        })
                    })
                    .on_layout(move |b: &nsh_core::Bounds<Points>| {
                        let vh = b.size.height.0;
                        if vh > 0.
                            && !ai_mounted.replace(true)
                            && let Some(i) = ai_sel_idx.get_untracked()
                            && (i + 1) as f32 * ai_row_h.0 > vh
                        {
                            request_animation_frame(move |_| {
                                if ai_sel_idx.get_untracked() == Some(i) {
                                    list_ref_for_layout.scroll_to_index(
                                        i as u32,
                                        nsh_core::geometry::Percentage(0.5),
                                        px(0.),
                                        false,
                                    );
                                }
                            });
                        }
                    })
                    .element_ref(&ai_list_ref)
                    .estimated_item_size(ai_row_h)
                    .empty(s.text("无匹配 AI 节点", 11.5, p.text_muted, false).p(s.p(8.)))
                    .h(move || {
                        let count = ai_nodes_sig.with(|v| v.len());
                        s.p(((count.min(5) as f32) * 31.).max(31.))
                    })
                    .flex_shrink(1.)
                    .min_h(ai_row_h)
                },
            );

            let sheet = view()
                .w_full()
                .flex_shrink(1.)
                .min_h(px(0.))
                .px(s.p(12.))
                .pb(s.p(8.))
                .pt(s.p(6.))
                .gap(s.p(5.))
                .bg(p.surface_card)
                .border_b(s.hairline())
                .border_b_color(p.border)
                .child(
                    s.text(
                        "选择处理 Claude / OpenAI / Gemini 的订阅（可选当前订阅，单独锁定美/日/新节点）",
                        11.,
                        p.text_muted,
                        false,
                    )
                    .flex_none(),
                )
                .child(profile_section)
                .child(controls_bar)
                .child(search_bar)
                .child(node_list);
            layer()
                .pb(s.p(28.))
                .child(
                    layer()
                        .bg(if p.is_dark {
                            rgb(0).opacity(0.46)
                        } else {
                            rgb(0x0f172a).opacity(0.20)
                        })
                        .on_press(Ui::get().action(Message::ToggleAiPicker)),
                )
                .child(sheet)
        },
    )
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
    let region_filter = ui.observe(|a| a.region_filter.clone());
    let hide_dead = ui.observe(|a| a.hide_dead_nodes);
    let nodes = ui.observe(|a| a.nodes.clone());
    let delays = ui.observe_delays(|a| a.node_delays.clone());
    let has_dead = ui.observe_delays(|a| a.node_delays.iter().any(|d| d.err.is_some()));
    let sort = ui.observe(|a| a.sort_by_delay);
    let favorites = ui.observe(|a| a.settings.favorite_nodes.clone());
    let fav_set_memo = computed(move || {
        favorites.with(|favs| favs.iter().cloned().collect::<HashSet<String>>())
    });
    let fav_only = ui.observe(|a| a.favorites_only);
    let selected = ui.observe(|a| a.displayed_node().map(|n| n.name.clone()));
    let ai_same_profile_node = ui.observe(|a| {
        if a.settings.ai_profile_id.is_some()
            && a.settings.ai_profile_id == a.settings.active_profile_id
        {
            a.displayed_ai_node().map(|n| n.name.clone())
        } else {
            None
        }
    });
    let scroll_tick = ui.observe(|a| a.scroll_to_active_tick);

    // Extract top regions present in the current subscription for 1-click region chips.
    let top_regions = computed(move || {
        let all = nodes.get();
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for n in all.iter() {
            if n.is_info_placeholder() || n.region_code == "GLOBAL" {
                continue;
            }
            *counts.entry(n.region_code.clone()).or_insert(0) += 1;
        }
        let mut list: Vec<(String, usize)> = counts.into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list.truncate(7);
        list
    });

    // Keep only indices for the filtered order; the model and the visible rows share one snapshot.
    // Crucially, when `sort_by_delay == false && !hide_dead`, this memo does NOT read `delays`, so
    // 2,500-node latency sweeps trigger ZERO re-filtering, ZERO re-sorting, and ZERO key-list rebuilds.
    let rows = computed(move || {
        let q = query.with(|text| text.trim().to_lowercase());
        let all = nodes.get();
        let fav_set = fav_set_memo.get();
        let only_fav = fav_only.get();
        let reg = region_filter.get();
        let skip_dead = hide_dead.get();
        let by_delay = sort.get();
        let sel_name = if skip_dead { selected.get() } else { None };
        let delays_snap = (by_delay || skip_dead).then(|| delays.get());
        let mut order: Vec<usize> = (0..all.len())
            .filter(|&i| {
                let n = &all[i];
                if only_fav && !fav_set.contains(&n.name) {
                    return false;
                }
                if let Some(ref r) = reg
                    && &n.region_code != r
                {
                    return false;
                }
                if skip_dead
                    && sel_name.as_deref() != Some(n.name.as_str())
                    && delays_snap
                        .as_ref()
                        .and_then(|d| d.get(i))
                        .is_some_and(|nd| nd.err.is_some())
                {
                    return false;
                }
                q.is_empty()
                    || n.name.to_lowercase().contains(&q)
                    || n.region_code.to_lowercase().contains(&q)
                    || n.protocol.to_lowercase().contains(&q)
            })
            .collect();
        if by_delay && let Some(ref d) = delays_snap {
            order.sort_by_cached_key(|&i| {
                let info = all[i].is_info_placeholder();
                let pinned = !info && fav_set.contains(&all[i].name);
                let nd = d.get(i).copied().unwrap_or_default();
                (info, !pinned, nd.ms.is_none(), nd.err.is_some(), nd.ms)
            });
        } else if !fav_set.is_empty() {
            // O(N) stable partition puts favorites first without O(N log N) sorting.
            let (mut pinned, rest): (Vec<_>, Vec<_>) = order
                .into_iter()
                .partition(|&i| !all[i].is_info_placeholder() && fav_set.contains(&all[i].name));
            pinned.extend(rest);
            order = pinned;
        }
        (all, order)
    });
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
    let scroll_y = std::rc::Rc::new(std::cell::Cell::new(0.0_f32));
    let viewport_h = std::rc::Rc::new(std::cell::Cell::new(0.0_f32));
    let reveal_if_needed = {
        let scroll_y = scroll_y.clone();
        let viewport_h = viewport_h.clone();
        move |i: usize| {
            let vh = viewport_h.get();
            if vh <= 0.0 {
                return;
            }
            let sy = scroll_y.get();
            let row_top = i as f32 * row_height.0;
            let row_bottom = (i + 1) as f32 * row_height.0;
            if row_top >= sy - 0.5 && row_bottom <= sy + vh + 0.5 {
                return;
            }
            if row_bottom <= vh {
                scroll_y.set(0.0);
                list_ref.scroll_to_offset(px(0.), false);
                return;
            }
            #[cfg(not(target_os = "android"))]
            if i + 1 == rows.with_untracked(|(_, order)| order.len()) {
                list_ref.scroll_to_end(false);
                return;
            }
            list_ref.scroll_to_index(i as u32, nsh_core::geometry::Percentage(0.5), px(0.), false);
        }
    };
    // Only auto-scroll on programmatic selection/profile changes — NEVER jump on direct pointer
    // clicks (`SelectNodeFromRow`), delay-sort toggles, or streaming speedtest ticks!
    let reveal_for_effect = reveal_if_needed.clone();
    effect(move || {
        let _tick = scroll_tick.get();
        if let Some(i) = idx.get_untracked() {
            reveal_for_effect(i);
        }
    });
    let list = virtual_list(
        move || rows.with(|(_, order)| order.len()),
        move |at| {
            // Build the row component skeleton ONCE per recycled cell and bind dynamic slots
            // reactively so `virtual_list` reuses mounted Button components across scrolls/ticks.
            let row_idx = computed(move || rows.with(|(_, order)| order.get(at.index()).copied()));
            let row = computed(move || {
                row_idx.get().and_then(|i| {
                    rows.with(|(all, _)| all.get(i).cloned())
                })
            });
            let delay = computed(move || {
                row_idx
                    .get()
                    .map(|i| delays.with(|d| d.get(i).copied().unwrap_or_default()))
                    .unwrap_or_default()
            });
            let is_info = computed(move || {
                row.with(|n| n.as_ref().is_some_and(|n| n.is_info_placeholder()))
            });
            let active = computed(move || {
                selected.with(|sel| {
                    row.with(|n| n.as_ref().is_some_and(|n| sel.as_ref() == Some(&n.name)))
                })
            });
            let is_fav = computed(move || {
                row.with(|n| {
                    n.as_ref()
                        .is_some_and(|n| fav_set_memo.with(|favs| favs.contains(&n.name)))
                })
            });
            let is_ai_node = computed(move || {
                ai_same_profile_node.with(|sel| {
                    row.with(|n| n.as_ref().is_some_and(|n| sel.as_ref() == Some(&n.name)))
                })
            });
            let ui_sel = Ui::get();
            let ui_ping = Ui::get();
            let ui_fav = Ui::get();
            let geo = view()
                .w(s.p(28.))
                .h(s.p(19.))
                .rounded(s.p(4.))
                .bg(move || if active.get() { p.geo_active_bg } else { p.geo_bg })
                .items_center()
                .justify_center()
                .child(
                    s.dyn_text(
                        move || {
                            if is_info.get() {
                                return SharedString::from("信息");
                            }
                            row.with(|n| {
                                n.as_ref()
                                    .map(|n| {
                                        if n.region_code == "GLOBAL" {
                                            SharedString::from("GL")
                                        } else {
                                            SharedString::from(n.region_code.clone())
                                        }
                                    })
                                    .unwrap_or_default()
                            })
                        },
                        10.5,
                        p.geo_text,
                        true,
                    )
                    .text_color(move || if active.get() { p.geo_active_text } else { p.geo_text }),
                );
            let content = s
                .row(7.)
                .flex_1()
                .min_w(px(0.))
                .pl(s.p(11.))
                .pr(s.p(4.))
                .child(geo.mr(s.p(1.)).flex_none())
                .child(
                    s.dyn_text(
                        move || {
                            row.with(|n| {
                                n.as_ref()
                                    .map(|n| SharedString::from(n.name.clone()))
                                    .unwrap_or_default()
                            })
                        },
                        12.5,
                        p.text_secondary,
                        false,
                    )
                    .text_color(move || {
                        if is_info.get() {
                            p.text_muted
                        } else if active.get() {
                            p.text_primary
                        } else {
                            p.text_secondary
                        }
                    })
                    .style_when(move || active.get(), |st| st.font_weight(FontWeight::BOLD))
                    .number_of_lines(1)
                    .flex_1()
                    .min_w(px(0.)),
                )
                .child(when(
                    move || is_ai_node.get(),
                    move || {
                        view()
                            .px(s.p(5.))
                            .py(s.p(1.5))
                            .rounded(s.p(4.))
                            .bg(p.geo_active_bg)
                            .flex_none()
                            .child(s.text("AI", 9.5, p.geo_active_text, true))
                    },
                ))
                .child(
                    view()
                        .px(s.p(6.))
                        .py(s.p(1.5))
                        .rounded(s.p(4.))
                        .bg(p.pill_bg)
                        .flex_none()
                        .child(s.dyn_text(
                            move || {
                                if is_info.get() {
                                    return SharedString::from("提示");
                                }
                                row.with(|n| {
                                    n.as_ref()
                                        .map(|n| SharedString::from(n.protocol.clone()))
                                        .unwrap_or_default()
                                })
                            },
                            10.,
                            p.text_muted,
                            false,
                        )),
                );
            let select_btn = button()
                .selected(move || active.get())
                .disabled(move || is_info.get())
                .accessibility_label(move || {
                    row.with(|n| n.as_ref().map(|n| SharedString::from(n.name.clone())))
                })
                .tooltip(
                    when(
                        move || {
                            row.with(|n| {
                                n.as_ref()
                                    .is_some_and(|n| is_visually_truncated(&n.name, 32))
                            })
                        },
                        move || {
                            s.dyn_text(
                                move || {
                                    row.with(|n| {
                                        n.as_ref()
                                            .map(|n| SharedString::from(n.name.clone()))
                                            .unwrap_or_default()
                                    })
                                },
                                11.5,
                                p.text_primary,
                                false,
                            )
                            .bg(p.surface_card)
                            .px(s.p(6.))
                            .py(s.p(2.))
                        },
                    )
                    .into_element(),
                )
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .flex_row()
                .items_center()
                .hover(move |v| v.bg(p.surface_hover))
                .on_press(move || {
                    if let Some(name) = row.with_untracked(|n| n.as_ref().map(|n| n.name.clone())) {
                        ui_sel.send(Message::SelectNodeFromRow(name));
                    }
                })
                .child(
                    view()
                        .h_full()
                        .w(s.p(3.))
                        .flex_none()
                        .bg(move || {
                            if active.get() {
                                p.accent
                            } else {
                                p.window_bg.opacity(0.)
                            }
                        }),
                )
                .child(content);
            // Clickable latency slot: click to ping just this node without switching active traffic!
            let delay_btn = button()
                .w(s.p(48.))
                .h_full()
                .px(s.p(4.))
                .items_end()
                .justify_center()
                .disabled(move || is_info.get())
                .accessibility_label("单节点测速")
                .hover(move |v| v.bg(p.surface_hover))
                .on_press(move || {
                    if let Some(name) = row.with_untracked(|n| n.as_ref().map(|n| n.name.clone())) {
                        ui_ping.send(Message::PingSingleNode(name));
                    }
                })
                .child(
                    s.dyn_text(
                        move || {
                            if is_info.get() {
                                return SharedString::default();
                            }
                            let d: NodeDelay = delay.get();
                            SharedString::from(format_delay(d.ms, d.err))
                        },
                        11.5,
                        p.text_muted,
                        false,
                    )
                    .text_color(move || {
                        let d = delay.get();
                        delay_result_color(d.ms, d.err, p)
                    })
                    .style_when(
                        move || {
                            let d = delay.get();
                            d.ms.is_some() || d.err.is_some()
                        },
                        |st| st.font_weight(FontWeight::BOLD),
                    ),
                );
            let fav_btn = button()
                .w(s.p(28.))
                .h_full()
                .mr(s.p(6.))
                .items_center()
                .justify_center()
                .disabled(move || is_info.get())
                .accessibility_label(move || {
                    Some(SharedString::from(if is_fav.get() {
                        "取消收藏节点"
                    } else {
                        "收藏节点"
                    }))
                })
                .hover(move |v| v.bg(p.surface_hover))
                .on_press(move || {
                    if let Some(name) = row.with_untracked(|n| n.as_ref().map(|n| n.name.clone())) {
                        ui_fav.send(Message::ToggleFavoriteNode(name));
                    }
                })
                .child(
                    s.image(I::HeartDuotone, 13., p.text_muted)
                        .text_color(move || {
                            if is_info.get() {
                                p.text_muted.opacity(0.15)
                            } else if is_fav.get() {
                                p.danger
                            } else {
                                p.text_muted.opacity(0.45)
                            }
                        }),
                );
            view()
                .h(row_height)
                .border_b(s.hairline())
                .border_b_color(p.border_subtle)
                .flex_row()
                .items_center()
                .bg(move || if active.get() { p.row_selected_bg } else { p.window_bg })
                .child(select_btn)
                .child(delay_btn)
                .child(fav_btn)
        },
    )
    .keys(move || {
        rows.with(|(all, order)| {
            order
                .iter()
                .map(|&i| hash_key(&all[i].name))
                .collect::<Vec<_>>()
        })
    });
    // For deep selections (e.g. row 2499 of 2500), position near the target before the first frame
    // so mounting never flashes row 0; for page-1 selections (i < 12), start at offset 0 so row 0
    // is never half-sliced, and let `on_layout` reveal if the window happens to be extra short.
    let list = match idx.get_untracked() {
        Some(i) if i >= 6 && i + 1 == rows.with_untracked(|(_, order)| order.len()) => {
            list.initial_scroll_at_end()
        }
        Some(i) if i >= 12 => list.initial_scroll_index(i.saturating_sub(3)),
        _ => list,
    };
    let list = {
        // Scroll once with the measured viewport only when the active node starts below page 1.
        let mounted = std::cell::Cell::new(false);
        let scroll_y_on_scroll = scroll_y.clone();
        let viewport_h_on_scroll = viewport_h.clone();
        let viewport_h_on_layout = viewport_h.clone();
        list.on_scroll(move |e: &nsh_core::element::ScrollEvent| {
            scroll_y_on_scroll.set(e.offset.y.0);
            if e.size.height.0 > 0. {
                viewport_h_on_scroll.set(e.size.height.0);
            }
        })
        .on_layout(move |b: &nsh_core::Bounds<Points>| {
            if b.size.height.0 > 0. {
                viewport_h_on_layout.set(b.size.height.0);
                if !mounted.replace(true)
                    && let Some(i) = idx.get_untracked()
                {
                    let reveal_on_mount = reveal_if_needed.clone();
                    request_animation_frame(move |_| {
                        if idx.get_untracked() == Some(i) {
                            reveal_on_mount(i);
                        }
                    });
                }
            }
        })
    };
    let list = list.element_ref(&list_ref)
        .estimated_item_size(row_height)
        .empty(s.text("无匹配节点", 12., p.text_muted, false).p(s.p(12.)))
        .flex_1();
    let region_bar = dynamic(move || {
        let regs = top_regions.get();
        let dead = has_dead.get();
        let active_reg = region_filter.get();
        let hiding_dead = hide_dead.get();
        if regs.len() < 2 && !dead {
            return None;
        }
        let mut row = s.row(4.).px(s.p(14.)).pb(s.p(4.)).flex_wrap();
        if regs.len() >= 2 {
            row = row.child(chip(
                s,
                "全部",
                None,
                Message::SetRegionFilter(None),
                active_reg.is_none(),
                true,
            ));
            for (code, cnt) in regs {
                let sel = active_reg.as_deref() == Some(code.as_str());
                let lbl = format!("{code} {cnt}");
                row = row.child(chip(
                    s,
                    &lbl,
                    None,
                    Message::SetRegionFilter(Some(code)),
                    sel,
                    true,
                ));
            }
        }
        if dead {
            row = row.child(chip(
                s,
                if hiding_dead { "已隐藏超时" } else { "隐藏超时" },
                None,
                Message::ToggleHideDeadNodes,
                hiding_dead,
                true,
            ));
        }
        Some(row)
    });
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
        .child(region_bar)
        .child(list)
}
