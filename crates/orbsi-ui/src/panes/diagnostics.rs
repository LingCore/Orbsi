use super::{banner, chip, header};
#[cfg(not(target_os = "android"))]
use super::export_button;
use crate::{
    app::{DiagFilter, Message},
    controls::{Style, scroll_body},
    desktop::Ui,
    format::{format_bytes, truncate_visual},
    icons::PhosphorIcon as I,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::{ProxyMode, UserRuleAction, UserRuleKind, extract_target_host};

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
            a.diag_paused,
        )
    });
    let selected_id = ui.observe(|a| a.diag_selected_id.clone());
    let rules_open_sig = ui.observe(|a| a.user_rules_open);
    let rules_state = ui.observe(|a| {
        (
            a.settings.user_rules.clone(),
            a.user_rule_kind,
            a.user_rule_action,
            a.has_dedicated_ai_outlet(),
            a.displayed_mode(),
        )
    });
    let rule_draft = ui.observe(|a| a.user_rule_draft.clone());
    let tester_open_sig = ui.observe(|a| a.rule_tester_open);
    let tester_query = ui.observe(|a| a.rule_test_query.clone());
    let tester_result = ui.observe(|a| a.rule_test_result.clone());
    let query = ui.observe(|a| a.diag_query.clone());
    let rows = computed(move || {
        let (all, _, _, filter, _, _) = state.get();
        let q = query.with(|t| t.trim().to_lowercase());
        let indices: Vec<usize> = (0..all.len())
            .filter(|&i| {
                let c = &all[i];
                let pass_filter = match filter {
                    DiagFilter::All => true,
                    DiagFilter::Ai => c.is_ai,
                    DiagFilter::Proxy => !c.is_direct && !c.is_reject,
                    DiagFilter::Direct => c.is_direct,
                    DiagFilter::Reject => c.is_reject,
                };
                if !pass_filter {
                    return false;
                }
                q.is_empty()
                    || c.target.to_lowercase().contains(&q)
                    || c.sniff_host.to_lowercase().contains(&q)
                    || c.dst_ip.to_lowercase().contains(&q)
                    || c.rule.to_lowercase().contains(&q)
                    || c.outbound.to_lowercase().contains(&q)
                    || c.process.to_lowercase().contains(&q)
            })
            .collect();
        (all, indices)
    });

    let toolbar_controls = dynamic(move || {
        let (all, loading, _, filter, connected, paused) = state.get();
        let rules_open = rules_open_sig.get();
        let tester_open = tester_open_sig.get();
        let (user_rules, _, _, _, _) = rules_state.get();
        let direct = all.iter().filter(|c| c.is_direct).count();
        let reject = all.iter().filter(|c| c.is_reject).count();
        let ai_n = all.iter().filter(|c| c.is_ai).count();
        let proxy = all.len().saturating_sub(direct + reject);
        let active_n = all.iter().filter(|c| c.is_active).count();
        let stats = if connected {
            let suffix = if paused { " · 已暂停" } else { "" };
            if ai_n > 0 {
                format!(
                    "记录 {} (活动 {active_n}) · AI {ai_n} · 代理 {proxy} · 直连 {direct} · 拦截 {reject}{suffix}",
                    all.len()
                )
            } else {
                format!(
                    "记录 {} (活动 {active_n}) · 代理 {proxy} · 直连 {direct} · 拦截 {reject}{suffix}",
                    all.len()
                )
            }
        } else {
            "未连接 · 连接后可查看实时命中，也可使用「规则测试」离线检查域名分流".to_string()
        };
        let mut filter_row = s.row(4.).flex_wrap();
        for f in [
            DiagFilter::All,
            DiagFilter::Ai,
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
        let rules_label = if user_rules.is_empty() {
            "自定义规则".to_string()
        } else {
            format!("自定义规则 ({})", user_rules.len())
        };
        let actions = s
            .row(5.)
            .flex_wrap()
            .child(chip(
                s,
                if loading { "刷新中" } else { "刷新" },
                Some(I::ArrowsClockwiseDuotone),
                Message::RefreshDiagnostics,
                false,
                connected && !loading,
            ))
            .child(connected.then(|| {
                chip(
                    s,
                    if paused { "继续" } else { "暂停" },
                    None,
                    Message::ToggleDiagPause,
                    paused,
                    true,
                )
            }))
            .child(connected.then(|| {
                chip(
                    s,
                    "刷 DNS",
                    None,
                    Message::FlushDnsCache,
                    false,
                    true,
                )
            }))
            .child(connected.then(|| {
                chip(
                    s,
                    "全部断开",
                    Some(I::TrashDuotone),
                    Message::CloseAllDiagConnections,
                    false,
                    active_n > 0,
                )
            }))
            .child(chip(
                s,
                "规则测试",
                Some(I::MagnifyingGlassDuotone),
                Message::ToggleRuleTester,
                tester_open,
                true,
            ))
            .child(chip(
                s,
                &rules_label,
                Some(I::SlidersHorizontalDuotone),
                Message::ToggleUserRulesDrawer,
                rules_open || !user_rules.is_empty(),
                true,
            ))
            .child(chip(
                s,
                "复制诊断",
                None,
                Message::CopyDiagnosticSummary,
                false,
                true,
            ));
        #[cfg(not(target_os = "android"))]
        let actions = actions
            .child(connected.then(|| {
                chip(
                    s,
                    "重新连接",
                    None,
                    Message::Network(crate::app::network::Action::Reconnect),
                    false,
                    true,
                )
            }))
            .child(export_button(s));
        view()
            .gap(s.p(6.))
            .child(s.text(stats, 11.5, p.text_secondary, true))
            .child(actions)
            .child(filter_row)
    });
    // Keep the search input outside the 2-second polling `dynamic` so focus and IME composition
    // stay intact while live connection stats refresh.
    let toolbar = view()
        .px(s.p(14.))
        .pt(s.p(8.))
        .pb(s.p(8.))
        .gap(s.p(6.))
        .border_b(s.hairline())
        .border_b_color(p.border_subtle)
        .child(toolbar_controls)
        .child(
            s.row(6.)
                .child(s.image(I::MagnifyingGlassDuotone, 14., p.text_muted))
                .child(s.field(
                    "筛选域名 / 进程 / 规则 / 出口…",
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
        );

    // Hoisted offline domain route tester drawer: keeps its `input()` outside all 2s poll dynamics.
    let rule_tester = when(
        move || tester_open_sig.get(),
        move || {
            let result_view = dynamic(move || match tester_result.get() {
                None => s
                    .text(
                        "输入任意域名或 URL（如 gemini.google.com / nas.ts.net），即时检查当前出口、DNS 与 QUIC 443 策略",
                        11.,
                        p.text_muted,
                        false,
                    )
                    .into_element(),
                Some(Err(err)) => s.text(err, 11.5, p.danger, false).into_element(),
                Some(Ok(sim)) => {
                    let (fg, bg) = if sim.is_reject {
                        (p.danger, p.danger_soft)
                    } else if sim.is_direct {
                        (p.success, p.success_soft)
                    } else if sim.is_ai {
                        (p.geo_active_text, p.geo_active_bg)
                    } else {
                        (p.accent, p.accent_soft)
                    };
                    let quic_txt = if sim.quic_blocked {
                        "QUIC 443：已拦截（自动回退 TCP/H2 防断流）"
                    } else {
                        "QUIC 443：放行"
                    };
                    view()
                        .gap(s.p(4.))
                        .px(s.p(8.))
                        .py(s.p(6.))
                        .rounded(s.p(6.))
                        .bg(p.window_bg)
                        .child(
                            s.row(6.)
                                .min_w(px(0.))
                                .child(
                                    view()
                                        .px(s.p(6.))
                                        .py(s.p(1.5))
                                        .rounded(s.p(4.))
                                        .flex_none()
                                        .bg(bg)
                                        .child(s.text(sim.outlet, 10.5, fg, true)),
                                )
                                .child(
                                    s.text(sim.host, 12., p.text_primary, true)
                                        .flex_1()
                                        .min_w(px(0.))
                                        .number_of_lines(1),
                                ),
                        )
                        .child(s.text(
                            format!("命中：{}", sim.matched_rule),
                            11.,
                            p.text_secondary,
                            false,
                        ))
                        .child(s.text(
                            format!("DNS：{} · {quic_txt}", sim.dns_policy),
                            10.5,
                            p.text_muted,
                            false,
                        ))
                        .into_element()
                }
            });
            let card = s
                .card()
                .px(s.p(10.))
                .py(s.p(8.))
                .gap(s.p(6.))
                .child(s.text(
                    "分流与 DNS 规则测试（实时联动当前代理模式与自定义规则）",
                    11.,
                    p.text_secondary,
                    true,
                ))
                .child(
                    s.row(6.)
                        .child(s.field(
                            "输入域名测试分流（如 gemini.google.com）…",
                            tester_query,
                            Message::RuleTestQueryChanged,
                            Some(Message::RunRuleTest),
                        ))
                        .child(s.action(
                            "测试",
                            None,
                            Message::RunRuleTest,
                            28.,
                            12.,
                            true,
                            true,
                        )),
                )
                .child(result_view);
            view()
                .px(s.p(14.))
                .py(s.p(6.))
                .border_b(s.hairline())
                .border_b_color(p.border_subtle)
                .child(card)
        },
    );

    let rules_drawer = when(
        move || rules_open_sig.get(),
        move || {
            let selectors = dynamic(move || {
                let (_, kind, action, has_ai, mode) = rules_state.get();
                let kinds: &[UserRuleKind] = if cfg!(target_os = "android") {
                    &[
                        UserRuleKind::DomainSuffix,
                        UserRuleKind::Domain,
                        UserRuleKind::IpCidr,
                    ]
                } else {
                    &[
                        UserRuleKind::DomainSuffix,
                        UserRuleKind::Domain,
                        UserRuleKind::ProcessName,
                        UserRuleKind::IpCidr,
                    ]
                };
                let mut kind_row = s.row(4.).flex_wrap();
                for &k in kinds {
                    kind_row = kind_row.child(chip(
                        s,
                        k.label_zh(),
                        None,
                        Message::UserRuleKindChanged(k),
                        kind == k,
                        true,
                    ));
                }
                let mut action_row = s.row(4.).flex_wrap();
                for a in [
                    UserRuleAction::Direct,
                    UserRuleAction::Proxy,
                    UserRuleAction::Ai,
                    UserRuleAction::Reject,
                ] {
                    if a == UserRuleAction::Ai && !has_ai {
                        continue;
                    }
                    action_row = action_row.child(chip(
                        s,
                        a.label_zh(),
                        None,
                        Message::UserRuleActionChanged(a),
                        action == a,
                        true,
                    ));
                }
                let mut wrap = view().gap(s.p(6.)).child(kind_row).child(action_row);
                if mode == ProxyMode::Direct {
                    wrap = wrap.child(s.text(
                        "提示：当前为「直连」模式，自定义规则将在切回「规则」或「全局」模式后生效",
                        10.5,
                        p.warning,
                        false,
                    ));
                }
                wrap
            });
            let rule_list = dynamic(move || {
                let (rules, _, _, _, _) = rules_state.get();
                if rules.is_empty() {
                    return s
                        .text(
                            "暂无自定义规则 · 点击下方任意连接行也可一键添加",
                            11.,
                            p.text_muted,
                            false,
                        )
                        .into_element();
                }
                let mut list_col = view().gap(s.p(4.));
                for (idx, r) in rules.iter().enumerate() {
                    let (fg, bg) = if !r.enabled {
                        (p.text_muted, p.pill_bg)
                    } else {
                        match r.action {
                            UserRuleAction::Direct => (p.success, p.success_soft),
                            UserRuleAction::Proxy => (p.accent, p.accent_soft),
                            UserRuleAction::Ai => (p.geo_active_text, p.geo_active_bg),
                            UserRuleAction::Reject => (p.danger, p.danger_soft),
                        }
                    };
                    list_col = list_col.child(
                        s.row(5.)
                            .min_w(px(0.))
                            .px(s.p(6.))
                            .py(s.p(3.))
                            .rounded(s.p(5.))
                            .bg(p.window_bg)
                            .child(
                                view()
                                    .px(s.p(5.))
                                    .py(s.p(1.))
                                    .rounded(s.p(4.))
                                    .flex_none()
                                    .bg(bg)
                                    .child(s.text(r.action.label_zh(), 10., fg, true)),
                            )
                            .child(
                                s.text(r.kind.label_zh(), 10.5, p.text_muted, false)
                                    .flex_none(),
                            )
                            .child(
                                s.text(
                                    &r.value,
                                    11.5,
                                    if r.enabled { p.text_primary } else { p.text_muted },
                                    r.enabled,
                                )
                                .flex_1()
                                .min_w(px(0.))
                                .number_of_lines(1),
                            )
                            .child(chip(
                                s,
                                if r.enabled { "启用" } else { "已暂停" },
                                None,
                                Message::ToggleUserRuleEnabled(idx),
                                r.enabled,
                                true,
                            ))
                            .child(
                                button()
                                    .w(s.p(20.))
                                    .h(s.p(20.))
                                    .flex_none()
                                    .rounded(s.p(4.))
                                    .items_center()
                                    .justify_center()
                                    .hover(move |v| v.bg(p.surface_hover))
                                    .accessibility_label(format!("删除规则 {}", r.value))
                                    .on_press(Ui::get().action(Message::RemoveUserRule(idx)))
                                    .child(s.image(I::XRegular, 11., p.text_muted)),
                            ),
                    );
                }
                list_col.into_element()
            });
            let card = s
                .card()
                .px(s.p(10.))
                .py(s.p(8.))
                .gap(s.p(6.))
                .child(s.text(
                    "自定义规则优先于全局规则 · 支持临时暂停/启用，修改热生效",
                    11.,
                    p.text_muted,
                    false,
                ))
                .child(selectors)
                .child(s.dyn_text(
                    move || {
                        let (_, kind, _, _, _) = rules_state.get();
                        match kind {
                            UserRuleKind::DomainSuffix => "例如 example.com（匹配该域名及子域名）",
                            UserRuleKind::Domain => "例如 api.example.com（仅匹配精确域名）",
                            UserRuleKind::ProcessName => "例如 curl / WeChat / Code（区分大小写）",
                            UserRuleKind::IpCidr => "例如 10.0.0.0/8 或 1.2.3.4",
                        }
                    },
                    10.5,
                    p.text_muted,
                    false,
                ))
                .child(
                    s.row(6.)
                        .child(s.field(
                            "输入域名、进程名或 IP/CIDR…",
                            rule_draft,
                            Message::UserRuleDraftChanged,
                            Some(Message::SubmitUserRule),
                        ))
                        .child(s.action(
                            "添加",
                            None,
                            Message::SubmitUserRule,
                            28.,
                            12.,
                            true,
                            true,
                        )),
                )
                .child(rule_list);
            view()
                .px(s.p(14.))
                .py(s.p(6.))
                .border_b(s.hairline())
                .border_b_color(p.border_subtle)
                .child(card)
        },
    );

    let list_body = dynamic(move || {
        let (all, indices) = rows.get();
        let (_, loading, err, _, connected, _) = state.get();
        let (_, _, _, has_ai, _) = rules_state.get();
        let sel = selected_id.get();
        if indices.is_empty() {
            let msg = if !connected && !cfg!(target_os = "android") {
                "断网或重启后仍可导出近期日志。压缩包保存在下载文件夹，不会自动上传。".to_string()
            } else if let Some(err) = err {
                err
            } else if loading {
                "正在读取活动连接…".to_string()
            } else if !connected {
                "连接后可在此查看实时分流，并点击任意连接一键调整规则".to_string()
            } else {
                "暂无匹配的活动连接（浏览网页后将自动刷新）".to_string()
            };
            return view()
                .w_full()
                .child(s.text(msg, 12., p.text_muted, false).p(s.p(16.)))
                .into_element();
        }
        let shown = indices.len().min(80);
        let mut col = view().w_full();
        for &idx in indices.iter().take(shown) {
            let c = &all[idx];
            let expanded = sel.as_deref() == Some(c.id.as_str());
            let (out_fg, out_bg) = if c.is_reject {
                (p.danger, p.danger_soft)
            } else if c.is_direct {
                (p.success, p.success_soft)
            } else if c.is_ai {
                (p.geo_active_text, p.geo_active_bg)
            } else {
                (p.accent, p.accent_soft)
            };
            let status_txt = if c.is_active {
                format!("↓{} ↑{}", format_bytes(c.download), format_bytes(c.upload))
            } else if c.is_reject {
                "已拦截".to_string()
            } else {
                "已结束".to_string()
            };
            let row_btn = button()
                .w_full()
                .min_w(px(0.))
                .px(s.p(14.))
                .py(s.p(7.))
                .gap(s.p(3.))
                .items_stretch()
                .bg(if expanded { p.row_selected_bg } else { p.window_bg })
                .hover(move |v| v.bg(p.surface_hover))
                .accessibility_label(format!("{} {}", c.target, c.outbound))
                .on_press(Ui::get().action(Message::SelectDiagRow(Some(c.id.clone()))))
                .child(
                    s.row(5.)
                        .min_w(px(0.))
                        .child(
                            s.text(&c.target, 12., p.text_primary, true)
                                .flex_1()
                                .min_w(px(0.))
                                .number_of_lines(1),
                        )
                        .child((!c.process.is_empty()).then(|| {
                            view()
                                .px(s.p(5.))
                                .py(s.p(1.))
                                .rounded(s.p(4.))
                                .flex_none()
                                .bg(p.pill_bg)
                                .child(s.text(
                                    truncate_visual(&c.process, 12),
                                    10.,
                                    p.text_secondary,
                                    false,
                                ))
                        }))
                        .child(
                            view()
                                .px(s.p(5.))
                                .py(s.p(1.))
                                .rounded(s.p(4.))
                                .flex_none()
                                .bg(p.pill_bg)
                                .child(s.text(&c.network, 10., p.text_muted, false)),
                        )
                        .child(c.is_ai.then(|| {
                            view()
                                .px(s.p(4.5))
                                .py(s.p(1.))
                                .rounded(s.p(4.))
                                .flex_none()
                                .bg(p.geo_active_bg)
                                .child(s.text("AI", 9.5, p.geo_active_text, true))
                        }))
                        .child(
                            view()
                                .px(s.p(5.))
                                .py(s.p(1.))
                                .rounded(s.p(4.))
                                .flex_none()
                                .bg(out_bg)
                                .child(s.text(
                                    truncate_visual(&c.outbound, 12),
                                    10.,
                                    out_fg,
                                    true,
                                )),
                        ),
                )
                .child(
                    s.row(6.)
                        .min_w(px(0.))
                        .child(
                            s.text(&c.rule, 11., p.text_muted, false)
                                .flex_1()
                                .min_w(px(0.))
                                .number_of_lines(1),
                        )
                        .child(
                            s.text(
                                status_txt,
                                11.,
                                if !c.is_active && c.is_reject {
                                    p.danger
                                } else {
                                    p.text_muted
                                },
                                !c.is_active && c.is_reject,
                            )
                            .flex_none(),
                        ),
                );
            let mut item_wrap = view()
                .border_b(s.hairline())
                .border_b_color(p.border_subtle)
                .child(row_btn);
            if expanded {
                let host = extract_target_host(&c.target);
                let is_ip = host.parse::<std::net::IpAddr>().is_ok();
                let rule_kind = if is_ip {
                    UserRuleKind::IpCidr
                } else {
                    UserRuleKind::DomainSuffix
                };
                let mut detail_box = view()
                    .px(s.p(14.))
                    .pt(s.p(2.))
                    .pb(s.p(4.))
                    .gap(s.p(2.))
                    .bg(p.row_selected_bg)
                    .child(s.text(
                        format!("目标：{}", c.target),
                        10.5,
                        p.text_secondary,
                        false,
                    ));
                if !c.sniff_host.is_empty() && !c.sniff_host.eq_ignore_ascii_case(&c.host) {
                    detail_box = detail_box.child(s.text(
                        format!("嗅探 SNI：{}", c.sniff_host),
                        10.5,
                        p.text_muted,
                        false,
                    ));
                }
                if !c.dst_ip.is_empty() {
                    detail_box = detail_box.child(s.text(
                        format!("目标 IP：{}", c.dst_ip),
                        10.5,
                        p.text_muted,
                        false,
                    ));
                }
                if !c.chains.is_empty() {
                    let chain_str = c
                        .chains
                        .iter()
                        .rev()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" → ");
                    detail_box = detail_box.child(s.text(
                        format!("完整链路：{chain_str}"),
                        10.5,
                        p.text_secondary,
                        false,
                    ));
                }
                item_wrap = item_wrap.child(detail_box);
                let mut bar = s
                    .row(4.)
                    .flex_wrap()
                    .px(s.p(14.))
                    .pb(s.p(8.))
                    .pt(s.p(2.))
                    .bg(p.row_selected_bg);
                if !host.is_empty() {
                    bar = bar
                        .child(chip(
                            s,
                            "设为直连",
                            None,
                            Message::QuickRouteRule {
                                kind: rule_kind,
                                value: host.clone(),
                                action: UserRuleAction::Direct,
                            },
                            false,
                            true,
                        ))
                        .child(chip(
                            s,
                            "设为代理",
                            None,
                            Message::QuickRouteRule {
                                kind: rule_kind,
                                value: host.clone(),
                                action: UserRuleAction::Proxy,
                            },
                            false,
                            true,
                        ))
                        .child(has_ai.then(|| {
                            chip(
                                s,
                                "走 AI 专线",
                                None,
                                Message::QuickRouteRule {
                                    kind: rule_kind,
                                    value: host.clone(),
                                    action: UserRuleAction::Ai,
                                },
                                false,
                                true,
                            )
                        }))
                        .child(chip(
                            s,
                            "拦截",
                            None,
                            Message::QuickRouteRule {
                                kind: rule_kind,
                                value: host.clone(),
                                action: UserRuleAction::Reject,
                            },
                            false,
                            true,
                        ));
                }
                if !c.process.is_empty() && !cfg!(target_os = "android") {
                    bar = bar.child(chip(
                        s,
                        &format!("绕过 {}", truncate_visual(&c.process, 10)),
                        None,
                        Message::QuickRouteRule {
                            kind: UserRuleKind::ProcessName,
                            value: c.process.clone(),
                            action: UserRuleAction::Direct,
                        },
                        false,
                        true,
                    ));
                }
                if c.is_active {
                    bar = bar.child(chip(
                        s,
                        "断开",
                        Some(I::TrashDuotone),
                        Message::CloseDiagConnection(c.id.clone()),
                        false,
                        true,
                    ));
                }
                bar = bar.child(chip(
                    s,
                    "复制目标",
                    None,
                    Message::CopyDiagHost(if host.is_empty() {
                        c.target.clone()
                    } else {
                        host
                    }),
                    false,
                    true,
                ));
                item_wrap = item_wrap.child(bar);
            }
            col = col.child(item_wrap);
        }
        if indices.len() > shown {
            col = col.child(
                s.text(
                    format!("已展示前 {shown} / {} 条，可使用上方搜索精确筛选", indices.len()),
                    11.,
                    p.text_muted,
                    false,
                )
                .px(s.p(14.))
                .py(s.p(10.)),
            );
        }
        col.into_element()
    });
    // Keep the scroll container outside `list_body` and `rules_drawer`'s input so 2s connection
    // polls, typing in `rule_draft`, or expanding rows never snap the viewport or drop focus, while
    // custom rules and live connections scroll together cleanly at any window height.
    let list = scroll_body(
        s,
        view()
            .child(rule_tester)
            .child(rules_drawer)
            .child(list_body),
    );

    let pane_header = header(s, "连接与分流");
    view()
        .flex_1()
        .min_h(px(0.))
        .child(pane_header)
        .child(banner(s, false))
        .child(toolbar)
        .child(list)
        .into_element()
}
