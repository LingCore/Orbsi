use super::{banner, chip, header, heading};
use crate::{
    app::Message,
    controls::{Style, scroll_body, spacer},
    desktop::Ui,
    format::{
        relative_time_zh, subscription_expiry, subscription_quota, subscription_quota_ratio,
        truncate_visual,
    },
    icons::PhosphorIcon as I,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::ProfileSource;

pub(super) const UA_PRESETS: [(&str, Option<&str>); 5] = [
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
    let pending_dl = ui.observe(|a| a.pending_deep_link.clone());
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
    let editing_meta = ui.observe(|a| {
        let id = a.editing_profile_id.as_deref()?;
        let prof = a.profiles.iter().find(|p| p.id == id)?;
        match &prof.source {
            ProfileSource::Url { url, user_agent } => Some((
                prof.name.clone(),
                true,
                url.clone(),
                user_agent.clone().unwrap_or_default(),
            )),
            ProfileSource::LocalFile { .. } => Some((prof.name.clone(), false, String::new(), String::new())),
        }
    });
    let confirm_delete = ui.observe(|a| a.confirm_delete_profile_id.clone());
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
        .child(
            s.row(6.)
                .child(heading(s, I::LinkSimpleDuotone, "订阅链接 / 节点 / 配置"))
                .child(spacer())
                .child(dynamic(move || {
                    chip(
                        s,
                        "从剪贴板导入",
                        None,
                        Message::ImportFromClipboard,
                        false,
                        !busy.get(),
                    )
                })),
        )
        .child(
            s.row(7.)
                .child(s.field(
                    "粘贴订阅链接、clash://、节点 URI 或 YAML…",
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
                    if cfg!(target_os = "android") {
                        "支持 Clash / Mihomo .yaml 与 .yml 文件"
                    } else {
                        "支持 .yaml / .yml 文件，也可直接拖放至窗口导入"
                    },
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
    // Hoist the profile editor inputs OUTSIDE `saved`'s `dynamic(...)` so background subscription
    // refreshes or busy ticks never destroy active `input()` elements mid-typing.
    let edit_panel = when(
        move || editing_id.with(|id| id.is_some()),
        move || {
            let url_fields = when(
                move || editing_meta.with(|m| m.as_ref().is_some_and(|t| t.1)),
                move || {
                    view()
                        .gap(s.p(5.))
                        .child(
                            view()
                                .gap(s.p(2.))
                                .child(s.text("订阅链接 (URL)", 11., p.text_muted, false))
                                .child(s.field(
                                    "https://…（修改后保存将立即更新该订阅）",
                                    edit_url,
                                    Message::EditProfileUrlChanged,
                                    Some(Message::SaveEditProfile),
                                )),
                        )
                        .child(
                            view()
                                .gap(s.p(2.))
                                .child(s.text("自动更新间隔", 11., p.text_muted, false))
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
                                })),
                        )
                        .child(
                            view()
                                .gap(s.p(3.))
                                .child(
                                    view()
                                        .gap(s.p(2.))
                                        .child(s.text(
                                            "单条订阅 User-Agent（留空沿用全局默认）",
                                            11.,
                                            p.text_muted,
                                            false,
                                        ))
                                        .child(s.field(
                                            "留空使用全局默认 UA…",
                                            edit_ua,
                                            Message::EditProfileUaChanged,
                                            Some(Message::SaveEditProfile),
                                        )),
                                )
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
                                })),
                        )
                },
            );
            let editor_ref = element_ref();
            let revealed = std::cell::Cell::new(false);
            let ref_for_layout = editor_ref;
            s.card()
                .px(s.p(12.))
                .py(s.p(10.))
                .gap(s.p(6.))
                .border_color(p.accent)
                .child(
                    s.row(6.)
                        .child(s.image(I::SlidersHorizontalDuotone, 14., p.accent))
                        .child(
                            s.dyn_text(
                                move || {
                                    editing_meta.with(|m| {
                                        m.as_ref().map_or_else(
                                            || "编辑配置".to_string(),
                                            |(name, _, _, _)| {
                                                format!("编辑配置 · {}", truncate_visual(name, 22))
                                            },
                                        )
                                    })
                                },
                                12.5,
                                p.text_primary,
                                true,
                            )
                            .flex_1()
                            .number_of_lines(1),
                        ),
                )
                .child(
                    view()
                        .gap(s.p(2.))
                        .child(s.text("订阅名称", 11., p.text_muted, false))
                        .child(s.field(
                            "输入自定义名称…",
                            edit_name,
                            Message::EditProfileNameChanged,
                            Some(Message::SaveEditProfile),
                        )),
                )
                .child(url_fields)
                .child(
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
                            let (is_url, saved_url, saved_ua) = editing_meta.with(|m| {
                                m.as_ref().map_or((false, String::new(), String::new()), |t| {
                                    (t.1, t.2.clone(), t.3.clone())
                                })
                            });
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
                                !busy.get(),
                            )
                        })),
                )
                .element_ref(&editor_ref)
                .on_layout(move |b: &nsh_core::Bounds<Points>| {
                    if b.size.height.0 > 0. && !revealed.replace(true) {
                        request_animation_frame(move |_| {
                            ref_for_layout.reveal(
                                RevealOptions::default()
                                    .vertical(nsh_core::ScrollAlignment::Nearest),
                            );
                        });
                    }
                })
        },
    );
    let saved = dynamic(move || {
        let (items, active, ai_active) = profiles.get();
        if items.is_empty() {
            return view();
        }
        let now_secs = orbsi_core::config::now_epoch_secs();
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
            let confirming_delete = confirm_delete.get().as_deref() == Some(prof.id.as_str());
            let (kind, is_url, custom_ua, refresh) = match prof.source {
                ProfileSource::Url { user_agent, .. } => (
                    "订阅",
                    true,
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
                ProfileSource::LocalFile { .. } => ("本地", false, None, None),
            };
            let name = prof.name.clone();
            let role_badge = match (selected, is_ai) {
                (true, true) => Some(("日常 + AI", p.accent, p.accent_soft)),
                (true, false) => Some(("日常主用", p.accent, p.accent_soft)),
                (false, true) => Some(("AI 专线", p.geo_active_text, p.geo_active_bg)),
                (false, false) => None,
            };
            let updated_label = if is_url {
                relative_time_zh(prof.updated_at_secs, now_secs)
                    .map(|rel| format!(" · {rel}"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let auto_label = match prof.auto_update_hours {
                Some(0) => " · 自动更新关".to_string(),
                Some(h) => format!(" · 每 {h}h 更新"),
                None => String::new(),
            };
            let meta_line = format!(
                "{kind} · {} 个节点{updated_label}{auto_label}",
                prof.node_count
            );
            let prof_id_for_ai = prof.id.clone();
            let activate = button()
                .w_full()
                .min_w(px(0.))
                .py(s.p(2.))
                .px(s.p(2.))
                .items_start()
                .gap(s.p(3.))
                .accessibility_label(prof.name)
                .on_press(Ui::get().action(Message::ActivateProfile(prof.id.clone())))
                .child(
                    s.row(6.)
                        .w_full()
                        .min_w(px(0.))
                        .child(
                            s.text(name, 13., p.text_primary, true)
                                .flex_1()
                                .min_w(px(0.))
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
            let action_bar = if confirming_delete {
                s.row(6.)
                    .w_full()
                    .px(s.p(6.))
                    .py(s.p(4.))
                    .rounded(s.p(6.))
                    .bg(p.danger_soft)
                    .child(
                        s.text("确认删除该配置？", 11.5, p.danger, true)
                            .flex_1()
                            .number_of_lines(1),
                    )
                    .child(chip(
                        s,
                        "取消",
                        None,
                        Message::CancelDeleteProfile,
                        false,
                        true,
                    ))
                    .child(
                        button()
                            .h(s.p(23.))
                            .px(s.p(9.))
                            .rounded(s.p(6.))
                            .bg(p.danger)
                            .items_center()
                            .justify_center()
                            .accessibility_label("确认删除")
                            .on_press(Ui::get().action(Message::DeleteProfile(prof.id)))
                            .child(s.text("确认删除", 11.5, p.seg_active_text, true)),
                    )
            } else {
                s.row(5.)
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
                        Message::RequestDeleteProfile(prof.id),
                        false,
                        true,
                    ))
            };
            let mut card = s.card()
                .px(s.p(12.))
                .py(s.p(9.))
                .gap(s.p(7.))
                .bg(if selected { p.row_selected_bg } else { p.surface_card })
                .border_color(if selected || is_editing || is_ai { p.accent } else { p.border })
                .child(activate)
                .child(action_bar);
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
                let ratio = subscription_quota_ratio(info);
                let expiry = subscription_expiry(info.expire, now_secs);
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
                    if let Some(used_ratio) = ratio {
                        let bar_col = if used_ratio >= 0.90 {
                            p.danger
                        } else if used_ratio >= 0.75 {
                            p.warning
                        } else {
                            p.accent
                        };
                        card = card.child(
                            view().px(s.p(4.)).pb(s.p(2.)).child(
                                view().h(s.p(3.5)).bg(p.pill_bg).rounded(s.p(2.)).child(
                                    view()
                                        .w(nsh_core::geometry::Percentage(used_ratio))
                                        .h_full()
                                        .rounded(s.p(2.))
                                        .bg(bar_col),
                                ),
                            ),
                        );
                    }
                }
            }
            if confirming_delete && !is_editing {
                let card_ref = element_ref();
                let revealed = std::cell::Cell::new(false);
                let ref_for_layout = card_ref;
                card = card
                    .element_ref(&card_ref)
                    .on_layout(move |b: &nsh_core::Bounds<Points>| {
                        if b.size.height.0 > 0. && !revealed.replace(true) {
                            request_animation_frame(move |_| {
                                ref_for_layout.reveal(
                                    RevealOptions::default()
                                        .vertical(nsh_core::ScrollAlignment::Nearest),
                                );
                            });
                        }
                    });
            }
            col = col.child(card);
        }
        col
    });
    let deep_link_confirm = dynamic(move || {
        let Some(dl) = pending_dl.get() else {
            return view();
        };
        let is_insecure_http = dl.scheme == "http";
        let title = if let Some(name) = dl.name.as_deref().filter(|n| !n.trim().is_empty()) {
            format!("外部链接请求导入订阅「{}」", truncate_visual(name, 26))
        } else {
            "外部链接请求导入订阅".to_string()
        };
        let target_summary = if is_insecure_http {
            format!("目标主机：{}（明文 HTTP，请谨慎核对）", dl.host)
        } else {
            format!("目标主机：{}（{}）", dl.host, dl.scheme.to_ascii_uppercase())
        };
        s.card()
            .px(s.p(12.))
            .py(s.p(10.))
            .gap(s.p(7.))
            .border_color(if is_insecure_http { p.danger } else { p.warning })
            .child(
                s.row(6.)
                    .child(s.image(
                        I::WarningCircleFill,
                        16.,
                        if is_insecure_http { p.danger } else { p.warning },
                    ))
                    .child(s.text(title, 13., p.text_primary, true).flex_1()),
            )
            .child(s.text(
                target_summary,
                12.,
                if is_insecure_http { p.danger } else { p.text_secondary },
                true,
            ))
            .child(s.text(dl.url, 11.5, p.text_muted, false))
            .child(s.text(
                "仅在确认链接来自受信任的服务商时继续；点击「确认导入」前不会发起任何网络请求或替换当前订阅。",
                11.5,
                p.text_muted,
                false,
            ))
            .child(
                s.row(8.)
                    .justify_end()
                    .child(s.action(
                        "取消",
                        None,
                        Message::CancelDeepLinkImport,
                        28.,
                        12.,
                        false,
                        true,
                    ))
                    .child(s.action(
                        "确认导入",
                        None,
                        Message::ConfirmDeepLinkImport,
                        28.,
                        14.,
                        true,
                        !busy.get(),
                    )),
            )
    });
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "配置导入与管理"))
        .child(banner(s, false))
        .child(scroll_body(
            s,
            view()
                .px(s.p(14.))
                .py(s.p(10.))
                .gap(s.p(10.))
                .child(deep_link_confirm)
                .child(url)
                .child(local)
                .child(edit_panel)
                .child(saved),
        ))
        .into_element()
}
