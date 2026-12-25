use super::subscriptions::UA_PRESETS;
use super::{banner, chip, header, heading, setting_title, toggle};
#[cfg(not(target_os = "android"))]
use super::export_button;
use crate::{
    app::{ActivePane, Message},
    controls::{Style, spacer},
    desktop::Ui,
    icons::PhosphorIcon as I,
};
use nsh_base::button;
use nsh_core::prelude::*;
use orbsi_core::config::ThemeMode;
#[cfg(target_os = "android")]
use orbsi_core::config::AppProxyMode;
#[cfg(any(windows, target_os = "macos"))]
use orbsi_core::win_net::{HelperServiceState, is_process_elevated};

pub fn settings(s: Style) -> AnyElement {
    let p = s.pal;
    let ui = Ui::get();
    let rules = ui.observe(|a| a.settings.use_global_rules);
    let user_rules_count = ui.observe(|a| a.settings.user_rules.len());
    #[cfg(not(target_os = "android"))]
    let local_proxy_state = ui.observe(|a| (a.settings.local_proxy_port, a.settings.allow_lan));
    #[cfg(not(target_os = "android"))]
    let local_proxy_enabled = ui.observe(|a| a.settings.local_proxy_port.is_some());
    #[cfg(not(target_os = "android"))]
    let local_proxy_port_draft = ui.observe(|a| a.local_proxy_port_draft.clone());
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
    let block_ads_toggle = when(
        move || rules.get(),
        move || {
            toggle(
                s,
                "内置去广告",
                "默认开 · 基于全局规则集拦截常见广告与追踪域名 · 热生效",
                (I::ShieldCheckDuotone, I::ShieldCheckFill),
                |a| a.block_ads,
                Message::ToggleBlockAds,
            )
        },
    );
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
                .py(s.p(8.))
                .gap(s.p(6.))
                .child(s.text(
                    if cfg!(target_os = "android") {
                        "自定义 YAML 分流规则（修改后热生效）"
                    } else {
                        "支持外部编辑 global-rules.yaml · 编辑后可一键热重载"
                    },
                    11.5,
                    p.text_muted,
                    false,
                ))
                .child(
                    s.row(5.)
                        .flex_wrap()
                        .child(action(
                            if cfg!(target_os = "android") {
                                "导入规则"
                            } else {
                                "打开规则文件"
                            },
                            Some(I::FileCodeDuotone),
                            Message::OpenGlobalRulesFile,
                        ))
                        .child(cfg!(not(target_os = "android")).then(|| {
                            action(
                                "重载规则",
                                Some(I::ArrowsClockwiseDuotone),
                                Message::ReloadGlobalRules,
                            )
                        }))
                        .child(action("恢复默认", None, Message::ResetGlobalRulesFile)),
                )
        },
    );
    #[cfg(not(target_os = "android"))]
    let local_proxy_card = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .gap(s.p(7.))
        .child(dynamic(move || {
            let (port_opt, _) = local_proxy_state.get();
            let enabled = port_opt.is_some();
            s.row(8.)
                .child(setting_title(
                    s,
                    I::PlugsConnectedDuotone,
                    "本地混合代理端口",
                    if enabled {
                        "已开启 HTTP / SOCKS5 混合端口，供终端、Git 或局域网设备使用"
                    } else {
                        "默认关（纯 TUN 不开端口）· 按需为终端工具开启本地混合端口"
                    },
                ))
                .child(chip(
                    s,
                    if enabled { "已开启" } else { "开启" },
                    None,
                    Message::ToggleLocalProxy,
                    enabled,
                    true,
                ))
        }))
        .child(when(
            move || local_proxy_enabled.get(),
            move || {
                // Keep the custom port input OUTSIDE `dynamic` so toggling `allow_lan` or
                // background events never drop cursor focus mid-typing.
                let info_row = dynamic(move || {
                    let (port_opt, allow_lan) = local_proxy_state.get();
                    let port = port_opt.unwrap_or(7897);
                    let addr = if allow_lan {
                        orbsi_core::win_net::primary_lan_ipv4()
                            .map(|ip| format!("{ip}:{port}"))
                            .unwrap_or_else(|| format!("0.0.0.0:{port}"))
                    } else {
                        format!("127.0.0.1:{port}")
                    };
                    s.row(5.)
                        .flex_wrap()
                        .child(
                            view()
                                .h(s.p(23.))
                                .px(s.p(7.))
                                .rounded(s.p(5.))
                                .bg(p.accent_soft)
                                .items_center()
                                .justify_center()
                                .child(s.text(addr, 11., p.accent, true)),
                        )
                        .child(chip(
                            s,
                            "复制终端命令",
                            None,
                            Message::CopyTerminalProxyCmd,
                            false,
                            true,
                        ))
                        .child(chip(
                            s,
                            "允许局域网共享",
                            None,
                            Message::ToggleAllowLan,
                            allow_lan,
                            true,
                        ))
                });
                let port_row = s
                    .row(6.)
                    .child(s.text("监听端口", 11.5, p.text_muted, false).flex_none())
                    .child(
                        view().w(s.p(92.)).child(s.field(
                            "7897",
                            local_proxy_port_draft,
                            Message::LocalProxyPortDraftChanged,
                            Some(Message::ApplyLocalProxyPort),
                        )),
                    )
                    .child(dynamic(move || {
                        let (port_opt, _) = local_proxy_state.get();
                        let cur = local_proxy_port_draft.get();
                        let parsed = cur.trim().parse::<u16>().ok();
                        let valid = parsed.is_some_and(|v| (1024..=65535).contains(&v));
                        let changed = valid && parsed != port_opt;
                        s.action(
                            "应用",
                            None,
                            Message::ApplyLocalProxyPort,
                            28.,
                            10.,
                            changed,
                            valid,
                        )
                    }));
                view().gap(s.p(6.)).child(info_row).child(port_row)
            },
        ));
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
            HelperServiceState::Running { port: 0 } if cfg!(target_os = "macos") => {
                "运行中 (LaunchDaemon)".into()
            }
            HelperServiceState::Running { port: 0 } => "运行中 (Named Pipe)".into(),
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
    let diag_actions = dynamic(move || {
        let ur_count = user_rules_count.get();
        let ur_label = if ur_count > 0 {
            format!("自定义规则 ({ur_count})")
        } else {
            "自定义规则".to_string()
        };
        let row = s
            .row(6.)
            .flex_wrap()
            .child(chip(
                s,
                "连接与分流",
                Some(I::ArrowSquareOutDuotone),
                Message::Navigate(ActivePane::Diagnostics),
                false,
                true,
            ))
            .child(chip(
                s,
                &ur_label,
                None,
                Message::OpenUserRules,
                ur_count > 0,
                true,
            ))
            .child(chip(
                s,
                "复制脱敏诊断",
                None,
                Message::CopyDiagnosticSummary,
                false,
                true,
            ));
        #[cfg(not(target_os = "android"))]
        let row = row.child(export_button(s));
        row
    });
    let diag_card = s
        .card()
        .px(s.p(12.))
        .py(s.p(9.))
        .gap(s.p(8.))
        .child(setting_title(
            s,
            I::MagnifyingGlassDuotone,
            "连接与分流控制",
            if cfg!(target_os = "android") {
                "查看实时命中、一键加直连/代理规则，或复制脱敏诊断摘要"
            } else {
                "支持按连接一键热改分流规则 · 导出 ZIP 不含订阅地址与访问记录"
            },
        ))
        .child(diag_actions);
    let body = view()
        .px(s.p(14.))
        .pt(s.p(10.))
        .pb(s.p(14.))
        .gap(s.p(8.))
        .child(toggle(
            s,
            "手动切换到 Mihomo",
            "默认使用 Orbsi Rust 内核 · 遇到兼容问题时可在断开后切换",
            (I::PlugsConnectedDuotone, I::PlugsConnectedFill),
            |a| a.use_mihomo,
            Message::ToggleMihomo,
        ))
        .child(toggle(
            s,
            "智能故障切换",
            "默认开 · 当前节点断流或无响应时，无感切至最快可用节点，不断 TUN",
            (I::LightningFill, I::LightningFill),
            |a| a.auto_failover,
            Message::ToggleAutoFailover,
        ))
        .child(toggle(
            s,
            "Claude 美国出口保护",
            "仅在 Orbsi 连接时生效 · 经 Cloudflare 核验，非美国或核验失败时拦截",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.claude_us_only,
            Message::ToggleClaudeProtection,
        ))
        .child(toggle(
            s,
            "全局分流规则",
            "默认开 · 国内直连、海外与 AI 防风控自动分流 · 热生效",
            (I::SlidersHorizontalDuotone, I::SlidersHorizontalFill),
            |a| a.use_global_rules,
            Message::ToggleGlobalRules,
        ))
        .child(block_ads_toggle)
        .child(rule_section)
        .child(toggle(
            s,
            "覆写 DNS",
            if cfg!(target_os = "android") {
                "默认关 · 开启加密 DoH 防解析污染"
            } else {
                "默认关 · 开启加密 DoH（自动保护局域网 / 内网与 Tailscale 解析）"
            },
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
    #[cfg(not(target_os = "android"))]
    let body = body.child(local_proxy_card);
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
        .child(banner(s, false))
        .child(crate::controls::scroll_body(s, body))
        .into_element()
}
