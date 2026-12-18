use crate::{
    app::{ActivePane, ConnState, Message},
    controls::{Style, layer, spacer},
    desktop::Ui,
    drawing::Rect,
    format::{
        format_bytes, format_delay, format_speed, format_speed_parts, is_visually_truncated,
    },
    globe::*,
    icons::PhosphorIcon as I,
    panes,
    theme::OrbsiPalette,
};
use nsh_base::button;
use nsh_core::element::desktop;
use nsh_core::prelude::*;
use orbsi_core::config::MiniStyle;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Chrome {
    #[cfg(not(target_os = "macos"))]
    tools: Signal<bool>,
    #[cfg(not(target_os = "macos"))]
    tools_timer: Signal<u64>,
    #[cfg(not(target_os = "macos"))]
    tools_reveal: Signal<f32>,
}
impl Chrome {
    fn close(self) {
        #[cfg(not(target_os = "macos"))]
        self.tools.set(false);
    }
    #[cfg(not(target_os = "macos"))]
    fn tools_hover(self, entered: bool) {
        self.tools_timer.update(|t| *t += 1);
        if entered {
            self.tools.set(true)
        } else {
            let token = self.tools_timer.get_untracked();
            set_timeout(Duration::from_millis(140), move || {
                if self.tools_timer.get_untracked() == token {
                    self.tools.set(false)
                }
            });
        }
    }
}
// Clip an already laid-out control. Only its visible edge moves, including
// when the pointer reverses direction partway through the reveal.
#[cfg(not(target_os = "macos"))]
fn reveal(open: Signal<bool>, open_secs: f32, close_secs: f32) -> Signal<f32> {
    let fraction = signal(0f32);
    let anim_gen = signal(0u64);
    effect(move || {
        let showing = open.get();
        let epoch = anim_gen.get_untracked().wrapping_add(1);
        anim_gen.set(epoch);
        let old = fraction.get_untracked();
        if old == if showing { 1. } else { 0. } {
            return;
        }
        let start = if showing {
            1. - (1. - old).cbrt()
        } else {
            old.cbrt()
        };
        spawn(async move {
            let clock = Instant::now();
            loop {
                if anim_gen.get_untracked() != epoch {
                    break;
                }
                let dt = clock.elapsed().as_secs_f32() + 0.016;
                let t = if showing {
                    (start + dt / open_secs).min(1.)
                } else {
                    (start - dt / close_secs).max(0.)
                };
                fraction.set(if showing {
                    1. - (1. - t).powi(3)
                } else {
                    t.powi(3)
                });
                if t <= 0. || t >= 1. {
                    break;
                }
                timer(Duration::from_millis(16)).await;
            }
        });
    });
    fraction
}
const PANES: [ActivePane; 4] = [
    ActivePane::Nodes,
    ActivePane::Import,
    ActivePane::Diagnostics,
    ActivePane::Settings,
];
fn pane_icon(p: ActivePane, selected: bool) -> I {
    match (p, selected) {
        (ActivePane::Nodes, true) => I::GlobeSimpleFill,
        (ActivePane::Nodes, false) => I::GlobeSimpleDuotone,
        (ActivePane::Import, true) => I::FoldersFill,
        (ActivePane::Import, false) => I::FoldersDuotone,
        (ActivePane::Settings, true) => I::SlidersHorizontalFill,
        (ActivePane::Settings, false) => I::SlidersHorizontalDuotone,
        (ActivePane::About, _) => I::InfoDuotone,
        (ActivePane::Diagnostics, _) => I::MagnifyingGlassDuotone,
        #[cfg(target_os = "android")]
        (ActivePane::AppProxy, true) => I::FoldersFill,
        #[cfg(target_os = "android")]
        (ActivePane::AppProxy, false) => I::FoldersDuotone,
    }
}
fn bind(key: &str, msg: Message) {
    let send = Ui::get().action(msg);
    on_key(key, move |_| send());
}

pub(crate) const MAIN_TITLE_HEIGHT: f32 = 40.;
pub(crate) const MAIN_CONTENT_HEIGHT: f32 = crate::window_plan::DESIGN_HEIGHT;

fn block_controls(v: View, blocked: impl Fn() -> bool + Copy + 'static) -> View {
    v.accessibility_elements_hidden(blocked)
        .pointer_events(move || {
            if blocked() {
                nsh_core::PointerEvents::None
            } else {
                nsh_core::PointerEvents::Auto
            }
        })
}

pub fn main_screen() -> AnyElement {
    let ui = Ui::get();
    #[cfg(not(target_os = "macos"))]
    let tools = signal(false);
    let c = Chrome {
        #[cfg(not(target_os = "macos"))]
        tools_reveal: reveal(tools, 0.19, 0.16),
        #[cfg(not(target_os = "macos"))]
        tools,
        #[cfg(not(target_os = "macos"))]
        tools_timer: signal(0),
    };
    let appearance = ui.observe(|a| (a.settings.theme, a.display_plan.app_scale_factor));
    let modal = ui.observe(|a| {
        (
            !a.settings.disclaimer_accepted,
            a.disclaimer_preview_open,
            a.tutorial_step,
        )
    });
    let drag_hover = ui.observe(|a| a.file_drag_hover);
    let import_entry = element_ref();
    let globe = element_ref();
    let guided_entry = computed(move || modal.get() == (false, false, Some(0)));
    let pane = ui.observe(|a| a.pane);
    let main_window = desktop::current_window();
    let large_list_visible = ui.observe(|a| a.nodes.len() > 8 && a.visible && !a.mini);
    let retain_panes = computed(move || {
        large_list_visible.get() && main_window.state().is_some_and(|w| w.visible && !w.minimized)
    });
    let request = ui.observe(|a| a.view_menu_request);
    let seen = std::cell::Cell::new(request.get_untracked());
    let req_ui = ui.clone();
    effect(move || {
        let n = request.get();
        if n != seen.replace(n) {
            req_ui.send(Message::OpenPane(ActivePane::Import));
        }
    });
    effect(move || {
        pane.get();
        modal.get();
        c.close();
    });
    dynamic(move || {
        let (theme, scale) = appearance.get();
        let s = Style {
            scale,
            pal: OrbsiPalette::for_mode(theme),
        };
        crate::controls::scrollbars(s);
        let bg = block_controls(view().flex_1().min_h(px(0.)), move || {
            modal.get() != (false, false, None)
        });
        let bg = bg.child(titlebar(s, c, pane));
        let bg = bg
            .child(hero(s, Some(globe), false))
            .child(content_panes(s, pane, move || retain_panes.get()));
        let footer = block_controls(footer(s, c, pane, import_entry, guided_entry), move || {
            modal.get() != (false, false, None) && !guided_entry.get()
        });
        let drag_ui_enter = Ui::get();
        let drag_ui_leave = Ui::get();
        let drag_ui_drop = Ui::get();
        view()
            .relative()
            .flex_1()
            .bg(s.pal.window_bg)
            .on_file_drag_enter(move |_: &nsh_core::element::FileDragEvent| {
                drag_ui_enter.send(Message::FileDragHover(true));
            })
            .on_file_drag_leave(move |_: &()| {
                drag_ui_leave.send(Message::FileDragHover(false));
            })
            .on_file_drop(move |e: &nsh_core::element::FileDropEvent| {
                drag_ui_drop.send(Message::FileDropped(e.uris.clone()));
            })
            .child(bg)
            .child(footer)
            .child((!cfg!(target_os = "macos")).then(|| {
                layer()
                    .border(s.hairline())
                    .border_color(s.pal.border)
                    .pointer_events(nsh_core::PointerEvents::None)
            }))
            .child(when(
                move || drag_hover.get(),
                move || {
                    layer()
                        .bg(s.pal.accent.opacity(0.14))
                        .border(s.p(2.))
                        .border_color(s.pal.accent)
                        .items_center()
                        .justify_center()
                        .pointer_events(nsh_core::PointerEvents::None)
                        .child(
                            view()
                                .px(s.p(16.))
                                .py(s.p(10.))
                                .rounded(s.p(10.))
                                .bg(s.pal.window_bg)
                                .border(s.hairline())
                                .border_color(s.pal.accent)
                                .child(s.text("松开以导入 .yaml / .yml 订阅配置", 13., s.pal.accent, true)),
                        )
                },
            ))
            .child(dynamic(move || {
                let (first, preview, step) = modal.get();
                if first || preview {
                    Some(disclaimer(s, preview))
                } else if let Some(step) = step {
                    Some(anchored_tutorial(
                        s,
                        step,
                        if step == 0 { import_entry } else { globe },
                    ))
                } else {
                    for (key, msg) in [
                        ("F1", Message::OpenTutorial),
                        ("F2", Message::OpenPane(ActivePane::Settings)),
                        ("F3", Message::OpenPane(ActivePane::Import)),
                        ("F4", Message::ToggleThemeQuick),
                        ("F5", Message::CycleMode),
                        ("F6", Message::CycleUiScale),
                        ("F7", Message::ToggleMini),
                        ("F9", Message::OpenPane(ActivePane::About)),
                        ("mod+1", Message::Navigate(ActivePane::Nodes)),
                        ("mod+2", Message::Navigate(ActivePane::Import)),
                        ("mod+3", Message::Navigate(ActivePane::Diagnostics)),
                        ("mod+4", Message::Navigate(ActivePane::Settings)),
                        ("mod+r", Message::StartDelayTest),
                        ("mod+b", Message::SelectFastestNode),
                        ("up", Message::StepNode(-1)),
                        ("down", Message::StepNode(1)),
                    ] {
                        bind(key, msg);
                    }
                    #[cfg(not(target_os = "macos"))]
                    on_key("F8", move |_| c.tools.update(|v| *v = !*v));
                    let esc_ui = Ui::get();
                    on_key("escape", move |_| {
                        #[cfg(not(target_os = "macos"))]
                        if c.tools.get_untracked() {
                            c.close();
                            return;
                        }
                        esc_ui.send(Message::EscapePressed);
                    });
                    None
                }
            }))
    })
}

fn settings_button(s: Style, c: Chrome, pane: Memo<ActivePane>) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let active = computed(move || {
        #[cfg(not(target_os = "macos"))]
        if c.tools.get() {
            return true;
        }
        pane.get() == ActivePane::Settings
    });
    let icon = svg(move || {
        (if active.get() { I::GearSixFill } else { I::GearSixDuotone }).image_source()
    })
    .w(s.p(16.))
    .h(s.p(16.))
    .flex_none()
    .text_color(p.text_secondary)
    .style_when(move || active.get(), move |v| v.text_color(p.accent));
    s.icon_button_with_image(icon, "偏好设置", move || {
        ui.send(Message::OpenPane(ActivePane::Settings));
        c.close();
    })
}

#[cfg(target_os = "macos")]
fn about_button(s: Style, c: Chrome, pane: Memo<ActivePane>) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let pending = ui.observe(|a| a.has_unskipped_update());
    let active = computed(move || pane.get() == ActivePane::About);
    let icon = svg(I::InfoDuotone.image_source())
        .w(s.p(16.))
        .h(s.p(16.))
        .flex_none()
        .text_color(p.text_secondary)
        .style_when(move || active.get(), move |v| v.text_color(p.accent));
    view()
        .relative()
        .child(s.icon_button_with_image(
            icon,
            "关于与更新",
            move || {
                ui.send(Message::OpenPane(ActivePane::About));
                c.close();
            },
        ))
        .child(when(move || pending.get(), move || {
            view()
                .absolute()
                .right(s.p(3.))
                .top(s.p(3.))
                .w(s.p(6.))
                .h(s.p(6.))
                .rounded(s.p(3.))
                .bg(p.accent)
                .pointer_events(nsh_core::PointerEvents::None)
        }))
        .into_element()
}

#[cfg(target_os = "macos")]
fn titlebar(s: Style, c: Chrome, pane: Memo<ActivePane>) -> impl IntoElement {
    // NSH reserves the live AppKit traffic-light inset and supplies native drag and double-click.
    nsh_base::title_bar().bg(s.pal.hero_bg).child(
        s.row(4.)
            .flex_1()
            .h(s.p(MAIN_TITLE_HEIGHT))
            .px(s.p(10.))
            .child(s.text(crate::app::MAIN_WINDOW_TITLE, 13.5, s.pal.text_primary, true))
            .child(spacer())
            .child(about_button(s, c, pane))
            .child(settings_button(s, c, pane))
            .child(s.icon_button(
                I::PictureInPictureDuotone,
                "悬浮网速条",
                16.,
                s.pal.text_secondary,
                Ui::get().action(Message::ToggleMini),
            )),
    )
}

#[cfg(not(target_os = "macos"))]
fn titlebar(s: Style, c: Chrome, pane: Memo<ActivePane>) -> View {
    let ui = Ui::get();
    let win = desktop::current_window();
    let connected = ui.observe(|a| a.is_connected());
    let p = s.pal;
    let gear = settings_button(s, c, pane);
    let tools = s
        .row(2.)
        .absolute()
        .right(s.p(96.))
        .top(s.p(5.))
        .h(s.p(30.))
        .bg(p.titlebar_bg)
        .rounded(s.p(7.))
        .border(s.hairline())
        .border_color(move || {
            if c.tools.get() {
                p.border
            } else {
                p.titlebar_bg
            }
        })
        .on_mouse_enter(move |_: &nsh_core::MouseEvent| c.tools_hover(true))
        .on_mouse_leave(move |_: &nsh_core::MouseEvent| c.tools_hover(false))
        .child(
            view()
                .w(move || s.p((110. * c.tools_reveal.get()).round()))
                .h(s.p(28.))
                .overflow_hidden()
                .relative()
                .child(when(
                    move || c.tools_reveal.get() > 0.,
                    move || {
                        view()
                            .absolute()
                            .right(px(0.))
                            .h_full()
                            .w(s.p(110.))
                            .justify_center()
                            .child(
                                s.row(2.).child(
                                    [
                                        ("官网", Message::OpenExternalUrl(crate::app::SITE_URL)),
                                        ("引导", Message::OpenTutorial),
                                        ("关于", Message::Navigate(ActivePane::About)),
                                    ]
                                    .into_iter()
                                    .map(|(name, msg)| {
                                        button()
                                            .w(s.p(34.))
                                            .h(s.p(24.))
                                            .items_center()
                                            .justify_center()
                                            .rounded(s.p(4.))
                                            .hover(move |v| v.bg(p.surface_hover))
                                            .accessibility_label(name)
                                            .on_press(Ui::get().action(msg))
                                            .child(s.text(name, 11.5, p.text_secondary, true))
                                    })
                                    .collect::<Vec<_>>(),
                                ),
                            )
                    },
                )),
        )
        .child(gear);
    view()
        .relative()
        .h(s.p(MAIN_TITLE_HEIGHT))
        .flex_none()
        .bg(p.titlebar_bg)
        .border_b(s.hairline())
        .border_b_color(p.border)
        .child(
            s.row(2.)
                .h_full()
                .pl(s.p(12.))
                .pr(s.p(6.))
                .child(
                    s.row(7.)
                        .flex_1()
                        .h_full()
                        .window_drag(true)
                        .child(
                            canvas(move || {
                                OrbsiLogoCanvas {
                                    is_dark: p.is_dark,
                                    connected: connected.get(),
                                }
                                .paint(24., 24., s.scale)
                            })
                            .w(s.p(24.))
                            .h(s.p(24.)),
                        )
                        .child(s.text("Orbsi", 14.5, p.text_primary, true)),
                )
                .child(view().w(s.p(30.)))
                .child(s.icon_button(
                    I::PictureInPictureDuotone,
                    "悬浮网速条",
                    16.,
                    p.text_secondary,
                    ui.action(Message::ToggleMini),
                ))
                .child(s.icon_button(
                    I::MinusRegular,
                    "最小化",
                    14.,
                    p.text_secondary,
                    move || win.minimize(),
                ))
                .child(s.icon_button(
                    I::XRegular,
                    "关闭窗口",
                    14.,
                    p.text_secondary,
                    ui.action(Message::CloseWindow),
                )),
        )
        .child(tools)
}

fn hero(s: Style, globe_ref: Option<nsh_core::element::ElementRef>, side: bool) -> View {
    let ui = Ui::get();
    let p = s.pal;
    let state = ui.observe(|a| {
        (
            a.conn.clone(),
            a.displayed_node().cloned(),
            a.nodes.is_empty(),
            a.loading_initial,
        )
    });
    let live = ui.observe(|a| (a.is_connected(), a.is_connecting()));
    let shown = ui.observe(|a| a.visible && !a.mini);
    #[cfg(not(target_os = "android"))]
    let main_window = nsh_core::element::desktop::current_window();
    let drawable = computed(move || {
        #[cfg(not(target_os = "android"))]
        if !main_window
            .state()
            .is_some_and(|s| s.visible && !s.minimized)
        {
            return false;
        }
        shown.get() && lifecycle() != nsh_core::platform::Lifecycle::Background
    });
    let hover = signal(false);
    let phase = signal(0f32);
    let hover_t = signal(0f32);
    let morph = signal(if live.get_untracked().0 { 1.0f32 } else { 0.0 });
    let tutorial = ui.observe(|a| a.tutorial_step);
    // Leave the connected appearance and live counters in place when the guest
    // has no meaningful traffic. A few seconds of download history cover brief gaps.
    let flowing = ui.sample(|a| a.speed_up_bps >= 1024
        || a.speed_history.iter().rev().take(3).any(|&bps| bps >= 1024));
    let animation_epoch = signal(0_u64);
    effect(move || {
        let epoch = animation_epoch.get_untracked().wrapping_add(1);
        animation_epoch.set(epoch);
        let (on, waiting) = live.get();
        let hovered = hover.get();
        let emphasized = hovered || tutorial.get() == Some(1);
        if !drawable.get() {
            return;
        }
        let target_hover = if emphasized { 1. } else { 0. };
        let target_morph = if on || waiting { 1. } else { 0. };
        if reduce_motion() {
            hover_t.set(target_hover);
            morph.set(target_morph);
            return;
        }
        let rotating = waiting || (on && flowing.get());
        if rotating
            || hover_t.get_untracked() != target_hover
            || morph.get_untracked() != target_morph
        {
            spawn(async move {
                let mut last = Instant::now();
                loop {
                    let steady = on && hover_t.get_untracked() == target_hover
                        && morph.get_untracked() == target_morph;
                    timer(Duration::from_millis(if steady { 33 } else { 16 })).await;
                    if animation_epoch.get_untracked() != epoch { break; }
                    let now = Instant::now();
                    let dt = now.duration_since(last).as_secs_f32().min(0.05);
                    last = now;
                    let ht = (hover_t.get_untracked() + dt * if emphasized { 4.5 } else { -3.8 })
                        .clamp(0., 1.);
                    let mut t = morph.get_untracked()
                        + (target_morph - morph.get_untracked()) * (1. - (-16. * dt).exp());
                    if (target_morph - t).abs() < 0.004 {
                        t = target_morph
                    }
                    let speed = if waiting {
                        2.6
                    } else if on {
                        1. + ht * 0.45
                    } else {
                        ht * 0.9 + t * 0.55
                    };
                    let done = !rotating && ht == target_hover && t == target_morph;
                    batch(|| {
                        hover_t.set(ht);
                        morph.set(t);
                        if !done {
                            phase.update(|x| *x = (*x + dt * speed) % 1000.);
                        }
                    });
                    if done {
                        break;
                    }
                }
            });
        }
    });
    let values = ui.sample(|a| {
        (
            a.speed_history.iter().copied().collect::<Vec<_>>(),
            a.speed_down_bps,
            a.speed_up_bps,
            a.total_down_bytes,
            a.total_up_bytes,
        )
    });
    let art = canvas(move || {
        let (on, waiting) = live.get();
        EarthSwitchCanvas {
            is_dark: p.is_dark,
            connected: on,
            connecting: waiting,
            phase: phase.get(),
            hover_t: hover_t.get(),
            conn_morph_t: morph.get(),
        }
        .paint(88., 88., s.scale)
    })
    .w(s.p(88.))
    .h(s.p(88.));
    let in_disc = move |point: nsh_core::Point<Points>| {
        let x = point.x.0 / s.scale - 44.;
        let y = point.y.0 / s.scale - 44.;
        x * x + y * y <= 41. * 41.
    };
    let connect = ui.action(Message::ToggleConnect);
    let earth = view()
        .role(AccessibilityRole::Button)
        .label("开启或断开 TUN 连接")
        .w(s.p(88.))
        .h(s.p(88.))
        .flex_none()
        .on_mouse_enter(move |e: &nsh_core::MouseEvent| hover.set(in_disc(e.position)))
        .on_mouse_move(move |e: &nsh_core::MouseEvent| hover.set(in_disc(e.position)))
        .on_mouse_leave(move |_: &nsh_core::MouseEvent| hover.set(false))
        .on_press(move |e: &nsh_core::PressEvent| {
            // Keyboard and accessibility activation have no pointer coordinates.
            if e == &nsh_core::PressEvent::default() || in_disc(e.position) {
                connect();
            }
        })
        .child(art);
    let earth = if let Some(target) = globe_ref {
        earth.element_ref(&target)
    } else {
        earth
    };
    let region = computed(move || {
        state.with(|(_, node, _, _)| {
            node.as_ref()
                .map(|n| n.region_code.clone())
                .unwrap_or_else(|| "JP".into())
        })
    });
    let connected = computed(move || live.get().0);
    let hero_box = signal((crate::window_plan::DESIGN_WIDTH, 110.0_f32));
    let map_layer = || {
        layer()
            .w_full()
            .h_full()
            .pointer_events(nsh_core::PointerEvents::None)
    };
    let map = map_layer()
        .child(
            canvas(move || {
                let (mw, mh) = hero_box.get();
                WorldMapCanvas {
                    palette: p,
                    connected: connected.get(),
                    region_code: region.get(),
                }
                .paint(mw, mh, s.scale)
            })
            .w_full()
            .h_full(),
        )
        .child(when(
            move || connected.get(),
            move || {
                let beacon_rect = computed(move || {
                    let (mw, mh) = hero_box.get();
                    region.with(|reg| WorldMapCanvas::beacon_bounds(mw, mh, reg))
                });
                map_layer().child(
                    canvas(move || {
                        let (_, _, size) = beacon_rect.get();
                        WorldMapCanvas {
                            palette: p,
                            connected: true,
                            region_code: String::new(),
                        }
                        .beacon_local(size, s.scale, phase.get())
                    })
                    .absolute()
                    .left(move || s.p(beacon_rect.get().0))
                    .top(move || s.p(beacon_rect.get().1))
                    .w(move || s.p(beacon_rect.get().2))
                    .h(move || s.p(beacon_rect.get().2)),
                )
            },
        ));
    let active_delay = ui.observe_delays(|a| a.displayed_node_delay());
    let ai_label = ui.observe_delays(|a| {
        a.displayed_ai_node()
            .map(|n| (n.name.clone(), a.displayed_ai_node_delay()))
    });
    let mode_and_pane = ui.observe(|a| (a.displayed_mode(), a.pane));
    let outlet_state = ui.observe(|a| (a.outlet_checking, a.outlet_result.clone(), a.is_connected()));
    let info = dynamic(move || {
        let (conn, node, empty, loading) = state.get();
        let ai_info = ai_label.get();
        let nd = active_delay.get();
        let (cur_mode, cur_pane) = mode_and_pane.get();
        let err_detail = match &conn {
            ConnState::Error(msg) => Some(msg.clone()),
            _ => None,
        };
        let (dot, status, ink) = match conn {
            ConnState::Connected { .. } => (p.success, "已连接", p.success),
            ConnState::Connecting => (p.accent, "连接中…", p.accent),
            ConnState::Error(_) => (p.danger, "连接失败", p.danger),
            ConnState::Disconnected if loading => (p.text_muted, "加载中", p.text_muted),
            ConnState::Disconnected if empty => (p.text_muted, "未导入配置", p.text_muted),
            _ => (p.text_muted, "点击地球连接", p.text_secondary),
        };
        let name = node
            .as_ref()
            .map(|n| n.name.as_str())
            .unwrap_or(if loading { "正在加载订阅…" } else { "尚未导入订阅配置" });
        let is_trunc = is_visually_truncated(name, 26);
        let delay = nd.ms;
        let label = format_delay(delay, nd.err);
        let delay_ink = panes::delay_result_color(nd.ms, nd.err, p);
        let status_text = s
            .text(status, 11.5, ink, true)
            .when(err_detail.is_some(), |v| {
                let tip = err_detail.clone().unwrap_or_default();
                v.tooltip(
                    s.text(tip, 11.5, p.danger, false)
                        .bg(p.surface_card)
                        .px(s.p(6.))
                        .py(s.p(2.)),
                )
            });
        let ai_ui = Ui::get();
        view()
            .min_w(px(0.))
            .gap(s.p(3.))
            .child(
                s.row(6.)
                    .min_w(px(0.))
                    .child(view().w(s.p(7.)).h(s.p(7.)).rounded(s.p(3.5)).flex_none().bg(dot))
                    .child(
                        s.text(name, 14.5, p.text_primary, true)
                            .flex_1()
                            .min_w(px(0.))
                            .number_of_lines(1)
                            .when(is_trunc, |v| {
                                v.tooltip(
                                    s.text(name, 11.5, p.text_primary, false)
                                        .bg(p.surface_card)
                                        .px(s.p(6.))
                                        .py(s.p(2.)),
                                )
                            }),
                    )
                    .child((cur_pane != ActivePane::Nodes).then(|| {
                        view()
                            .px(s.p(5.))
                            .py(s.p(1.))
                            .rounded(s.p(4.))
                            .bg(p.pill_bg)
                            .flex_none()
                            .child(s.text(cur_mode.label_zh(), 10., p.text_secondary, true))
                    })),
            )
            .child(
                s.row(4.)
                    .min_w(px(0.))
                    .child(s.text(label, 11.5, delay_ink, delay.is_some() || nd.err.is_some()))
                    .child(s.text("·", 11.5, p.text_muted, false))
                    .child(s.text(
                        node.map(|n| n.protocol).unwrap_or_else(|| "TUN".into()),
                        11.5,
                        p.text_secondary,
                        false,
                    ))
                    .child(s.text("·", 11.5, p.text_muted, false))
                    .child(status_text),
            )
            .child(ai_info.map(|(ai_name, ai_nd)| {
                let ai_delay_str = (ai_nd.ms.is_some() || ai_nd.err.is_some())
                    .then(|| format!("· {}", format_delay(ai_nd.ms, ai_nd.err)));
                let ai_text_col = if ai_nd.err.is_some() {
                    p.danger
                } else {
                    p.text_secondary
                };
                let ai_trunc = is_visually_truncated(&ai_name, 22);
                let ai_tip = ai_name.clone();
                button()
                    .accessibility_label("切换 AI 专线节点")
                    .w_full()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .flex_row()
                    .items_center()
                    .gap(s.p(5.))
                    .rounded(s.p(4.))
                    .hover(move |v| v.bg(p.surface_hover))
                    .when(ai_trunc, move |v| {
                        v.tooltip(
                            s.text(ai_tip, 11.5, p.text_primary, false)
                                .bg(p.surface_card)
                                .px(s.p(6.))
                                .py(s.p(2.)),
                        )
                    })
                    .on_press(move || {
                        ai_ui.send(Message::Navigate(ActivePane::Nodes));
                        ai_ui.send(Message::ToggleAiPicker);
                    })
                    .child(
                        view()
                            .px(s.p(5.))
                            .py(s.p(1.))
                            .rounded(s.p(3.))
                            .bg(p.geo_active_bg)
                            .flex_none()
                            .child(s.text("AI", 9.5, p.geo_active_text, true)),
                    )
                    .child(
                        s.text(ai_name, 11., ai_text_col, ai_nd.err.is_some())
                            .flex_1()
                            .min_w(px(0.))
                            .number_of_lines(1),
                    )
                    .child(ai_delay_str.map(|d| {
                        s.text(d, 11., ai_text_col, ai_nd.err.is_some())
                            .flex_none()
                            .number_of_lines(1)
                    }))
            }))
    });
    let outlet_bar = dynamic(move || {
        let (checking, result, is_conn) = outlet_state.get();
        if !is_conn {
            return None;
        }
        let ui_btn = Ui::get();
        let ui_ai = Ui::get();
        let (label, fg, show_switch_ai) = if checking {
            ("正在核验日常 / AI 出口 IP…".to_string(), p.accent, false)
        } else if let Some(ref res) = result {
            let daily_part = match &res.daily {
                Ok(t) => format!("日常 {} ({} · {}ms)", t.country, t.ip, t.latency_ms),
                Err(_) => "日常 不可达".to_string(),
            };
            let (ai_part, ai_warn) = match &res.ai {
                Ok(t) if t.ai_restricted => (
                    format!("AI {} ({} · {}ms) 地区受限", t.country, t.ip, t.latency_ms),
                    true,
                ),
                Ok(t) => (
                    format!("AI {} ({} · {}ms) · 可用 ✓", t.country, t.ip, t.latency_ms),
                    false,
                ),
                Err(_) => ("AI 不可达".to_string(), true),
            };
            let color = if ai_warn || res.daily.is_err() {
                p.warning
            } else {
                p.success
            };
            (format!("{daily_part} · {ai_part}"), color, ai_warn)
        } else {
            (
                "点击核验日常 / AI 出口 IP 与 AI 地区可达性".to_string(),
                p.text_muted,
                false,
            )
        };
        let tip = label.clone();
        let has_res = result.is_some();
        let probe_btn = button()
            .accessibility_label("核验出口 IP 与 AI 可达性")
            .disabled(checking)
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .flex_row()
            .items_center()
            .gap(s.p(4.))
            .py(s.p(1.5))
            .px(s.p(4.))
            .rounded(s.p(4.))
            .hover(move |v| v.bg(p.surface_hover))
            .when(has_res, move |v| {
                v.tooltip(
                    s.text(tip, 11., p.text_primary, false)
                        .bg(p.surface_card)
                        .px(s.p(6.))
                        .py(s.p(2.)),
                )
            })
            .on_press(move || ui_btn.send(Message::VerifyOutlets))
            .child(s.image(
                if has_res {
                    I::ShieldCheckFill
                } else {
                    I::ShieldCheckDuotone
                },
                11.,
                fg,
            ))
            .child(
                s.text(label, 10.5, fg, has_res)
                    .flex_1()
                    .min_w(px(0.))
                    .number_of_lines(1),
            );
        Some(
            s.row(4.)
                .w_full()
                .min_w(px(0.))
                .child(probe_btn)
                .child(show_switch_ai.then(|| {
                    button()
                        .accessibility_label("切换 AI 节点")
                        .flex_none()
                        .px(s.p(6.))
                        .py(s.p(1.5))
                        .rounded(s.p(4.))
                        .bg(p.geo_active_bg)
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(move || {
                            ui_ai.send(Message::Navigate(ActivePane::Nodes));
                            ui_ai.send(Message::ToggleAiPicker);
                        })
                        .child(s.text("切换 AI", 10., p.geo_active_text, true))
                })),
        )
    });
    let telemetry = {
        let down_col = move || if live.get().0 { p.success } else { p.text_muted };
        let up_col = move || if live.get().0 { p.accent } else { p.text_muted };
        let totals = s
            .row(4.)
            .w(s.p(44.))
            .child(
                canvas(move || {
                    let (_, _, _, td, tu) = values.get();
                    DonutCanvas {
                        down_total: td,
                        up_total: tu,
                        connected: live.get().0,
                        accent: p.accent,
                        track: p.border,
                    }
                    .paint(12., 12., s.scale)
                })
                .w(s.p(12.))
                .h(s.p(12.)),
            )
            .child(s.text("流量", 11.5, p.text_muted, false));
        let spark = view().w(s.p(44.)).child(
            canvas(move || {
                let (samples, _, _, _, _) = values.get();
                SparklineCanvas {
                    samples,
                    connected: live.get().0,
                    accent: p.accent,
                    muted: p.text_muted,
                }
                .paint(40., 12., s.scale)
            })
            .w(s.p(40.))
            .h(s.p(12.)),
        );
        let metric_col = |row: View| {
            if side {
                row.flex_1().min_w(px(0.))
            } else {
                row.w(s.p(86.))
            }
        };
        view()
            .min_w(px(0.))
            .gap(s.p(3.))
            .child(
                s.row(6.)
                    .min_w(px(0.))
                    .child(spark.flex_none())
                    .child(metric_col(
                        s.row(3.)
                            .child(s.image(I::ArrowDownFill, 11., p.text_muted).text_color(down_col))
                            .child(
                                s.dyn_text(
                                    move || SharedString::from(format_speed(values.with(|v| v.1))),
                                    11.5,
                                    p.text_secondary,
                                    true,
                                )
                                .number_of_lines(1),
                            ),
                    ))
                    .child(
                        s.row(3.)
                            .when(side, |v| v.flex_1().min_w(px(0.)))
                            .child(s.image(I::ArrowUpFill, 11., p.text_muted).text_color(up_col))
                            .child(
                                s.dyn_text(
                                    move || SharedString::from(format_speed(values.with(|v| v.2))),
                                    11.5,
                                    p.text_secondary,
                                    true,
                                )
                                .number_of_lines(1),
                            ),
                    ),
            )
            .child(
                s.row(6.)
                    .min_w(px(0.))
                    .child(totals.flex_none())
                    .child(metric_col(
                        s.row(3.)
                            .child(s.image(I::ArrowDownFill, 11., p.text_muted).text_color(down_col))
                            .child(
                                s.dyn_text(
                                    move || SharedString::from(format_bytes(values.with(|v| v.3))),
                                    11.5,
                                    p.text_secondary,
                                    true,
                                )
                                .number_of_lines(1),
                            ),
                    ))
                    .child(
                        s.row(3.)
                            .when(side, |v| v.flex_1().min_w(px(0.)))
                            .child(s.image(I::ArrowUpFill, 11., p.text_muted).text_color(up_col))
                            .child(
                                s.dyn_text(
                                    move || SharedString::from(format_bytes(values.with(|v| v.4))),
                                    11.5,
                                    p.text_secondary,
                                    true,
                                )
                                .number_of_lines(1),
                            ),
                    ),
            )
    };
    if side {
        return view()
            .w(s.p(PHONE_STATUS_WIDTH))
            .h_full()
            .flex_none()
            .relative()
            .overflow_hidden()
            .border_l(s.hairline())
            .border_l_color(p.border)
            .bg(p.hero_bg)
            .on_layout(move |b: &nsh_core::Bounds<Points>| {
                if b.size.width.0 > 0. && b.size.height.0 > 0. {
                    hero_box.set((b.size.width.0 / s.scale, b.size.height.0 / s.scale));
                }
            })
            .child(map)
            .child(view().flex_none().items_center().pt(s.p(6.)).child(earth))
            .child(scroll().flex_1().child(
                view()
                    .px(s.p(8.))
                    .py(s.p(6.))
                    .gap(s.p(6.))
                    .child(info)
                    .child(s.line())
                    .child(telemetry)
                    .child(outlet_bar),
            ));
    }
    view()
        .min_h(s.p(108.))
        .py(s.p(8.))
        .flex_none()
        .bg(p.hero_bg)
        .border_b(s.hairline())
        .border_b_color(p.border)
        .relative()
        .on_layout(move |b: &nsh_core::Bounds<Points>| {
            if b.size.width.0 > 0. && b.size.height.0 > 0. {
                hero_box.set((b.size.width.0 / s.scale, b.size.height.0 / s.scale));
            }
        })
        .child(map)
        .child(
            s.row(10.)
                .px(s.p(14.))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(s.p(4.))
                        .py(s.p(6.))
                        .px(s.p(9.))
                        .bg(p.hero_bg.opacity(if p.is_dark { 0.44 } else { 0.60 }))
                        .rounded(s.p(8.))
                        .child(info)
                        .child(s.line())
                        .child(telemetry)
                        .child(outlet_bar),
                )
                .child(earth),
        )
}

fn footer(
    s: Style,
    c: Chrome,
    pane: Memo<ActivePane>,
    entry: nsh_core::element::ElementRef,
    guided: Memo<bool>,
) -> View {
    let p = s.pal;
    let ui = Ui::get();
    let update = ui.observe(|a| a.has_unskipped_update());
    let tabs = s.row(3.).child(
        PANES
            .into_iter()
            .map(|page| {
                let selected = computed(move || pane.get() == page);
                let is_import = page == ActivePane::Import;
                let nav_ui = Ui::get();
                let tab = button()
                    .h(s.p(26.))
                    .px(s.p(9.))
                    .rounded(s.p(6.))
                    .border(s.hairline())
                    .border_color(move || {
                        if selected.get() {
                            p.accent
                        } else {
                            p.footer_btn_border
                        }
                    })
                    .bg(move || {
                        if selected.get() {
                            p.accent_soft
                        } else {
                            p.footer_btn_bg
                        }
                    })
                    .hover(move |v| v.bg(p.surface_hover))
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .gap(s.p(4.))
                    .accessibility_label(page.label_zh())
                    .selected(move || selected.get())
                    .on_press(move || {
                        if is_import && guided.get_untracked() {
                            nav_ui.send(Message::TutorialSkip);
                        }
                        nav_ui.send(Message::Navigate(page));
                        c.close();
                    })
                    .child(
                        svg(move || pane_icon(page, selected.get()).image_source())
                            .w(s.p(13.))
                            .h(s.p(13.))
                            .flex_none()
                            .text_color(p.text_secondary)
                            .style_when(move || selected.get(), move |v| v.text_color(p.accent)),
                    )
                    .child(
                        s.text(page.label_zh(), 11.5, p.text_secondary, false)
                            .style_when(move || selected.get(), move |v| {
                                v.text_color(p.accent).font_weight(FontWeight::BOLD)
                            }),
                    );
                let wrapped = block_controls(view().child(tab), move || {
                    guided.get() && !is_import
                });
                if is_import {
                    wrapped.element_ref(&entry)
                } else {
                    wrapped
                }
            })
            .collect::<Vec<_>>(),
    );
    let about_pill = block_controls(
        view().relative().child(
            button()
                .h(s.p(26.))
                .w(s.p(26.))
                .rounded(s.p(6.))
                .border(s.hairline())
                .border_color(move || {
                    if pane.get() == ActivePane::About {
                        p.accent
                    } else {
                        p.footer_btn_border
                    }
                })
                .bg(move || {
                    if pane.get() == ActivePane::About {
                        p.accent_soft
                    } else {
                        p.footer_btn_bg
                    }
                })
                .hover(move |v| v.bg(p.surface_hover))
                .items_center()
                .justify_center()
                .accessibility_label("关于与更新")
                .on_press(ui.action(Message::OpenPane(ActivePane::About)))
                .child(s.image(
                    I::InfoDuotone,
                    13.5,
                    p.text_secondary,
                )),
        )
        .child(when(move || update.get(), move || {
            view()
                .absolute()
                .right(s.p(2.))
                .top(s.p(2.))
                .w(s.p(5.))
                .h(s.p(5.))
                .rounded(s.p(2.5))
                .bg(p.accent)
                .pointer_events(nsh_core::PointerEvents::None)
        })),
        move || guided.get(),
    );
    let theme = button()
        .h(s.p(26.))
        .px(s.p(9.))
        .flex_row()
        .items_center()
        .gap(s.p(4.))
        .rounded(s.p(6.))
        .border(s.hairline())
        .border_color(p.footer_btn_border)
        .bg(p.footer_btn_bg)
        .accessibility_label(if p.is_dark { "浅色" } else { "暗色" })
        .on_press(ui.action(Message::ToggleThemeQuick))
        .child(s.image(
            if p.is_dark {
                I::SunFill
            } else {
                I::MoonStarsDuotone
            },
            13.,
            if p.is_dark {
                rgb(0xfbbf24)
            } else {
                rgb(0x4f46e5)
            },
        ))
        .child(s.text(
            if p.is_dark { "浅色" } else { "暗色" },
            11.5,
            p.text_primary,
            true,
        ));
    s.row(4.)
        .px(s.p(10.))
        .h(s.p(40.))
        .flex_none()
        .border_t(s.hairline())
        .border_t_color(p.footer_border)
        .bg(p.footer_bg)
        .child(tabs)
        .child(spacer())
        .child(about_pill)
        .child(block_controls(view().child(theme), move || guided.get()))
}

fn disclaimer(s: Style, preview: bool) -> AnyElement {
    if preview {
        bind("escape", Message::CloseDisclaimerPreview);
    }
    let p = s.pal;
    let ui = Ui::get();
    let dismiss = ui.action(if preview {
        Message::CloseDisclaimerPreview
    } else {
        Message::Noop
    });
    let body = view()
        .w_full()
        .px(s.p(20.))
        .py(s.p(18.))
        .rounded(s.p(11.))
        .border(s.hairline())
        .border_color(if p.is_dark { rgb(0x384154) } else { rgb(0xd4dcea) })
        .bg(if p.is_dark { rgb(0x1a1e28) } else { rgb(0xffffff) })
        .gap(s.p(14.))
        .child(
            s.row(8.)
                .child(s.image(I::ShieldCheckDuotone, 18., p.accent))
                .child(s.text("免责声明", 15., p.text_primary, true)),
        )
        .child(
            view()
                .gap(s.p(10.))
                .child(
                    s.text(
                        "本软件仅供学习交流、科研等非商业性质的用途，严禁将本软件用于商业目的。如有任何商业行为，均与本软件无关。",
                        12.5,
                        p.text_primary,
                        false,
                    )
                    .line_height(s.p(20.)),
                )
                .child(
                    s.text(
                        "本软件本身不提供任何网络代理节点或订阅服务，使用过程中请严格遵守所在国家及地区的法律法规。",
                        12.,
                        p.text_secondary,
                        false,
                    )
                    .line_height(s.p(18.6)),
                ),
        )
        .child(
            s.row(8.)
                .child(spacer())
                .child((!preview).then(|| {
                    s.action("退出", None, Message::DeclineDisclaimer, 30., 16., false, true)
                }))
                .child(s.action(
                    if preview { "我知道了" } else { "同意" },
                    None,
                    if preview {
                        Message::CloseDisclaimerPreview
                    } else {
                        Message::AcceptDisclaimer
                    },
                    30.,
                    18.,
                    true,
                    true,
                )),
        );
    layer()
        .px(s.p(16.))
        .items_center()
        .justify_center()
        .child(
            layer()
                .bg(if p.is_dark {
                    rgb(0).opacity(0.62)
                } else {
                    rgb(0x0f172a).opacity(0.38)
                })
                .on_press(dismiss),
        )
        .child(
            view()
                .w_full()
                .max_w(s.p(360.))
                .p(s.hairline())
                .rounded(s.p(12.))
                .bg(rgb(0x0f172a).opacity(0.15))
                .child(body),
        )
        .into_element()
}

pub fn mini_screen() -> AnyElement {
    let ui = Ui::get();
    for (k, m) in [
        ("F7", Message::ShowMain),
        ("escape", Message::ShowMain),
        ("F4", Message::ToggleThemeQuick),
        ("F8", Message::ToggleMiniStyle),
    ] {
        bind(k, m);
    }
    let appearance = ui.observe(|a| {
        (
            a.settings.theme,
            a.display_plan.app_scale_factor,
            a.settings.mini_style,
        )
    });
    let sample = ui.sample(|a| {
        if a.is_connected() {
            (
                true,
                a.speed_down_bps,
                a.speed_up_bps,
                a.speed_history.iter().copied().collect::<Vec<_>>(),
            )
        } else {
            (
                false,
                a.mini_down_bps,
                a.mini_up_bps,
                a.mini_history.iter().copied().collect(),
            )
        }
    });
    let hovered = signal(false);
    dynamic(move || {
        let (theme, scale, kind) = appearance.get();
        let p = OrbsiPalette::for_mode(theme);
        let s = Style { scale, pal: p };
        let meter = kind == MiniStyle::Meter;
        let surface = if p.is_dark {
            rgb(0x1b1e24)
        } else {
            rgb(0xffffff)
        };
        let wheel = ui.action(Message::ToggleMiniStyle);
        view()
            .relative()
            .flex_1()
            .overflow_hidden()
            .window_drag(true)
            .when(cfg!(target_os = "macos"), |v| v.rounded(s.p(7.)))
            .border(s.hairline())
            .border_color(if p.is_dark {
                rgb(0x363c48)
            } else {
                rgb(0xd0d8e4)
            })
            .bg(surface)
            .on_mouse_enter(move |_: &nsh_core::MouseEvent| hovered.set(true))
            .on_mouse_leave(move |_: &nsh_core::MouseEvent| hovered.set(false))
            .on_wheel(move |_: &nsh_core::WheelEvent| wheel())
            .child({
                let indicator_col = move || {
                    sample.with(|(on, _, _, _)| {
                        if *on {
                            p.success
                        } else {
                            p.text_muted
                        }
                    })
                };
                let dot = canvas(move || {
                    let (on, _, _, _) = sample.get();
                    let indicator = if on { p.success } else { p.text_muted };
                    GlowingDotCanvas {
                        color: indicator,
                        glow: on,
                    }
                    .paint(11., 11., s.scale)
                })
                .w(s.p(11.))
                .h(s.p(11.));
                let d = s
                    .row(2.)
                    .child(s.image(I::ArrowDownFill, 10., p.text_muted).text_color(move || {
                        sample.with(|(on, down, _, _)| {
                            if *on {
                                p.success
                            } else if *down > 0 {
                                p.accent
                            } else {
                                p.text_muted
                            }
                        })
                    }))
                    .child(
                        s.dyn_text(
                            move || SharedString::from(format_speed_parts(sample.with(|v| v.1)).0),
                            11.5,
                            p.text_muted,
                            true,
                        )
                        .text_color(move || {
                            sample.with(|(on, down, _, _)| {
                                if *on || *down > 0 {
                                    p.text_primary
                                } else {
                                    p.text_muted
                                }
                            })
                        })
                        .number_of_lines(1),
                    )
                    .child(
                        s.dyn_text(
                            move || SharedString::from(format_speed_parts(sample.with(|v| v.1)).1),
                            11.,
                            p.text_muted,
                            false,
                        )
                        .number_of_lines(1),
                    );
                let u = s
                    .row(2.)
                    .child(s.image(I::ArrowUpFill, 10., p.text_muted).text_color(move || {
                        if sample.with(|v| v.0) {
                            p.accent
                        } else {
                            p.text_muted
                        }
                    }))
                    .child(
                        s.dyn_text(
                            move || SharedString::from(format_speed_parts(sample.with(|v| v.2)).0),
                            11.5,
                            p.text_muted,
                            true,
                        )
                        .text_color(move || {
                            sample.with(|(on, _, up, _)| {
                                if *on || *up > 0 {
                                    p.text_primary
                                } else {
                                    p.text_muted
                                }
                            })
                        })
                        .number_of_lines(1),
                    )
                    .child(
                        s.dyn_text(
                            move || SharedString::from(format_speed_parts(sample.with(|v| v.2)).1),
                            11.,
                            p.text_muted,
                            false,
                        )
                        .number_of_lines(1),
                    );
                if meter {
                    s.row(0.)
                        .h_full()
                        .child(
                            view()
                                .w(s.p(24.))
                                .h_full()
                                .items_center()
                                .justify_center()
                                .gap(s.p(4.))
                                .border_r(s.p(1.))
                                .border_r_color(p.border_subtle)
                                .child(dot)
                                .child(
                                    s.row(1.).items_end().child(
                                        [4., 7.5, 5.5]
                                            .map(|h| view().w(s.p(2.)).h(s.p(h)).bg(indicator_col)),
                                    ),
                                ),
                        )
                        .child(
                            view()
                                .flex_1()
                                .h_full()
                                .relative()
                                .justify_center()
                                .pl(s.p(7.))
                                .child(
                                    canvas(move || {
                                        let (on, down, up, history) = sample.get();
                                        let traffic = down > 0 || up > 0;
                                        let indicator = if on {
                                            p.success
                                        } else if traffic {
                                            p.accent
                                        } else {
                                            p.text_muted
                                        };
                                        MiniWaveCanvas {
                                            samples: history,
                                            color: indicator,
                                            active: on || traffic,
                                        }
                                        .paint(94., 24., scale)
                                    })
                                    .absolute()
                                    .bottom(px(0.))
                                    .left(px(0.))
                                    .right(px(0.))
                                    .w_full()
                                    .h(s.p(24.)),
                                )
                                .child(d)
                                .child(u),
                        )
                        .into_element()
                } else {
                    s.row(0.)
                        .pl(s.p(8.))
                        .pr(s.p(8.))
                        .h_full()
                        .child(dot.flex_none())
                        .child(view().w(s.p(5.)).flex_none())
                        .child(d.flex_1().min_w(px(0.)))
                        .child(view().w(s.p(4.)).flex_none())
                        .child(u.flex_1().min_w(px(0.)).justify_end())
                        .into_element()
                }
            })
            .child(when(
                move || hovered.get(),
                move || {
                    view()
                        .window_drag(false)
                        .absolute()
                        .left(s.p(2.))
                        .top(s.p(2.))
                        .w(s.p(22.))
                        .h(s.p(if meter { 18. } else { 28. }))
                        .rounded(s.p(4.))
                        .bg(surface)
                        .child(
                            button()
                                .h_full()
                                .w_full()
                                .items_center()
                                .justify_center()
                                .accessibility_label("返回主窗口")
                                .on_press(Ui::get().action(Message::ShowMain))
                                .child(s.image(
                                    I::ArrowsOutSimpleFill,
                                    if meter { 11. } else { 13. },
                                    p.accent,
                                )),
                        )
                },
            ))
    })
}

const PHONE_STATUS_WIDTH: f32 = 224.;
#[cfg(target_os = "android")]
const PHONE_DESIGN_WIDTH: f32 = 376.;

#[cfg(target_os = "android")]
fn phone_nav_icon(
    s: Style,
    size: f32,
    selected: Memo<bool>,
    icon: impl Fn(bool) -> I + 'static,
) -> Svg {
    svg(move || icon(selected.get()).image_source())
        .w(s.p(size))
        .h(s.p(size))
        .flex_none()
        .text_color(s.pal.text_secondary)
        .style_when(move || selected.get(), move |v| v.text_color(s.pal.accent))
}

fn content_panes(
    s: Style,
    pane: Memo<ActivePane>,
    retain: impl Fn() -> bool + Copy + 'static,
) -> View {
    // Keep visited nodes/settings laid out at the viewport size while switching
    // between them. Leaving this pair or backgrounding releases the inactive page.
    let return_page = |page, build: fn(Style) -> AnyElement| {
        let mounted = signal(false);
        let root = element_ref();
        let focused = signal(false);
        root.on_focus_in(move || focused.set(true));
        root.on_focus_out(move || focused.set(false));
        effect(move || {
            let current = pane.get();
            if current == page {
                mounted.set(true);
            } else if mounted.get_untracked() {
                #[cfg(target_os = "android")]
                let editing = matches!(page, ActivePane::Nodes | ActivePane::Settings)
                    && (focused.get_untracked() || untracked(keyboard_height).0 > 0.);
                #[cfg(not(target_os = "android"))]
                let editing = focused.get_untracked();
                if editing || !matches!(current, ActivePane::Nodes | ActivePane::Settings) || !retain()
                {
                    // A hidden editor must release native keyboard focus.
                    mounted.set(false);
                }
            }
        });
        when(move || mounted.get(), move || {
            let hidden = move || pane.get() != page;
            block_controls(layer().element_ref(&root), hidden)
                .style_when(hidden, |v| v.invisible())
                .child(build(s))
        })
    };
    view()
        .relative()
        .flex_1()
        .min_h(px(0.))
        .child(return_page(ActivePane::Nodes, panes::nodes))
        .child(return_page(ActivePane::Settings, panes::settings))
        .child(dynamic(move || match pane.get() {
            ActivePane::Import => Some(panes::subscriptions(s)),
            ActivePane::About => Some(panes::about(s)),
            ActivePane::Diagnostics => Some(panes::diagnostics(s)),
            #[cfg(target_os = "android")]
            ActivePane::AppProxy => Some(panes::app_proxy(s)),
            ActivePane::Nodes | ActivePane::Settings => None,
        }))
}

#[cfg(target_os = "android")]
pub fn phone_screen() -> AnyElement {
    let ui = Ui::get();
    let theme = ui.observe(|a| a.settings.theme);
    effect(move || {
        use orbsi_core::config::ThemeMode;
        set_color_scheme(if theme.get() == ThemeMode::Dark {
            Appearance::Dark
        } else {
            Appearance::Light
        });
    });
    let subscription_tab = element_ref();
    let globe = element_ref();
    let pane = ui.observe(|a| a.pane);
    let modal = ui.observe(|a| {
        (
            !a.settings.disclaimer_accepted,
            a.disclaimer_preview_open,
            a.tutorial_step,
        )
    });
    let open_overlay = ui.observe(|a| {
        (
            a.ai_picker_open,
            a.editing_profile_id.is_some() || a.confirm_delete_profile_id.is_some(),
            a.diag_selected_id.is_some() || a.user_rules_open,
        )
    });
    let back = ui.clone();
    on_back_press(move || {
        let (first, preview, step) = modal.get_untracked();
        let cur = pane.get_untracked();
        let (ai_open, import_open, diag_open) = open_overlay.get_untracked();
        if first {
            false
        } else if preview {
            back.send(Message::CloseDisclaimerPreview);
            true
        } else if let Some(step) = step {
            back.send(if step == 0 {
                Message::TutorialSkip
            } else {
                Message::TutorialPrev
            });
            true
        } else if (cur == ActivePane::Nodes && ai_open)
            || (cur == ActivePane::Import && import_open)
            || (cur == ActivePane::Diagnostics && diag_open)
        {
            back.send(Message::EscapePressed);
            true
        } else if cur == ActivePane::AppProxy {
            back.send(Message::Navigate(ActivePane::Settings));
            true
        } else if cur != ActivePane::Nodes {
            back.send(Message::Navigate(ActivePane::Nodes));
            true
        } else {
            false
        }
    });
    let layout = computed(|| {
        let size = nsh_core::element::window();
        let inset = safe_area();
        let width = (size.width - inset.left - inset.right).0;
        // Exclude bottom IME/keyboard inset when evaluating orientation so popping up the Android
        // soft keyboard never flips `side` and destroys active inputs mid-typing.
        let full_height = (size.height - inset.top).0;
        let side = width >= 540. && width > full_height * 1.1;
        let scale = if side {
            width / (PHONE_DESIGN_WIDTH + PHONE_STATUS_WIDTH)
        } else {
            size.width.0 / PHONE_DESIGN_WIDTH
        };
        (side, scale.clamp(0.80, 1.12))
    });
    dynamic(move || {
        let (side, scale) = layout.get();
        let s = Style {
            scale,
            pal: OrbsiPalette::for_mode(theme.get()),
        };
        let p = s.pal;
        crate::controls::scrollbars(s);
        let nav = s
            .row(0.)
            .h(px(56.))
            .flex_none()
            .border_t(px(1.))
            .border_t_color(p.footer_border)
            .bg(p.footer_bg)
            .child(
                PANES
                    .into_iter()
                    .map(|page| {
                        let locked = computed(move || {
                            let (first, preview, step) = modal.get();
                            first
                                || preview
                                || (step.is_some()
                                    && !(step == Some(0) && page == ActivePane::Import))
                        });
                        let selected = computed(move || pane.get() == page);
                        let ui = Ui::get();
                        let tab = button()
                            .accessibility_label(page.label_zh())
                            .disabled(move || locked.get())
                            .selected(move || selected.get())
                            .flex_1()
                            .h_full()
                            .items_center()
                            .justify_center()
                            .gap(px(3.))
                            .on_press(move || {
                                if page == ActivePane::Import && modal.get_untracked().2 == Some(0)
                                {
                                    ui.send(Message::TutorialSkip);
                                }
                                ui.send(Message::Navigate(page));
                            })
                            .child(phone_nav_icon(s, 19., selected, move |on| {
                                pane_icon(page, on)
                            }))
                            .child(
                                s.text(page.label_zh(), 12., p.text_secondary, false)
                                    .style_when(
                                        move || selected.get(),
                                        move |v| {
                                            v.text_color(p.accent).font_weight(FontWeight::BOLD)
                                        },
                                    ),
                            );
                        let cell = view()
                            .h_full()
                            .flex_1()
                            .accessibility_elements_hidden(move || locked.get())
                            .child(tab);
                        if page == ActivePane::Import {
                            cell.element_ref(&subscription_tab)
                        } else {
                            cell
                        }
                    })
                    .collect::<Vec<_>>(),
            );
        let in_about = computed(move || pane.get() == ActivePane::About);
        let pending_update = ui.observe(|a| a.has_unskipped_update());
        let about_btn = view()
            .relative()
            .child(s.icon_button_with_image(
                phone_nav_icon(s, 18., in_about, |_| I::InfoDuotone),
                "关于与更新",
                Ui::get().action(Message::OpenPane(ActivePane::About)),
            ))
            .child(when(move || pending_update.get(), move || {
                view()
                    .absolute()
                    .right(px(6.))
                    .top(px(6.))
                    .w(px(6.))
                    .h(px(6.))
                    .rounded(px(3.))
                    .bg(p.accent)
                    .pointer_events(nsh_core::PointerEvents::None)
            }));
        let inset = safe_area();
        let content = view()
            .flex_1()
            .min_h(px(0.))
            .accessibility_elements_hidden(move || modal.get() != (false, false, None))
            .pointer_events(move || {
                if modal.get() == (false, false, None) {
                    nsh_core::PointerEvents::Auto
                } else {
                    nsh_core::PointerEvents::None
                }
            })
            .child(
                s.row(8.)
                    .px(px(14.))
                    .h(px(48.))
                    .bg(p.titlebar_bg)
                    .child(s.text("Orbsi", 18., p.text_primary, true))
                    .child(spacer())
                    .child(about_btn),
            );
        let status = hero(s, Some(globe), side);
        let panes = content_panes(s, pane, || lifecycle() != nsh_core::platform::Lifecycle::Background)
            .min_w(px(0.));
        let content = if side {
            content.child(view().flex_row().flex_1().min_h(px(0.)).child(panes).child(status))
        } else {
            content.child(status).child(panes)
        };
        view()
            .flex_1()
            .pt(inset.top)
            .pb(inset.bottom)
            .pl(inset.left)
            .pr(inset.right)
            .bg(p.window_bg)
            .child(
                view()
                    .relative()
                    .flex_1()
                    .child(content)
                    .child(nav)
                    .child(dynamic(move || {
                        let (first, preview, step) = modal.get();
                        if first || preview {
                            Some(disclaimer(s, preview))
                        } else if let Some(step) = step {
                            Some(anchored_tutorial(
                                s,
                                step,
                                if step == 0 { subscription_tab } else { globe },
                            ))
                        } else {
                            None
                        }
                    })),
            )
    })
}

fn anchored_tutorial(s: Style, step: u8, target: nsh_core::element::ElementRef) -> AnyElement {
    let ui = Ui::get();
    let empty = ui.observe(|a| a.nodes.is_empty() && !a.loading_initial);
    let first = step == 0;
    let advance = {
        let ui = ui.clone();
        move || {
            ui.send(Message::TutorialNext);
            if !first && empty.get_untracked() {
                ui.send(Message::Navigate(ActivePane::Import));
            }
        }
    };
    #[cfg(not(target_os = "android"))]
    {
        bind("escape", Message::TutorialSkip);
        bind("left", Message::TutorialPrev);
        for key in ["enter", "space", "right"] {
            let advance = advance.clone();
            on_key(key, move |_| advance());
        }
    }
    let overlay = element_ref();
    let layout = signal(None);
    let p = s.pal;

    layer()
        .element_ref(&overlay)
        .pointer_events(nsh_core::PointerEvents::BoxNone)
        .on_layout(move |_: &nsh_core::Bounds<Points>| {
            spawn(async move {
                if let (Some(root), Some(control)) =
                    (overlay.measure().await, target.measure().await)
                {
                    let x = (control.page.x - root.page.x).0;
                    let y = (control.page.y - root.page.y).0;
                    layout.set(Some((root.frame.size, x, y, control.frame.size)));
                }
            });
        })
        .child(dynamic(move || {
            let (area, x, y, size) = layout.get()?;
            let (w, h) = (area.width.0, area.height.0);
            let gap = 12. * s.scale;
            let inset = if first && cfg!(target_os = "android") {
                4.
            } else {
                0.
            };
            let cutout = Rect {
                x: x + inset,
                y: y + inset,
                width: size.width.0 - inset * 2.,
                height: size.height.0 - inset * 2.,
            };
            let mask = canvas(
                TutorialSpotlightCanvas {
                    cutout,
                    is_circle: !first,
                    is_dark: p.is_dark,
                    accent: p.accent,
                }
                .paint(w, h, 1.),
            )
            .w_full()
            .h_full()
            .pointer_events(nsh_core::PointerEvents::None);

            let beside = !first && w > h;
            let available_width = if beside { x } else { w };
            let card_width = (available_width - 2. * gap).clamp(1., 360. * s.scale);
            let left =
                (x + (size.width.0 - card_width) / 2.).clamp(gap, (w - card_width - gap).max(gap));
            let card = view()
                .absolute()
                .left(px(if beside {
                    (x - card_width - gap).max(gap)
                } else {
                    left
                }))
                .w(px(card_width))
                .px(s.p(14.))
                .py(s.p(10.))
                .gap(s.p(6.))
                .rounded(s.p(10.))
                .border(s.hairline())
                .border_color(p.border)
                .bg(p.window_bg);
            let card = if first {
                card.bottom(px((h - y + gap).max(gap)))
            } else if beside {
                card.top(px(gap))
            } else {
                card.top(px(y + size.height.0 + gap))
            };
            let go_import = !first && empty.get();
            let card = card
                .child(
                    s.row(8.)
                        .child(s.text(
                            if first { "导入订阅" } else { "连接 VPN" },
                            14.5,
                            p.text_primary,
                            true,
                        ))
                        .child(spacer())
                        .child(s.text(
                            if first { "1 / 2" } else { "2 / 2" },
                            11.5,
                            p.text_muted,
                            false,
                        )),
                )
                .child(s.text(
                    if first {
                        if cfg!(not(target_os = "android")) {
                            "点下方「订阅」即可添加订阅链接、clash:// 链接或本地 YAML，也可直接拖拽文件到窗口。"
                        } else {
                            "点下方「订阅」即可添加订阅链接、clash:// 链接或本地 YAML。"
                        }
                    } else if cfg!(windows) {
                        "在「节点」选好节点，再点右上角的地球连接。首次连接需一次 UAC 授权。"
                    } else {
                        "在「节点」选好节点，再点右上角的地球连接。首次连接时，按系统提示授权。"
                    },
                    12.5,
                    p.text_secondary,
                    false,
                ))
                .child(
                    s.row(8.)
                        .child(guide_button(
                            s,
                            if first { "跳过" } else { "上一步" },
                            false,
                            ui.action(if first {
                                Message::TutorialSkip
                            } else {
                                Message::TutorialPrev
                            }),
                        ))
                        .child(spacer())
                        .child(guide_button(
                            s,
                            if first {
                                "下一步"
                            } else if go_import {
                                "去导入"
                            } else {
                                "完成"
                            },
                            true,
                            advance.clone(),
                        )),
                );
            Some(
                layer()
                    .pointer_events(nsh_core::PointerEvents::BoxNone)
                    .child(mask)
                    .child(card),
            )
        }))
        .into_element()
}

fn guide_button(
    s: Style,
    label: &'static str,
    primary: bool,
    action: impl Fn() + 'static,
) -> impl IntoElement {
    let p = s.pal;
    button()
        .accessibility_label(label)
        .min_h(if cfg!(not(target_os = "android")) {
            s.p(28.)
        } else {
            px(48.)
        })
        .px(s.p(14.))
        .rounded(s.p(6.))
        .items_center()
        .justify_center()
        .bg(if primary { p.accent } else { p.surface_card })
        .on_press(action)
        .child(s.text(
            label,
            12.5,
            if primary {
                rgb(0xffffff)
            } else {
                p.text_secondary
            },
            true,
        ))
}
