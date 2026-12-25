use crate::app::{MAIN_WINDOW_TITLE, MINI_WINDOW_TITLE, Message, OrbsiApp, UpdateStage};
use crate::{screens, window_plan};
use nsh_core::{
    desktop::{
        QuitMode, WindowAttributes, WindowFrame, WindowFrameStyle, WindowLevel, WindowPosition,
    },
    element::ImageSrc,
    element::desktop::{self, MenuItem},
    prelude::*,
};
use orbsi_core::config::ProxyMode;
use std::{cell::RefCell, rc::Rc, time::Duration};
use tokio::sync::mpsc::{self, UnboundedSender};

#[derive(Clone)]
pub struct Ui {
    model: Rc<RefCell<OrbsiApp>>,
    changed: Signal<u64>,
    delays: Signal<u64>,
    traffic: Signal<u64>,
    tray: Signal<u64>,
    tx: UnboundedSender<Message>,
}

impl Ui {
    pub fn get() -> Self {
        use_context().expect("Orbsi window context")
    }

    pub fn observe<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&OrbsiApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.changed.get();
            read(&ui.model.borrow())
        })
    }

    /// Subscribes to both general state updates and high-frequency delay probe progress ticks
    /// so unrelated views never re-evaluate during 2,500-node latency sweeps.
    pub fn observe_delays<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&OrbsiApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.changed.get();
            ui.delays.get();
            read(&ui.model.borrow())
        })
    }

    pub fn sample<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&OrbsiApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.changed.get();
            ui.traffic.get();
            read(&ui.model.borrow())
        })
    }

    pub fn observe_tray<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&OrbsiApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.tray.get();
            read(&ui.model.borrow())
        })
    }

    pub fn send(&self, msg: Message) {
        let _ = self.tx.send(msg);
    }
    pub fn action(&self, msg: Message) -> impl Fn() + 'static + use<> {
        let tx = self.tx.clone();
        move || {
            let _ = tx.send(msg.clone());
        }
    }
}

#[component]
pub fn Orbsi() -> impl IntoElement {
    #[cfg(not(target_os = "android"))]
    desktop::set_quit_mode(QuitMode::Explicit);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let app = match OrbsiApp::boot(tx.clone()) {
        Ok(app) => app,
        Err(error) => {
            #[cfg(target_os = "android")]
            return text(error).into_element();
            #[cfg(not(target_os = "android"))]
            return desktop::window()
                .id("error")
                .title(MAIN_WINDOW_TITLE)
                .on_close_press(|_| desktop::quit())
                .content(move || text(error.clone()))
                .into_element();
        }
    };
    let ui = Ui {
        model: Rc::new(RefCell::new(app)),
        tx,
        changed: signal(0),
        delays: signal(0),
        traffic: signal(0),
        tray: signal(0),
    };
    provide_context(ui.clone());
    // Listen for OS deep-link events (`orbsi://` and `clash://`) on macOS & Android.
    let link_ui = ui.clone();
    spawn(async move {
        loop {
            let url = nsh_core::element::next_url_scheme_open().await;
            if !url.is_empty() {
                link_ui.send(Message::OpenDeepLink(url));
            }
        }
    });
    let dispatch = ui.clone();
    spawn(async move {
        let classify = |msg: &Message, model: &OrbsiApp| -> u8 {
            // 0 = silent, 1 = traffic, 2 = delays, 3 = general changed, 4 = quiet health sample
            match msg {
                Message::TrafficPollTick
                | Message::ResetPollClock
                | Message::WindowMinimized(_)
                | Message::Noop
                | Message::FlushMiniStyleSave(_) => 0,
                Message::TrafficSampleReady(_, Some(sample), _)
                    if model.settings.claude_us_only && sample.claude_blocked && !model.claude_blocked => 3,
                Message::MiniSpeedPollTick | Message::TrafficSampleReady(..) => 1,
                Message::DelayProgress(..)
                | Message::AiDelayProgress(..)
                | Message::ActiveNodeProbeDone { .. }
                | Message::ActiveAiProbeDone { .. }
                | Message::SingleNodePingDone { .. } => 2,
                #[cfg(not(target_os = "android"))]
                Message::Network(crate::app::network::Action::Sample(..)) => {
                    let _ = model;
                    4
                }
                _ => 3,
            }
        };
        let affects_tray = |msg: &Message| -> bool {
            matches!(
                msg,
                Message::ToggleMini
                    | Message::ShowMain
                    | Message::ToggleVisible
                    | Message::AcceptDisclaimer
                    | Message::ToggleConnect
                    | Message::ConnectDone { .. }
                    | Message::DisconnectDone
                    | Message::WakeRecoveryDone(..)
                    | Message::BootProfile(..)
                    | Message::Activated(..)
                    | Message::SelectMode(_)
                    | Message::ModeApplied { .. }
                    | Message::CycleMode
                    | Message::SelectNode(_)
                    | Message::SelectNodeFromRow(_)
                    | Message::NodeApplied(..)
                    | Message::StepNode(_)
                    | Message::SelectFastestNode
                    | Message::SelectBestAiNode
                    | Message::FailoverDone { .. }
                    | Message::AiFailoverDone { .. }
                    | Message::SetAiProfile(_)
                    | Message::AiProfileLoaded(..)
                    | Message::SelectAiNode(_)
                    | Message::AiNodeApplied(..)
                    | Message::ToggleFavoriteNode(_)
                    | Message::ToggleLocalProxy
                    | Message::ApplyLocalProxyPort
                    | Message::ConfigReloaded { .. }
                    | Message::RefreshApplied(..)
                    | Message::ProfilePrepared(..)
                    | Message::UrlRefreshDone { .. }
                    | Message::DeleteProfile(_)
                    | Message::DelaysDone(..)
                    | Message::AiDelaysDone(..)
                    | Message::ActiveNodeProbeDone { .. }
                    | Message::ActiveAiProbeDone { .. }
                    | Message::SingleNodePingDone { .. }
            )
        };
        while let Some(first) = rx.recv().await {
            let mut dirty_changed = false;
            let mut dirty_delays = false;
            let mut dirty_traffic = false;
            let mut dirty_tray = false;
            let mut cur = Some(first);
            while let Some(msg) = cur {
                let kind = classify(&msg, &dispatch.model.borrow());
                let maybe_tray = affects_tray(&msg);
                let woke_visibility = matches!(
                    msg,
                    Message::ShowMain
                        | Message::ToggleVisible
                        | Message::ToggleMini
                        | Message::WindowMinimized(false)
                );
                let prev_connected = dispatch.model.borrow().is_connected();
                let prev_banner = if kind == 2 || kind == 4 {
                    Some(dispatch.model.borrow().banner_msg.clone())
                } else {
                    None
                };
                dispatch.model.borrow_mut().update(msg);
                let (now_connected, surface_visible) = {
                    let m = dispatch.model.borrow();
                    (m.is_connected(), (m.visible && !m.minimized) || m.mini)
                };
                if maybe_tray || prev_connected != now_connected {
                    dirty_tray = true;
                }
                if woke_visibility {
                    dirty_traffic = true;
                }
                match kind {
                    0 => {}
                    1 => {
                        if prev_connected == now_connected {
                            // Never repaint background hidden canvases/sparklines every second while hidden to tray.
                            if surface_visible {
                                dirty_traffic = true;
                            }
                        } else {
                            dirty_changed = true;
                        }
                    }
                    2 => {
                        dirty_delays = true;
                        if prev_connected != now_connected
                            || prev_banner.as_ref() != Some(&dispatch.model.borrow().banner_msg)
                        {
                            dirty_changed = true;
                        }
                    }
                    4 => {
                        if prev_connected != now_connected
                            || prev_banner.as_ref() != Some(&dispatch.model.borrow().banner_msg)
                        {
                            dirty_changed = true;
                        }
                    }
                    _ => {
                        dirty_changed = true;
                    }
                }
                cur = rx.try_recv().ok();
            }
            if dirty_changed || dirty_delays || dirty_traffic || dirty_tray {
                batch(|| {
                    if dirty_changed {
                        dispatch.changed.update(|n| *n += 1);
                    }
                    if dirty_delays {
                        dispatch.delays.update(|n| *n += 1);
                    }
                    if dirty_traffic {
                        dispatch.traffic.update(|n| *n += 1);
                    }
                    if dirty_tray {
                        dispatch.tray.update(|n| *n += 1);
                    }
                });
            }
        }
    });
    // One timer for all ordinary subscriptions and the active profile's providers.
    let due = ui.observe(OrbsiApp::next_refresh);
    let refresh_ui = ui.clone();
    effect(move || {
        if let Some(task) = due.get() {
            let delay = task.at.saturating_sub(orbsi_core::config::now_epoch_secs());
            set_timeout(Duration::from_secs(delay), refresh_ui.action(Message::RefreshDue(task)));
        }
    });
    let updates = ui.observe(|a| a.settings.auto_check_updates);
    let check = ui.action(Message::CheckForUpdates(false));
    set_interval(Duration::from_secs(1800), move || {
        if updates.get_untracked() {
            check()
        }
    });
    let tick = ui.clone();
    let sampling = ui.observe(|a| (a.is_connected(), a.mini));
    let was_connected = signal(false);
    effect(move || {
        let (connected, mini) = sampling.get();
        let became_connected = connected && !was_connected.get_untracked();
        was_connected.set(connected);
        if (connected || mini)
            && (!cfg!(target_os = "android")
                || lifecycle() != nsh_core::platform::Lifecycle::Background)
        {
            // Only reset the poll clock on initial connect, NOT on Android Background -> Foreground
            // resume so genuine Doze deep-sleep wall-clock skew can still trigger wake recovery.
            if became_connected {
                tick.send(Message::ResetPollClock);
            }
            set_interval(
                Duration::from_secs(1),
                tick.action(if connected {
                    Message::TrafficPollTick
                } else {
                    Message::MiniSpeedPollTick
                }),
            );
        }
    });
    let downloading = ui.observe(|a| matches!(a.update_stage, UpdateStage::Downloading { .. }));
    let progress = ui.clone();
    effect(move || {
        if downloading.get() {
            set_interval(
                Duration::from_millis(200),
                progress.action(Message::UpdateProgressTick),
            );
        }
    });
    #[cfg(target_os = "android")]
    {
        screens::phone_screen()
    }
    #[cfg(not(target_os = "android"))]
    {
        desktop_windows(ui)
    }
}

#[cfg(not(target_os = "android"))]
fn desktop_windows(ui: Ui) -> AnyElement {
    desktop::on_quit_request(ui.action(Message::ForceQuit));
    #[cfg(any(windows, target_os = "macos"))]
    {
        let net_tx = ui.tx.clone();
        orbsi_core::win_net::spawn_network_change_watcher(move || {
            let _ = net_tx.send(Message::OsNetworkChanged);
        });
    }
    #[cfg(not(target_os = "macos"))]
    desktop::on_reopen(ui.action(Message::ShowMain));
    #[cfg(windows)]
    {
        let sender = ui.tx.clone();
        std::thread::spawn(move || {
            if crate::window_win::wait_for_quit_event_blocking() {
                let _ = sender.send(Message::ForceQuit);
            }
        });
        crate::window_win::spawn_deep_link_listener(ui.tx.clone());
    }
    install_tray(&ui);
    let scale = ui.observe(|a| a.display_plan.app_scale_factor);
    let mini = ui.observe(|a| a.mini);
    let visible = ui.observe(|a| a.visible && !a.mini);
    let mini_size = ui.observe(|a| window_plan::mini_design_size(a.settings.mini_style));
    let s = scale.get_untracked();
    let (mw, mh) = mini_size.get_untracked();
    let main_close = ui.action(Message::CloseWindow);
    let mini_close = ui.action(Message::ShowMain);
    let mut compact_frame = WindowAttributes::default();
    compact_frame.frame = Some(WindowFrameStyle::None);
    compact_frame.resizable = Some(false);
    compact_frame.maximizable = Some(false);
    compact_frame.close_on_press = Some(false);
    let mut mini_attrs = compact_frame.clone();
    mini_attrs.level = Some(WindowLevel::Floating);
    mini_attrs.taskbar = Some(false);
    #[cfg(target_os = "macos")]
    {
        mini_attrs.transparent = Some(true);
        mini_attrs.shadow = Some(true);
    }
    #[cfg(target_os = "macos")]
    type MacMainPlacement = (nsh_core::Bounds<Points>, Option<nsh_core::desktop::DisplayId>);
    #[cfg(target_os = "macos")]
    let mac_main_info: Rc<std::cell::Cell<Option<MacMainPlacement>>> =
        Rc::new(std::cell::Cell::new(None));
    #[cfg(target_os = "macos")]
    let mac_mini_saved: Rc<std::cell::Cell<Option<(f32, f32)>>> =
        Rc::new(std::cell::Cell::new(None));
    #[cfg(target_os = "macos")]
    let mac_main_writer = mac_main_info.clone();
    let minimum = computed(move || {
        let s = scale.get();
        nsh_core::Size::new(
            px((window_plan::MIN_WINDOW_WIDTH * s).ceil()),
            px((window_plan::MIN_WINDOW_HEIGHT * s).ceil()),
        )
    });
    #[cfg(not(target_os = "macos"))]
    let main_attrs = move || {
        let mut attrs = compact_frame.clone();
        attrs.resizable = Some(true);
        attrs.min_size = Some(Some(minimum.get()));
        attrs
    };
    #[cfg(target_os = "macos")]
    let main_attrs = move || {
        let mut attrs = WindowAttributes::default();
        attrs.frame = Some(WindowFrameStyle::Default);
        let mut title_bar = nsh_core::desktop::TitleBarOptions::default();
        title_bar.style = nsh_core::desktop::TitleBarStyle::Hidden;
        title_bar.height = Some(px(screens::MAIN_TITLE_HEIGHT * scale.get()));
        attrs.title_bar = Some(title_bar);
        attrs.resizable = Some(true);
        attrs.maximizable = Some(true);
        attrs.close_on_press = Some(false);
        attrs.min_size = Some(Some(minimum.get()));
        attrs
    };
    let main = desktop::window()
        .id("orbsi-main")
        .title(MAIN_WINDOW_TITLE)
        .attributes(main_attrs)
        .default_size(nsh_core::Size::new(
            px(window_plan::DESIGN_WIDTH * s),
            px(screens::MAIN_CONTENT_HEIGHT * s),
        ))
        .default_position(WindowPosition::Center)
        .on_close_press(move |_| main_close())
        .content(move || {
            let win = desktop::current_window();
            // A second launch can show this window through the existing Win32
            // single-instance path while the model still considers it hidden.
            let visibility = Ui::get();
            win.on_focus_change(move |focused| {
                let hidden_main = {
                    let a = visibility.model.borrow();
                    !a.visible && !a.mini
                };
                if focused && hidden_main {
                    visibility.send(Message::ShowMain);
                }
            });
            let show = win.clone();
            effect(move || {
                if visible.get() {
                    show.show();
                    show.focus()
                } else {
                    show.hide();
                    #[cfg(windows)]
                    crate::window_win::trim_working_set();
                }
            });
            let min_win = win.clone();
            let min_ui = Ui::get();
            let last_min = std::cell::Cell::new(false);
            effect(move || {
                let is_min = min_win.state().is_some_and(|st| st.minimized);
                if is_min != last_min.replace(is_min) {
                    min_ui.send(Message::WindowMinimized(is_min));
                }
            });
            watch_display(&win);
            #[cfg(target_os = "macos")]
            {
                let track_win = win.clone();
                let slot = mac_main_writer.clone();
                effect(move || {
                    if let Some(st) = track_win.state()
                        && st.visible
                        && !st.minimized
                        && st.bounds.size.width.0 > 0.
                    {
                        slot.set(Some((st.bounds, st.display)));
                    }
                });
            }
            #[cfg(target_os = "macos")]
            install_mac_window_commands(&win, &Ui::get());
            {
                let window = win.clone();
                let last_scale = std::cell::Cell::new(s);
                effect(move || {
                    let next = scale.get();
                    let min = minimum.get();
                    let Some(state) = window.state() else { return };
                    if state.mode != nsh_core::desktop::WindowMode::Normal || state.minimized {
                        return;
                    }
                    let frame = state.bounds;
                    let content = state.content_bounds;
                    let extra_w = (frame.size.width.0 - content.size.width.0).max(0.);
                    let extra_h = (frame.size.height.0 - content.size.height.0).max(0.);
                    let prev = last_scale.get();
                    let work = state
                        .display
                        .and_then(desktop::display)
                        .map(|d| d.visible_bounds);
                    if (next - prev).abs() > 0.001 {
                        last_scale.set(next);
                        let unscaled_w = content.size.width.0 / prev.max(0.1);
                        let unscaled_h = content.size.height.0 / prev.max(0.1);
                        // Snap back to exact design dimensions when the user has not manually resized,
                        // eliminating ±1px rounding drift across repeated scale switches.
                        let base_w = if (unscaled_w - window_plan::DESIGN_WIDTH).abs() <= 3.0 {
                            window_plan::DESIGN_WIDTH
                        } else {
                            unscaled_w
                        };
                        let base_h = if (unscaled_h - screens::MAIN_CONTENT_HEIGHT).abs() <= 3.0 {
                            screens::MAIN_CONTENT_HEIGHT
                        } else {
                            unscaled_h
                        };
                        let mut target_cw = (base_w * next).round().max(min.width.0);
                        let mut target_ch = (base_h * next).round().max(min.height.0);
                        if let Some(area) = work {
                            target_cw = target_cw.min((area.size.width.0 - extra_w).max(min.width.0));
                            target_ch =
                                target_ch.min((area.size.height.0 - extra_h).max(min.height.0));
                        }
                        let new_fw = target_cw + extra_w;
                        let new_fh = target_ch + extra_h;
                        // Keep the window anchored around its current visual center and clamped inside work area.
                        let mut new_x = frame.origin.x.0 + (frame.size.width.0 - new_fw) * 0.5;
                        let mut new_y = frame.origin.y.0 + (frame.size.height.0 - new_fh) * 0.5;
                        if let Some(area) = work {
                            let max_x = area.origin.x.0 + (area.size.width.0 - new_fw).max(0.);
                            let max_y = area.origin.y.0 + (area.size.height.0 - new_fh).max(0.);
                            new_x = new_x.clamp(area.origin.x.0, max_x);
                            new_y = new_y.clamp(area.origin.y.0, max_y);
                        }
                        window.set_bounds(WindowFrame {
                            x: Some(px(new_x.round())),
                            y: Some(px(new_y.round())),
                            width: Some(px(new_fw.round())),
                            height: Some(px(new_fh.round())),
                            ..Default::default()
                        });
                        return;
                    }
                    let width = (content.size.width < min.width)
                        .then(|| frame.size.width + min.width - content.size.width);
                    let height = (content.size.height < min.height)
                        .then(|| frame.size.height + min.height - content.size.height);
                    if width.is_some() || height.is_some() {
                        window.set_bounds(WindowFrame {
                            width,
                            height,
                            ..Default::default()
                        });
                    }
                });
            }
            #[cfg(windows)]
            apply_system_frame(MAIN_WINDOW_TITLE, false);
            screens::main_screen()
        });
    let floating = desktop::window()
        .id("orbsi-mini")
        .title(MINI_WINDOW_TITLE)
        .attributes(mini_attrs)
        .default_size(nsh_core::Size::new(px(mw * s), px(mh * s)))
        .open(move || mini.get())
        .on_close_press(move |_| mini_close())
        .content(move || {
            let win = desktop::current_window();
            let min_win = win.clone();
            let min_ui = Ui::get();
            let last_min = std::cell::Cell::new(false);
            effect(move || {
                let is_min = min_win.state().is_some_and(|st| st.minimized);
                if is_min != last_min.replace(is_min) {
                    min_ui.send(Message::WindowMinimized(is_min));
                }
            });
            watch_display(&win);
            #[cfg(windows)]
            {
                let placed = std::cell::Cell::new(false);
                let window = win.clone();
                let origin = Ui::get().model.borrow().mini_origin;
                effect(move || {
                    if !placed.get()
                        && window.state().is_some()
                        && let (Some((x, y)), Some(hwnd)) =
                            (origin, crate::window_win::named_hwnd(MINI_WINDOW_TITLE))
                    {
                        placed.set(true);
                        crate::window_win::move_window_to(hwnd, x, y);
                    }
                });
            }
            #[cfg(target_os = "macos")]
            {
                let placed = std::cell::Cell::new(false);
                let window = win.clone();
                let main_info = mac_main_info.clone();
                let saved_pos = mac_mini_saved.clone();
                effect(move || {
                    let Some(st) = window.state() else { return };
                    let (dw, dh) = mini_size.get();
                    let sc = scale.get();
                    let w_pt = (dw * sc).round();
                    let h_pt = (dh * sc).round();
                    if !placed.get() {
                        placed.set(true);
                        let disp_id = st.display.or_else(|| main_info.get().and_then(|(_, d)| d));
                        let work = disp_id.and_then(desktop::display).map(|d| d.visible_bounds);
                        let (mut tx, mut ty) = if let Some(prev) = saved_pos.get() {
                            prev
                        } else if let Some((mb, _)) = main_info.get() {
                            (
                                mb.origin.x.0 + mb.size.width.0 - w_pt - (10. * sc),
                                mb.origin.y.0 + (6. * sc),
                            )
                        } else {
                            (st.bounds.origin.x.0, st.bounds.origin.y.0)
                        };
                        if let Some(area) = work {
                            let max_x = area.origin.x.0 + (area.size.width.0 - w_pt).max(0.);
                            let max_y = area.origin.y.0 + (area.size.height.0 - h_pt).max(0.);
                            tx = tx.clamp(area.origin.x.0, max_x);
                            ty = ty.clamp(area.origin.y.0, max_y);
                        }
                        saved_pos.set(Some((tx.round(), ty.round())));
                        window.set_bounds(WindowFrame {
                            x: Some(px(tx.round())),
                            y: Some(px(ty.round())),
                            width: Some(px(w_pt)),
                            height: Some(px(h_pt)),
                            ..Default::default()
                        });
                    } else if st.visible && st.bounds.size.width.0 > 0. {
                        saved_pos.set(Some((st.bounds.origin.x.0, st.bounds.origin.y.0)));
                    }
                });
            }
            effect(move || {
                let (w, h) = mini_size.get();
                set_size(&win, w, h, scale.get());
            });
            #[cfg(windows)]
            apply_system_frame(MINI_WINDOW_TITLE, true);
            screens::mini_screen()
        });
    view().child(main).child(floating).into_element()
}

#[cfg(target_os = "macos")]
fn install_mac_window_commands(win: &desktop::WindowRef, ui: &Ui) {
    use crate::app::{ActivePane, SITE_URL};
    use nsh_core::desktop::MenuRole::*;

    let show = {
        let win = win.clone();
        let ui = ui.clone();
        move || {
            ui.send(Message::ShowMain);
            win.show();
            win.focus();
        }
    };
    desktop::on_reopen(show.clone());
    let available = ui.observe(|a| {
        a.settings.disclaimer_accepted && !a.disclaimer_preview_open && a.tutorial_step.is_none()
    });
    let theme = ui.observe(|a| a.settings.theme);
    effect(move || {
        set_color_scheme(if theme.get() == orbsi_core::config::ThemeMode::Dark {
            Appearance::Dark
        } else {
            Appearance::Light
        });
    });

    let ui = ui.clone();
    effect(move || {
        let disabled = !available.get();
        let command = |label, msg| {
            let show = show.clone();
            let send = ui.action(msg);
            MenuItem::new(label).disabled(disabled).on_select(move || {
                show();
                send();
            })
        };
        let role = MenuItem::role;
        let sep = MenuItem::separator;
        desktop::set_application_menu(vec![
            MenuItem::submenu(
                "Orbsi",
                [
                    command("关于 Orbsi", Message::Navigate(ActivePane::About)),
                    sep(),
                    command("设置…", Message::Navigate(ActivePane::Settings)).shortcut("mod+,"),
                    command("连接与分流", Message::Navigate(ActivePane::Diagnostics)).shortcut("mod+3"),
                    sep(),
                    command("智能选优", Message::SelectFastestNode).shortcut("mod+b"),
                    command("节点测速", Message::StartDelayTest).shortcut("mod+r"),
                    sep(),
                    role(Hide),
                    role(HideOthers),
                    role(ShowAll),
                    sep(),
                    role(Quit),
                ],
            ),
            MenuItem::submenu(
                "编辑",
                [
                    role(Undo),
                    role(Redo),
                    sep(),
                    role(Cut),
                    role(Copy),
                    role(Paste),
                    role(SelectAll),
                ],
            ),
            MenuItem::submenu(
                "窗口",
                [
                    role(Close),
                    role(Minimize),
                    role(Zoom),
                    role(ToggleFullScreen),
                    sep(),
                    MenuItem::new("显示主窗口").on_select(show.clone()),
                    MenuItem::new("悬浮网速条")
                        .disabled(disabled)
                        .on_select(ui.action(Message::ToggleMini)),
                ],
            ),
            MenuItem::submenu(
                "帮助",
                [
                    command("使用引导", Message::OpenTutorial),
                    command("Orbsi 官网", Message::OpenExternalUrl(SITE_URL)),
                ],
            ),
        ]);
    });
}

#[cfg(not(target_os = "android"))]
fn watch_display(win: &desktop::WindowRef) {
    let ui = Ui::get();
    let window = win.clone();
    #[cfg(target_os = "macos")]
    {
        let display = computed(move || {
            window
                .state()
                .and_then(|state| state.display.map(|id| (id, state.scale_factor.to_bits())))
        });
        effect(move || {
            if let Some((id, _)) = display.get() {
                ui.send(Message::MacDisplay(id));
            }
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Track both monitor transitions and live per-monitor DPI changes on the same screen.
        let metrics = computed(move || {
            window
                .state()
                .map(|state| (state.display, state.scale_factor.to_bits()))
        });
        let seen = std::cell::Cell::new(None);
        effect(move || {
            if let Some(cur) = metrics.get()
                && seen.replace(Some(cur)).is_some_and(|prev| prev != cur)
            {
                ui.send(Message::Refit);
            }
        });
    }
}
fn set_size(win: &desktop::WindowRef, w: f32, h: f32, s: f32) {
    win.set_bounds(WindowFrame {
        width: Some(px(w * s)),
        height: Some(px(h * s)),
        ..Default::default()
    });
}

fn install_tray(ui: &Ui) {
    let state = ui.observe_tray(|a| {
        let active_name = a.displayed_node().map(|n| n.name.clone());
        let active_ms = a.displayed_node_delay().ms;
        let ai_active = a.displayed_ai_node().map(|n| n.name.clone());
        let ai_active_ms = a.displayed_ai_node_delay().ms;
        let fav_set: std::collections::HashSet<&str> = a
            .settings
            .favorite_nodes
            .iter()
            .map(String::as_str)
            .collect();
        // Build compact tray node list: active node pinned first, then favorites, then fastest (cap 20).
        let mut quick_nodes: Vec<(String, Option<u32>, bool)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if let Some(ref cur) = active_name
            && seen.insert(cur.clone())
        {
            quick_nodes.push((cur.clone(), active_ms, fav_set.contains(cur.as_str())));
        }
        for (i, n) in a.nodes.iter().enumerate() {
            if n.is_info_placeholder() {
                continue;
            }
            if fav_set.contains(n.name.as_str()) && seen.insert(n.name.clone()) {
                let ms = a.node_delays.get(i).and_then(|d| d.ms);
                quick_nodes.push((n.name.clone(), ms, true));
            }
        }
        let mut rest: Vec<(usize, Option<u32>)> = a
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.is_info_placeholder() && !seen.contains(&n.name))
            .map(|(i, _)| (i, a.node_delays.get(i).and_then(|d| d.ms)))
            .collect();
        if rest.iter().any(|(_, ms)| ms.is_some()) {
            rest.sort_by_key(|(_, ms)| (ms.is_none(), *ms));
        }
        for (i, ms) in rest.into_iter().take(20usize.saturating_sub(quick_nodes.len())) {
            quick_nodes.push((a.nodes[i].name.clone(), ms, false));
        }
        // Build AI tray submenu with parity: active AI node pinned first, then favorites + fastest (cap 18).
        let mut quick_ai: Vec<(String, Option<u32>, bool)> = Vec::new();
        let mut seen_ai = std::collections::HashSet::new();
        if let Some(ref cur_ai) = ai_active
            && seen_ai.insert(cur_ai.clone())
        {
            quick_ai.push((cur_ai.clone(), ai_active_ms, fav_set.contains(cur_ai.as_str())));
        }
        let mut ai_rest: Vec<(usize, Option<u32>, bool)> = a
            .ai_nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.is_info_placeholder() && !seen_ai.contains(&n.name))
            .map(|(i, n)| {
                (
                    i,
                    a.ai_delays.get(i).and_then(|d| d.ms),
                    fav_set.contains(n.name.as_str()),
                )
            })
            .collect();
        ai_rest.sort_by_key(|(_, ms, fav)| (!*fav, ms.is_none(), *ms));
        for (i, ms, fav) in ai_rest.into_iter().take(18usize.saturating_sub(quick_ai.len())) {
            quick_ai.push((a.ai_nodes[i].name.clone(), ms, fav));
        }
        (
            a.is_connected(),
            a.is_connecting(),
            a.settings.disclaimer_accepted,
            a.displayed_mode(),
            active_name,
            active_ms,
            ai_active,
            a.mini,
            a.settings.local_proxy_port.is_some(),
            quick_nodes,
            quick_ai,
        )
    });
    let ui = ui.clone();
    let on = ImageSrc::rgba(32, 32, include_bytes!("../../../assets/tray-on-32.rgba"));
    let off = ImageSrc::rgba(32, 32, include_bytes!("../../../assets/tray-off-32.rgba"));
    effect(move || {
        let (
            connected,
            connecting,
            accepted,
            mode,
            node,
            node_ms,
            ai_node,
            mini,
            has_local_proxy,
            quick_nodes,
            quick_ai,
        ) = state.get();
        let status_line = if connected {
            let name = node.as_deref().unwrap_or("已连接");
            match node_ms {
                Some(ms) => format!("● {name} · {ms}ms"),
                None => format!("● {name} · 已连接"),
            }
        } else if connecting {
            "◐ 正在连接 TUN…".to_string()
        } else {
            format!("○ 未连接 · {}", mode.label_zh())
        };
        let toggle = if connected {
            "断开 TUN 连接"
        } else if connecting {
            "取消连接"
        } else {
            "开启 TUN 连接"
        };
        let mut items = vec![
            MenuItem::new(status_line).disabled(true),
        ];
        if let Some(ref ai_n) = ai_node {
            items.push(
                MenuItem::new(format!(
                    "✦ AI 专线 · {}",
                    crate::format::truncate_visual(ai_n, 22)
                ))
                .disabled(true),
            );
        }
        items.extend([
            MenuItem::separator(),
            MenuItem::new("显示 Orbsi 窗口").on_select(ui.action(Message::ShowMain)),
            MenuItem::new(toggle)
                .disabled(!accepted)
                .on_select(ui.action(Message::ToggleConnect)),
            MenuItem::new("智能选优（切换最快节点）")
                .disabled(!accepted || quick_nodes.is_empty())
                .on_select(ui.action(Message::SelectFastestNode)),
            MenuItem::new("悬浮网速条")
                .disabled(!accepted)
                .checked(mini)
                .on_select(ui.action(Message::ToggleMini)),
            MenuItem::separator(),
        ]);
        for m in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
            items.push(
                MenuItem::new(m.label_zh())
                    .disabled(!accepted)
                    .checked(mode == m)
                    .on_select(ui.action(Message::SelectMode(m))),
            );
        }
        if !quick_nodes.is_empty() {
            items.push(MenuItem::separator());
            let node_items: Vec<MenuItem> = quick_nodes
                .into_iter()
                .map(|(name, ms, fav)| {
                    let prefix = if fav { "★ " } else { "" };
                    let suffix = ms.map(|v| format!("  ({v}ms)")).unwrap_or_default();
                    let label = format!(
                        "{prefix}{}{suffix}",
                        crate::format::truncate_visual(&name, 26)
                    );
                    let checked = node.as_deref() == Some(name.as_str());
                    MenuItem::new(label)
                        .disabled(!accepted)
                        .checked(checked)
                        .on_select(ui.action(Message::SelectNode(name)))
                })
                .collect();
            items.push(MenuItem::submenu("切换节点", node_items));
        }
        if !quick_ai.is_empty() {
            let ai_items: Vec<MenuItem> = quick_ai
                .into_iter()
                .map(|(name, ms, fav)| {
                    let prefix = if fav { "★ " } else { "" };
                    let suffix = ms.map(|v| format!("  ({v}ms)")).unwrap_or_default();
                    let label = format!(
                        "{prefix}{}{suffix}",
                        crate::format::truncate_visual(&name, 26)
                    );
                    let checked = ai_node.as_deref() == Some(name.as_str());
                    MenuItem::new(label)
                        .disabled(!accepted)
                        .checked(checked)
                        .on_select(ui.action(Message::SelectAiNode(name)))
                })
                .collect();
            items.push(MenuItem::submenu("AI 专线", ai_items));
        }
        items.push(MenuItem::separator());
        items.push(
            MenuItem::new("刷新 DNS / Fake-IP 缓存")
                .disabled(!accepted)
                .on_select(ui.action(Message::FlushDnsCache)),
        );
        if has_local_proxy {
            items.push(
                MenuItem::new("复制终端代理命令")
                    .disabled(!accepted)
                    .on_select(ui.action(Message::CopyTerminalProxyCmd)),
            );
        }
        items.push(
            MenuItem::new("连接与分流诊断")
                .disabled(!accepted)
                .on_select(ui.action(Message::OpenPane(crate::app::ActivePane::Diagnostics))),
        );
        items.extend([
            MenuItem::separator(),
            MenuItem::new("退出 Orbsi").on_select(ui.action(Message::ForceQuit)),
        ]);
        let tip = if connected {
            match ai_node {
                Some(ref ai_n) => format!(
                    "Orbsi · {} · AI: {} · {}",
                    node.unwrap_or_default(),
                    ai_n,
                    mode.label_zh()
                ),
                None => format!("Orbsi · {} · {}", node.unwrap_or_default(), mode.label_zh()),
            }
        } else {
            format!("Orbsi · 未连接 · {}", mode.label_zh())
        };
        let click = ui.action(Message::ToggleVisible);
        desktop::set_tray(
            desktop::tray()
                .icon(if connected { on.clone() } else { off.clone() })
                .tooltip(tip)
                .menu(items)
                .on_click(move |_| click()),
        );
    });
}

#[cfg(windows)]
fn apply_system_frame(title: &'static str, mini: bool) {
    let mode = Ui::get().observe(|a| a.settings.theme);
    let win = desktop::current_window();
    let mounted = computed(move || win.state().is_some());
    if !mini {
        let tx = Ui::get().tx;
        effect(move || {
            if mounted.get() {
                let tx = tx.clone();
                spawn(async move {
                    let _ = run_on_main_thread(move || {
                        if let Some(hwnd) = crate::window_win::orbsi_hwnd() {
                            crate::window_win::install_view_menu_shortcut(hwnd, tx);
                        }
                    })
                    .await;
                });
            }
        });
    }
    effect(move || {
        if mounted.get() {
            crate::window_win::theme_frame(
                title,
                crate::theme::OrbsiPalette::for_mode(mode.get()),
                mini,
            );
        }
    });
}
