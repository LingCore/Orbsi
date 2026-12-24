//! Desktop network monitoring, separate from the local /traffic stream.
use super::{Message, OrbsiApp};
use orbsi_core::{
    config::{DelayError, DelayResult, ProxyMode},
    diagnostics::{Counts, Errors, Event, Health, Journal, Reason},
    mihomo::ProxyFlowScope,
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum Action {
    Export,
    Exported(Result<(), String>),
    Reconnect,
    Baseline(u64, super::PhysicalPath),
    PathReady(u64, Instant, u64, (bool, bool)),
    FollowUp(u64, u64),
    Sample(u64, Option<(Health, u64)>),
    Checked {
        generation: u64,
        probe: u64,
        reason: Reason,
        result: DelayResult,
        link_up: bool,
        aborted_active_stream: bool,
    },
    AiChecked {
        token: u64,
        generation: u64,
        result: DelayResult,
        link_up: bool,
        aborted_active_stream: bool,
    },
}

#[derive(Default)]
struct Session {
    last_sample: Option<Instant>,
    unavailable_since: [Option<Instant>; 2],
    offset: u64,
    previous: Option<Health>,
    checking: Option<u64>,
    last_check: Option<Instant>,
    ai_checking: Option<u64>,
    last_ai_check: Option<Instant>,
}

impl Session {
    // Duration between confirmed failure and a successful probe of the actual
    // selected outlet. Candidate measurements cannot establish recovery.
    fn outlet_event(&mut self, ai: bool, result: DelayResult, confirmed: bool) -> Option<Event> {
        let since = &mut self.unavailable_since[usize::from(ai)];
        if result.is_ok() {
            if let Some(start) = since.take() {
                return Some(Event::OutletRecovered {
                    ai,
                    observed_ms: start.elapsed().as_millis() as u64,
                });
            }
        } else if confirmed && result != Err(DelayError::Controller) && since.is_none() {
            *since = Some(Instant::now());
            return Some(Event::OutletUnavailable { ai });
        }
        None
    }

    fn burst(failed: u32, prior: u32, routes: u32) -> bool {
        failed > 0 && (failed >= 3 || (routes == 0 && failed.saturating_add(prior) >= 3))
    }

    fn ai_burst(log: Errors, prev: Errors) -> bool {
        log.ai_proxy_routes == 0
            && Self::burst(
                log.ai_proxy_failures,
                prev.ai_proxy_failures,
                prev.ai_proxy_routes,
            )
    }

    fn observe(&mut self, state: Health) -> Option<Reason> {
        let previous = self.previous.replace(state);
        if !state.physical_up {
            return None;
        }
        let broken = |h: Health| !h.adapter_up || h.tun_enabled == Some(false);
        if broken(state) && previous.is_some_and(broken) {
            return Some(Reason::AdapterLost);
        }
        if previous.is_some_and(|h| !h.physical_up) {
            return Some(Reason::NetworkReturned);
        }
        // Do not probe the internet on a timer. Only investigate *new* failures
        // (both timeouts and hard TCP/TLS resets/refusals when zero proxy traffic succeeds).
        if let Some(log) = state.log {
            // Split bursts across adjacent samples count only when both windows
            // contain failures and neither has a successful route on that outlet.
            let prev = previous
                .filter(|h| h.physical_up && !broken(*h))
                .and_then(|h| h.log)
                .unwrap_or_default();
            if log.proxy_routes == 0
                && Self::burst(
                    log.proxy_failures.max(log.proxy_timeouts),
                    prev.proxy_failures.max(prev.proxy_timeouts),
                    prev.proxy_routes,
                )
            {
                return Some(Reason::ProxyTimeouts);
            }
            if Self::ai_burst(log, prev) {
                return Some(Reason::AiOutletTimeouts);
            }
        }
        None
    }
}

/// Capped exponential backoff for automatic TUN restarts (`15s -> 60s -> 300s -> 900s`).
/// Never permanently locks out recovery after an offline wake, and exempts `AdapterLost`
/// from long backoff ceilings so a dropped TUN adapter can always recover promptly.
#[derive(Default)]
struct Recovery {
    last_restart: Option<Instant>,
    last_adapter_restart: Option<Instant>,
    consecutive_restarts: u32,
}

impl Recovery {
    fn needs_restart(link_up: bool, result: DelayResult) -> bool {
        link_up && result == Err(DelayError::TimedOut)
    }

    fn cooldown_for(consecutive: u32) -> Duration {
        match consecutive {
            0 => Duration::ZERO,
            1 => Duration::from_secs(60),
            2 => Duration::from_secs(300),
            _ => Duration::from_secs(900),
        }
    }

    fn allow(&mut self, reason: Reason, now: Instant) -> bool {
        if matches!(reason, Reason::AdapterLost) {
            if let Some(last) = self.last_adapter_restart
                && now.duration_since(last) < Duration::from_secs(15)
            {
                return false;
            }
            self.last_adapter_restart = Some(now);
            return true;
        }
        let cooldown = Self::cooldown_for(self.consecutive_restarts);
        if let Some(last) = self.last_restart
            && now.duration_since(last) < cooldown
        {
            return false;
        }
        self.last_restart = Some(now);
        self.consecutive_restarts = self.consecutive_restarts.saturating_add(1);
        true
    }

    fn on_success(&mut self) {
        self.consecutive_restarts = 0;
    }

    fn reset(&mut self) {
        self.last_restart = None;
        self.last_adapter_restart = None;
        self.consecutive_restarts = 0;
    }
}

pub(super) struct Monitor {
    journal: Journal,
    session: Session,
    recovery: Recovery,
    pub counts: Counts,
    pub batch_live: bool,
    pub exporting: bool,
}

impl Monitor {
    pub fn new(root: std::path::PathBuf) -> Self {
        let journal = Journal::new(root);
        journal.record(Event::Boot);
        Self {
            journal,
            session: Session::default(),
            recovery: Recovery::default(),
            counts: Counts::default(),
            batch_live: false,
            exporting: false,
        }
    }

    pub fn session_checking(&self) -> bool {
        self.session.checking.is_some()
    }

    pub fn reset(&mut self) {
        self.session = Session::default();
    }

    pub fn reset_recovery(&mut self) {
        self.recovery.reset();
    }

    pub fn record(&self, event: Event) {
        self.journal.record(event);
    }

    pub fn record_selection(
        &self,
        ai: bool,
        results: &[(String, DelayResult)],
        selected_ms: Option<u32>,
    ) {
        let mut counts = Counts::default();
        for (_, result) in results {
            counts.add(*result);
        }
        self.record(Event::Selection {
            ai,
            counts,
            selected_ms,
        });
    }

    pub fn outlet_result(&mut self, ai: bool, result: DelayResult, confirmed: bool) {
        if let Some(event) = self.session.outlet_event(ai, result, confirmed) {
            self.record(event);
        }
    }

    pub fn probed(&mut self, result: DelayResult) {
        self.outlet_result(false, result, false);
        self.record(Event::Probe { result });
        if result.is_ok() {
            self.recovery.on_success();
        }
    }
}

impl OrbsiApp {
    pub(crate) fn exporting(&self) -> bool {
        self.network.exporting
    }

    pub(super) fn poll_network(&mut self) {
        let session = &mut self.network.session;
        if session
            .last_sample
            .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
        {
            return;
        }
        session.last_sample = Some(Instant::now());
        let offset = session.offset;
        let generation = self.connect_gen;
        let engine = self.engine.clone();
        self.perform(
            async move { engine.network_health(offset).await },
            move |sample| Message::Network(Action::Sample(generation, sample)),
        );
    }

    pub(super) fn finish_batch(&mut self, complete: bool) {
        let counts = self.network.counts;
        let live = self.network.batch_live;
        self.network.record(Event::Batch {
            live,
            counts,
            complete,
        });
        if complete && live && self.is_connected() {
            if counts.ok > 0 {
                self.network.recovery.on_success();
            } else if counts.all_timed_out(self.real_node_count()) {
                self.check_network(Reason::AllTimeout);
            }
        }
    }

    fn ready_to_check(&self) -> bool {
        self.is_connected()
            && self.settings.mode != ProxyMode::Direct
            && !self.refresh_busy()
            && !self.wake_recovering
    }

    fn check_ai_outlet(&mut self) {
        if !self.ready_to_check()
            || !self.has_dedicated_ai_outlet()
            || self.settings.mode != ProxyMode::Rule
            || self.network.session.ai_checking == Some(self.ai_failover_gen)
            || self.ai_node_switch.desired().is_some()
            || self.ai_failover_in_flight
            || self
                .network
                .session
                .last_ai_check
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            self.network.record(Event::CheckDeferred {
                reason: Reason::AiOutletTimeouts,
            });
            return;
        }
        let Some(ai_node) = self.active_ai_node().map(|n| n.name.clone()) else {
            return;
        };
        let token = self.ai_failover_gen;
        self.network.session.ai_checking = Some(token);
        self.network.session.last_ai_check = Some(Instant::now());
        let generation = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        let journal = self.network.journal.clone();
        journal.record(Event::Check {
            reason: Reason::AiOutletTimeouts,
            before: self.network.session.previous,
        });
        self.perform(
            async move {
                // Active-stream guard: never disturb an actively transferring AI SSE/gRPC stream.
                if engine.has_advancing_proxy_flow(operation, ProxyFlowScope::Ai).await {
                    return Action::AiChecked {
                        token,
                        generation,
                        result: Ok(0),
                        link_up: true,
                        aborted_active_stream: true,
                    };
                }
                // Round 1 probe without flushing DNS first.
                let first = engine.test_single_ai_node_delay(operation, &ai_node).await;
                if first.is_ok() || !orbsi_core::win_net::has_operational_physical_nic() {
                    return Action::AiChecked {
                        token,
                        generation,
                        result: first,
                        link_up: first.is_ok(),
                        aborted_active_stream: false,
                    };
                }
                // A failed probe must not be confirmed over the same stale carrier.
                let ok = engine.reset_transport_pools(operation).await;
                journal.record(Event::TransportReset { ok });
                let ok = engine.flush_session_dns(operation).await;
                journal.record(Event::DnsFlush { ok });
                tokio::time::sleep(Duration::from_millis(1200)).await;
                let second = engine.test_single_ai_node_delay(operation, &ai_node).await;
                let link_up = orbsi_core::win_net::has_operational_physical_nic();
                Action::AiChecked {
                    token,
                    generation,
                    result: second,
                    link_up,
                    aborted_active_stream: false,
                }
            },
            Message::Network,
        );
    }

    pub(super) fn check_network(&mut self, reason: Reason) {
        if matches!(reason, Reason::AiOutletTimeouts) {
            self.check_ai_outlet();
            return;
        }
        if !self.ready_to_check()
            || self.network.session.checking == Some(self.probe_id)
            || self.failover_in_flight
            || self.node_switch.desired().is_some()
        {
            self.network.record(Event::CheckDeferred { reason });
            return;
        }
        if matches!(reason, Reason::ProxyTimeouts)
            && self
                .network
                .session
                .last_check
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            self.network.record(Event::CheckDeferred { reason });
            return;
        }
        let Some(node) = self.active_node().map(|n| n.name.clone()) else {
            return;
        };
        self.probe_id = self.probe_id.wrapping_add(1);
        let probe = self.probe_id;
        self.network.session.checking = Some(probe);
        self.network.session.last_check = Some(Instant::now());
        let before = self.network.session.previous;
        let generation = self.connect_gen;
        let journal = self.network.journal.clone();
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(
            async move {
                journal.record(Event::Check { reason, before });
                // A surviving stream does not imply its carrier can accept new streams.
                if matches!(reason, Reason::NetworkReturned) {
                    let ok = engine.reset_transport_pools(operation).await;
                    journal.record(Event::TransportReset { ok });
                }
                // A wake or link return affects both outlets. Sample once so
                // a quiet daily outlet cannot delay the AI stream check.
                let scope = if matches!(reason, Reason::Wake | Reason::NetworkReturned) {
                    ProxyFlowScope::Both
                } else {
                    ProxyFlowScope::Daily
                };
                if engine.has_advancing_proxy_flow(operation, scope).await {
                    return Action::Checked {
                        generation,
                        probe,
                        reason,
                        result: Ok(0),
                        link_up: true,
                        aborted_active_stream: true,
                    };
                }
                // Never flush DNS BEFORE confirming failure on passive timeout heuristics.
                if matches!(reason, Reason::NetworkReturned) {
                    let ok = engine.flush_session_dns(operation).await;
                    journal.record(Event::DnsFlush { ok });
                }
                let mut result = engine.test_single_node_delay(operation, &node).await;
                // Require 2-round confirmation (with DNS flush only after Round 1 fails) for
                // passive timeout heuristics so transient Wi-Fi jitter never kills long streams.
                if result.is_err() && orbsi_core::win_net::has_operational_physical_nic() {
                    let ok = engine.reset_transport_pools(operation).await;
                    journal.record(Event::TransportReset { ok });
                    let ok = engine.flush_session_dns(operation).await;
                    journal.record(Event::DnsFlush { ok });
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    result = engine.test_single_node_delay(operation, &node).await;
                }
                let link_up = orbsi_core::win_net::has_operational_physical_nic();
                Action::Checked {
                    generation,
                    probe,
                    reason,
                    result,
                    link_up,
                    aborted_active_stream: false,
                }
            },
            Message::Network,
        );
    }

    pub(super) fn restart_network(&mut self, reason: Reason) {
        if self.quitting || !self.is_connected() {
            return;
        }
        let Some(raw) = self.active_raw_yaml.clone() else {
            return;
        };
        let manual = matches!(reason, Reason::Manual);
        if manual {
            self.network.recovery.reset();
        } else if !self.network.recovery.allow(reason, Instant::now()) {
            self.network.record(Event::Backoff { reason });
            self.set_banner_err(
                "连接仍异常，可点击「选优」切节点或在「连接」页导出日志 / 手动重连",
            );
            return;
        }
        self.network.record(Event::Reconnect { reason });
        self.start_connect_internal(raw, manual);
        self.set_banner_info("正在重新建立连接…");
    }

    pub(super) fn network_action(&mut self, action: Action) {
        match action {
            Action::Export => {
                if self.network.exporting {
                    return;
                }
                self.network.exporting = true;
                let engine = self.engine.clone();
                let settings = self.settings.clone();
                let journal = self.network.journal.clone();
                self.perform(
                    async move {
                        let snapshot = engine.diagnostic_snapshot(&settings).await;
                        let path = journal.export(snapshot).await?;
                        #[cfg(windows)]
                        let _ = std::process::Command::new("explorer.exe")
                            .arg("/select,")
                            .arg(&path)
                            .spawn();
                        #[cfg(target_os = "macos")]
                        let _ = std::process::Command::new("/usr/bin/open")
                            .arg("-R")
                            .arg(&path)
                            .spawn();
                        Ok(())
                    },
                    |result| Message::Network(Action::Exported(result)),
                );
            }
            Action::Exported(result) => {
                self.network.exporting = false;
                match result {
                    Ok(()) => self.set_banner_ok("脱敏日志 ZIP 已保存到下载文件夹"),
                    Err(err) => self.set_banner_err(err),
                }
            }
            Action::Baseline(generation, path) => {
                if generation == self.connect_gen && self.last_os_net_change.is_none() {
                    self.physical_path = path;
                }
            }
            Action::FollowUp(generation, probe) => {
                if generation == self.connect_gen
                    && probe == self.probe_id
                    && !self.failover_in_flight
                    && self.ready_to_check()
                    && orbsi_core::win_net::has_operational_physical_nic()
                {
                    self.check_network(Reason::FollowUp);
                }
            }
            Action::PathReady(generation, stamp, probe, (reset, ok)) => {
                if generation == self.connect_gen
                    && self.last_os_net_change == Some(stamp)
                    && probe == self.probe_id
                {
                    self.network.record(Event::TransportReset { ok: reset });
                    self.network.record(Event::DnsFlush { ok });
                    self.check_network(Reason::PathChanged);
                }
            }
            Action::Reconnect => self.restart_network(Reason::Manual),
            Action::Sample(generation, sample) => {
                if self.connect_gen != generation || !self.is_connected() {
                    return;
                }
                let Some((state, offset)) = sample else {
                    return;
                };
                self.network.session.offset = offset;
                self.network.record(Event::Health { state });
                let previous = self
                    .network
                    .session
                    .previous
                    .and_then(|h| h.log)
                    .unwrap_or_default();
                match self.network.session.observe(state) {
                    Some(Reason::ProxyTimeouts) => {
                        self.check_network(Reason::ProxyTimeouts);
                        if state
                            .log
                            .is_some_and(|log| Session::ai_burst(log, previous))
                        {
                            self.check_ai_outlet();
                        }
                    }
                    Some(Reason::AdapterLost) if self.ready_to_check() => {
                        self.restart_network(Reason::AdapterLost)
                    }
                    Some(reason) => self.check_network(reason),
                    None => {}
                }
            }
            Action::Checked {
                generation,
                probe,
                reason,
                result,
                link_up,
                aborted_active_stream,
            } => {
                if generation != self.connect_gen || self.network.session.checking != Some(probe) {
                    return;
                }
                self.network.session.checking = None;
                if aborted_active_stream {
                    self.network.record(Event::ActiveStream { reason });
                    return;
                }
                if probe != self.probe_id || !self.ready_to_check() {
                    self.network.record(Event::CheckDeferred { reason });
                    return;
                }
                self.network.record(Event::Recheck {
                    reason,
                    result,
                    physical_up: link_up,
                });
                self.network.outlet_result(false, result, link_up);
                if let Some(name) = self.active_node().map(|n| n.name.clone()) {
                    self.set_node_delay_by_name(&name, result);
                }
                if result.is_ok() {
                    self.network.recovery.on_success();
                } else if link_up && result != Err(DelayError::Controller) {
                    // A stalled client may generate no more requests. Allow one
                    // delayed recheck, cancelled by a switch, reload or disconnect.
                    if !matches!(reason, Reason::FollowUp) {
                        self.perform(
                            async { tokio::time::sleep(Duration::from_secs(35)).await },
                            move |_| Message::Network(Action::FollowUp(generation, probe)),
                        );
                    }
                    // Event-driven failover FIRST: switch to a healthy low-latency node via
                    // `PUT /proxies` (zero TUN drop!) instead of blindly restarting onto the
                    // same dead node. Never restart TUN on passive `ProxyTimeouts`/`AllTimeout`
                    // if all candidates time out (preserves live streams & AI outlet during local congestion).
                    let allow_tun_restart = matches!(
                        reason,
                        Reason::Wake | Reason::NetworkReturned | Reason::AdapterLost
                    );
                    if self.settings.auto_failover
                        && !matches!(reason, Reason::AdapterLost)
                        && self.trigger_auto_failover(
                            false,
                            allow_tun_restart.then_some(reason),
                            "当前节点不可用",
                        )
                    {
                        return;
                    }
                    if allow_tun_restart && Recovery::needs_restart(link_up, result) {
                        self.restart_network(reason);
                    }
                }
            }
            Action::AiChecked {
                token,
                generation,
                result,
                link_up,
                aborted_active_stream,
            } => {
                if generation != self.connect_gen || self.network.session.ai_checking != Some(token)
                {
                    return;
                }
                self.network.session.ai_checking = None;
                if token != self.ai_failover_gen {
                    return;
                }
                if aborted_active_stream {
                    self.network.record(Event::ActiveStream {
                        reason: Reason::AiOutletTimeouts,
                    });
                    return;
                }
                self.network.record(Event::Recheck {
                    reason: Reason::AiOutletTimeouts,
                    result,
                    physical_up: link_up,
                });
                if !self.ready_to_check() || !self.has_dedicated_ai_outlet() {
                    return;
                }
                self.network.outlet_result(true, result, link_up);
                if let Some(name) = self.active_ai_node().map(|n| n.name.clone()) {
                    self.set_ai_node_delay_by_name(&name, result);
                }
                if result.is_err()
                    && result != Err(DelayError::Controller)
                    && link_up
                    && self.settings.auto_failover
                {
                    let _ = self.trigger_ai_auto_failover(false, "当前 AI 节点不可用");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stability_only_selected_outlet_success_ends_confirmed_failure() {
        let mut session = Session::default();
        assert!(
            session
                .outlet_event(false, Err(DelayError::Failed), false)
                .is_none()
        );
        assert!(
            session
                .outlet_event(true, Err(DelayError::Controller), true)
                .is_none()
        );
        assert!(matches!(
            session.outlet_event(false, Err(DelayError::TimedOut), true),
            Some(Event::OutletUnavailable { ai: false })
        ));
        let onset = session.unavailable_since[0].unwrap();
        assert!(
            session
                .outlet_event(false, Err(DelayError::Failed), true)
                .is_none()
        );
        assert!(session.outlet_event(true, Ok(12), false).is_none());
        assert_eq!(session.unavailable_since, [Some(onset), None]);
        assert!(matches!(
            session.outlet_event(false, Ok(25), false),
            Some(Event::OutletRecovered { ai: false, .. })
        ));
        assert_eq!(session.unavailable_since, [None, None]);
    }

    #[test]
    fn stability_detects_split_bursts_without_mixing_outlets_or_crossing_success() {
        let sample = |fail, routes, ai| Health {
            physical_up: true,
            adapter_up: true,
            tun_enabled: Some(true),
            traffic_fresh: true,
            log: Some(Errors {
                proxy_failures: fail,
                proxy_routes: routes,
                ai_proxy_failures: ai,
                ..Default::default()
            }),
        };
        let mut s = Session::default();
        assert!(s.observe(sample(2, 0, 0)).is_none());
        assert!(s.observe(sample(0, 0, 1)).is_none());
        assert!(matches!(
            s.observe(sample(2, 1, 2)),
            Some(Reason::AiOutletTimeouts)
        ));
        assert!(s.observe(sample(1, 0, 0)).is_none());
        assert!(matches!(
            s.observe(sample(2, 0, 0)),
            Some(Reason::ProxyTimeouts)
        ));
    }

    #[test]
    fn healthy_controller_can_have_failed_outbound() {
        let mut session = Session::default();
        let mut state = Health {
            physical_up: true,
            adapter_up: true,
            traffic_fresh: true,
            tun_enabled: Some(true),
            log: None,
        };
        assert!(session.observe(state).is_none());
        state.log = Some(Errors {
            direct_routes: 12,
            proxy_timeouts: 3,
            ..Default::default()
        });
        assert!(matches!(
            session.observe(state),
            Some(Reason::ProxyTimeouts)
        ));
        state.log.as_mut().unwrap().proxy_routes = 1;
        assert!(session.observe(state).is_none());
        // Independent AI outlet failures trigger AiOutletTimeouts without polluting daily proxy_failures
        state.log = Some(Errors {
            proxy_routes: 5,
            ai_proxy_failures: 3,
            ai_proxy_routes: 0,
            ..Default::default()
        });
        assert!(matches!(
            session.observe(state),
            Some(Reason::AiOutletTimeouts)
        ));
        state.physical_up = false;
        assert!(session.observe(state).is_none());
        state.physical_up = true;
        assert!(matches!(
            session.observe(state),
            Some(Reason::NetworkReturned)
        ));
        state.log = None;
        state.adapter_up = false;
        assert!(session.observe(state).is_none());
        assert!(matches!(session.observe(state), Some(Reason::AdapterLost)));
    }

    #[test]
    fn incomplete_or_mixed_probes_do_not_confirm_an_outage() {
        let mut counts = Counts::default();
        assert!(!counts.all_timed_out(0));
        counts.add(Err(DelayError::TimedOut));
        assert!(!counts.all_timed_out(2));
        counts.add(Err(DelayError::TimedOut));
        assert!(counts.all_timed_out(2));
        counts.add(Ok(23));
        assert!(!counts.all_timed_out(3));
        assert!(!Recovery::needs_restart(false, Err(DelayError::TimedOut)));
        assert!(!Recovery::needs_restart(true, Ok(23)));
        assert!(!Recovery::needs_restart(true, Err(DelayError::Failed)));
        assert!(Recovery::needs_restart(true, Err(DelayError::TimedOut)));
    }

    #[test]
    fn prevent_restart_loops_with_exponential_backoff_and_adapter_lost_exemption() {
        let now = Instant::now();
        let mut guard = Recovery::default();
        // 1st automatic restart allowed immediately
        assert!(guard.allow(Reason::Wake, now));
        // 2nd requires 60s backoff
        assert!(!guard.allow(Reason::Wake, now + Duration::from_secs(59)));
        assert!(guard.allow(Reason::Wake, now + Duration::from_secs(60)));
        // 3rd requires 300s backoff
        let t2 = now + Duration::from_secs(60);
        assert!(!guard.allow(Reason::Wake, t2 + Duration::from_secs(299)));
        // AdapterLost is exempt from long backoff (15s floor) and never permanently locked out!
        assert!(guard.allow(Reason::AdapterLost, t2 + Duration::from_secs(20)));
        // Recovery still resumes after 900s ceiling even without an intervening success
        let t3 = t2 + Duration::from_secs(300);
        assert!(guard.allow(Reason::Wake, t3));
        assert!(!guard.allow(Reason::Wake, t3 + Duration::from_secs(899)));
        assert!(guard.allow(Reason::Wake, t3 + Duration::from_secs(900)));
        // Healthy probe resets backoff cleanly
        guard.on_success();
        assert!(guard.allow(Reason::Wake, t3 + Duration::from_secs(901)));
    }
}
