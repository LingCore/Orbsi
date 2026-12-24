//! Desktop network monitoring, separate from the local /traffic stream.
use super::{Message, OrbsiApp};
use orbsi_core::{
    config::{DelayError, DelayResult, ProxyMode},
    diagnostics::{Counts, Event, Health, Journal, Reason},
    mihomo::ProxyFlowScope,
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum Action {
    Export,
    Exported(Result<(), String>),
    Reconnect,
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
        generation: u64,
        result: DelayResult,
        link_up: bool,
        aborted_active_stream: bool,
    },
}

#[derive(Default)]
struct Session {
    last_sample: Option<Instant>,
    offset: u64,
    previous: Option<Health>,
    checking: Option<u64>,
    last_check: Option<Instant>,
    ai_checking: bool,
    last_ai_check: Option<Instant>,
}

impl Session {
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
            if (log.proxy_timeouts >= 3 || log.proxy_failures >= 3) && log.proxy_routes == 0 {
                return Some(Reason::ProxyTimeouts);
            }
            if log.ai_proxy_failures >= 3 && log.ai_proxy_routes == 0 {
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

    pub fn probed(&mut self, result: DelayResult) {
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
            || self.network.session.ai_checking
        {
            return;
        }
        if self
            .network
            .session
            .last_ai_check
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        let Some(ai_node) = self.active_ai_node().map(|n| n.name.clone()) else {
            return;
        };
        self.network.session.ai_checking = true;
        self.network.session.last_ai_check = Some(Instant::now());
        let generation = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(
            async move {
                // Active-stream guard: never disturb an actively transferring AI SSE/gRPC stream.
                if engine.has_advancing_proxy_flow(operation, ProxyFlowScope::Ai).await {
                    return Action::AiChecked {
                        generation,
                        result: Ok(0),
                        link_up: true,
                        aborted_active_stream: true,
                    };
                }
                // Round 1 probe without flushing DNS first.
                let first = engine.test_single_ai_node_delay(operation, &ai_node).await;
                if first.is_ok() {
                    return Action::AiChecked {
                        generation,
                        result: first,
                        link_up: true,
                        aborted_active_stream: false,
                    };
                }
                // Round 2 confirmation after DNS flush + brief settle.
                let _ = engine.flush_session_dns(operation).await;
                tokio::time::sleep(Duration::from_millis(1200)).await;
                let second = engine.test_single_ai_node_delay(operation, &ai_node).await;
                let link_up = orbsi_core::win_net::has_operational_physical_nic();
                Action::AiChecked {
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
        if !self.ready_to_check() || self.network.session.checking == Some(self.probe_id) {
            return;
        }
        if matches!(reason, Reason::ProxyTimeouts)
            && self
                .network
                .session
                .last_check
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        let Some(node) = self.active_node().map(|n| n.name.clone()) else {
            return;
        };
        self.probe_id = self.probe_id.wrapping_add(1);
        let probe = self.probe_id;
        self.network.session.checking = Some(probe);
        self.network.session.last_check = Some(Instant::now());
        let offset = self.network.session.offset;
        let generation = self.connect_gen;
        let journal = self.network.journal.clone();
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(
            async move {
                let before = engine.network_health(offset).await.map(|(state, _)| state);
                journal.record(Event::Check { reason, before });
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
                if result.is_err() && matches!(reason, Reason::ProxyTimeouts | Reason::AllTimeout) {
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
            self.set_banner_err("连接仍异常，可点击「选优」切节点或在「连接」页导出日志 / 手动重连");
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
                match self.network.session.observe(state) {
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
                if aborted_active_stream || probe != self.probe_id || !self.ready_to_check() {
                    return;
                }
                self.network.record(Event::Recheck {
                    reason,
                    result,
                    physical_up: link_up,
                });
                if let Some(name) = self.active_node().map(|n| n.name.clone()) {
                    self.set_node_delay_by_name(&name, result);
                }
                if result.is_ok() {
                    self.network.recovery.on_success();
                } else if link_up {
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
                generation,
                result,
                link_up,
                aborted_active_stream,
            } => {
                if generation != self.connect_gen || !self.network.session.ai_checking {
                    return;
                }
                self.network.session.ai_checking = false;
                if aborted_active_stream || !self.ready_to_check() || !self.has_dedicated_ai_outlet()
                {
                    return;
                }
                if let Some(name) = self.active_ai_node().map(|n| n.name.clone()) {
                    self.set_ai_node_delay_by_name(&name, result);
                }
                if result.is_err() && link_up && self.settings.auto_failover {
                    let _ = self.trigger_ai_auto_failover(false, "当前 AI 节点不可用");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbsi_core::diagnostics::Errors;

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
