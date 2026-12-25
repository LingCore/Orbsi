//! Orbsi owns profile policy and outlet selection. Concord owns packet forwarding.
pub mod service;
use concord_common::{CoreEvent, EventSink};
use concord_engine::{Engine, EngineConfig, HostProfile, ProfileSource, SetupRequest, TunOwner};
use orbsi_core::{
    config::{AppSettings, DelayError, DelayResult},
    global_rules::DEFAULT_GLOBAL_RULES_YAML,
    mihomo::{ALTERNATE_TARGET, PRIMARY_TARGET},
    parser::{
        AiOutletConfig, RuntimeConfigOptions, RuntimePolicyOverrides,
        build_runtime_config_with_policy,
    },
    quality::{NodeDelay, is_ai_restricted_region_code},
};
use serde::Serialize;
use serde_yaml_ng::Value;
use std::{collections::BTreeMap, path::Path, sync::Arc};
use tempfile::TempDir;
include!(concat!(env!("OUT_DIR"), "/snapshot.rs"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Profile,
    RuleSet,
    Storage,
    Unsupported,
    Start,
    Selection,
}
type Result<T> = std::result::Result<T, Error>;

// Do not install a tracing subscriber or forward events containing host names.
struct Private;
impl EventSink for Private {
    fn enabled(&self) -> bool {
        false
    }
    fn publish(&self, _: CoreEvent) {}
}

#[derive(Serialize, Debug)]
pub struct Status {
    pub running: bool,
    pub connections: usize,
    pub uploaded: i64,
    pub downloaded: i64,
    pub rules: usize,
    pub nodes: usize,
    pub ai_nodes: usize,
    pub selected: Option<usize>,
    pub selected_ai: Option<usize>,
    pub warnings: BTreeMap<&'static str, usize>,
    pub faults: usize,
}

struct Node {
    name: String,
    restricted: bool,
    delay: NodeDelay,
}
impl Node {
    fn new(name: String, region: &str) -> Self {
        Self {
            name,
            restricted: is_ai_restricted_region_code(region),
            delay: NodeDelay::default(),
        }
    }
}

struct Outlet {
    group: String,
    nodes: Vec<Node>,
}

pub struct Kernel {
    engine: Arc<Engine>,
    _home: TempDir,
    daily: Outlet,
    ai: Option<Outlet>,
    protected: bool,
}

// Resolve only trusted bundled rules. Never pass an arbitrary file provider,
// path, controller, or LAN listener through to the second YAML parser.
fn prepare_rules(cfg: &mut Value, home: &Path, allow_refresh: bool) -> Result<()> {
    let Some(providers) = cfg
        .get_mut("rule-providers")
        .and_then(Value::as_mapping_mut)
    else {
        return Ok(());
    };
    for provider in providers.values_mut() {
        if provider["type"].as_str() == Some("inline") {
            continue;
        }
        let Some(key) = provider.get("path-in-bundle").and_then(Value::as_str) else {
            // The host has checked the URL and confined the path to ./ruleset/.
            if allow_refresh && provider["type"].as_str() == Some("http") {
                continue;
            }
            return Err(Error::RuleSet);
        };
        let (idx, (_, bytes)) = SNAPSHOT
            .iter()
            .enumerate()
            .find(|(_, (name, _))| *name == key)
            .ok_or(Error::RuleSet)?;
        let file = format!("rule-{idx}.mrs");
        // Seed the verified local MRS cache without replacing a newer in-session update.
        let path = home.join(&file);
        if !path.exists() {
            std::fs::write(&path, bytes).map_err(|_| Error::Storage)?;
        }
        if allow_refresh && provider["type"].as_str() == Some("http") {
            let map = provider.as_mapping_mut().ok_or(Error::RuleSet)?;
            map.remove("path-in-bundle");
            map.insert("path".into(), file.into());
            continue;
        }
        *provider = serde_yaml_ng::to_value(serde_json::json!({
            "type":"file","format":"mrs","path":file,
            "behavior":if key.starts_with("geoip/") {"ipcidr"} else {"domain"}
        }))
        .map_err(|_| Error::RuleSet)?;
    }
    Ok(())
}

impl Kernel {
    /// Build without installing routes. The embedding host owns the TUN descriptor.
    pub async fn load(
        raw: &str,
        settings: &AppSettings,
        ai: Option<AiOutletConfig>,
    ) -> Result<Self> {
        let home = tempfile::Builder::new()
            .prefix("orbsi-engine-")
            .tempdir()
            .map_err(|_| Error::Storage)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Storage)?;
        }
        let mut policy = RuntimePolicyOverrides::from_settings(settings);
        policy.allow_lan = false;
        let opts = RuntimeConfigOptions {
            controller_addr: String::new(),
            controller_secret: String::new(),
            mode: settings.mode,
            override_dns: true,
            ipv6: settings.ipv6,
            tun_enable: true,
            selected_node: settings.selected_node.clone(),
            global_rules_yaml: settings
                .use_global_rules
                .then(|| DEFAULT_GLOBAL_RULES_YAML.to_owned()),
            ai_outlet: ai,
        };
        let built =
            build_runtime_config_with_policy(raw, &opts, &policy).map_err(|_| Error::Profile)?;
        let mut cfg: Value = serde_yaml_ng::from_str(&built.yaml).map_err(|_| Error::Profile)?;
        let map = cfg.as_mapping_mut().ok_or(Error::Profile)?;
        for key in ["tun", "external-controller", "secret"] {
            map.remove(key);
        }
        if let Some(dns) = cfg.get_mut("dns").and_then(Value::as_mapping_mut) {
            dns.remove("listen");
        }
        prepare_rules(&mut cfg, home.path(), false)?;
        let data = serde_yaml_ng::to_string(&cfg)
            .map_err(|_| Error::Profile)?
            .into_bytes();
        let daily = Outlet {
            group: built.primary_group,
            nodes: built
                .nodes
                .iter()
                .filter(|n| !n.is_info_placeholder())
                .map(|n| Node::new(n.name.clone(), &n.region_code))
                .collect(),
        };
        let ai = match (built.ai_group, opts.ai_outlet.as_ref()) {
            (Some(group), Some(profile)) => {
                // Preserve subscription order, even when runtime names had to be disambiguated.
                let nodes = orbsi_core::parser::subscription_nodes(&profile.raw_yaml)
                    .map_err(|_| Error::Profile)?
                    .into_iter()
                    .filter(|n| !n.is_info_placeholder())
                    .filter_map(|n| {
                        built
                            .ai_node_map
                            .get(&n.name)
                            .map(|name| Node::new(name.clone(), &n.region_code))
                    })
                    .collect::<Vec<_>>();
                if nodes.is_empty() {
                    return Err(Error::Selection);
                }
                Some(Outlet { group, nodes })
            }
            (None, None) => None,
            _ => return Err(Error::Unsupported),
        };
        let mut selected = BTreeMap::new();
        if let Some(node) = settings.selected_node.as_ref() {
            if !daily.nodes.iter().any(|n| &n.name == node) {
                return Err(Error::Selection);
            }
            selected.insert(daily.group.clone(), node.clone());
        }
        if let (Some(a), Some(node)) = (&ai, built.ai_initial_node) {
            selected.insert(a.group.clone(), node);
        }
        let host = HostProfile {
            mitm: false,
            can_set_clock: false,
            tun: TunOwner::Host,
            #[cfg(target_os = "android")]
            platform: concord_engine::Platform::Android,
            ..HostProfile::native()
        };
        let engine = Engine::new(EngineConfig {
            sink: Arc::new(Private),
            host,
            platform: Arc::new(concord_platform::NativePlatform::new()),
        });
        engine
            .init_async(home.path().to_str().ok_or(Error::Storage)?, 0)
            .await
            .map_err(|_| Error::Storage)?;
        let kernel = Self {
            engine,
            _home: home,
            daily,
            ai,
            protected: settings.claude_us_only,
        };
        kernel
            .engine
            .orbsi_tunnel()
            .orbsi_guard()
            .enable(settings.claude_us_only);
        let setup = SetupRequest {
            source: ProfileSource::Text(data),
            selected,
            options: Default::default(),
        };
        if kernel.engine.setup(setup).await.is_err() {
            kernel.shutdown().await;
            return Err(Error::Unsupported);
        }
        // A quarantined outbound can otherwise turn a selector into an empty fallback.
        let lost_policy = kernel.engine.warnings().iter().any(|w| {
            matches!(
                w.code(),
                "proxy_quarantined"
                    | "group_members_dropped"
                    | "group_refused"
                    | "provider_emptied"
                    | "rule_unknown_script"
                    | "invalid_host"
                    | "group_default_ignored"
                    | "not_applied"
            )
        });
        let safe_listeners = kernel.engine.general().await.is_some_and(|g| {
            !g.fell_back
                && !g.allow_lan
                && g.port == 0
                && g.socks_port == 0
                && g.redir_port == 0
                && g.tproxy_port == 0
                && g.mixed_port == policy.local_proxy_port.unwrap_or(0)
                && (g.mixed_port == 0 || g.bind_address == "127.0.0.1")
        });
        if !safe_listeners
            || lost_policy
            || !kernel.engine.is_configured()
            || kernel.daily.nodes.is_empty()
            || kernel
                .daily
                .nodes
                .iter()
                .chain(kernel.ai.iter().flat_map(|o| o.nodes.iter()))
                .any(|n| kernel.engine.profile_target(&n.name).is_none())
        {
            kernel.shutdown().await;
            return Err(Error::Unsupported);
        }
        Ok(kernel)
    }

    pub async fn start(&mut self) -> Result<()> {
        self.engine.start_listeners().await;
        if !self.engine.is_running() || !self.engine.faults().is_empty() {
            return Err(Error::Start);
        }
        Ok(())
    }

    #[cfg(unix)]
    pub async fn start_tun(
        &mut self,
        fd: std::os::fd::OwnedFd,
        mtu: u32,
        address: Vec<String>,
        dns: Vec<String>,
    ) -> Result<()> {
        self.engine
            .start_inherited_tun(
                fd,
                concord_engine::InheritedTun {
                    mtu: Some(mtu),
                    address,
                    dns,
                    congestion_controller: None,
                },
            )
            .await
            .map_err(|_| Error::Start)
    }

    fn outlet(&self, ai: bool) -> Result<&Outlet> {
        if ai {
            self.ai.as_ref().ok_or(Error::Selection)
        } else {
            Ok(&self.daily)
        }
    }
    pub async fn select(&mut self, ai: bool, index: usize) -> Result<()> {
        let outlet = self.outlet(ai)?;
        let name = outlet.nodes.get(index).ok_or(Error::Selection)?;
        self.engine
            .orbsi_tunnel()
            .orbsi_guard()
            .invalidate(Some(&outlet.group));
        // Only the host owns the durable choice. This profile is discarded on shutdown.
        self.engine
            .select_transient(&outlet.group, &name.name)
            .await
            .map_err(|_| Error::Selection)?;
        Ok(())
    }
    pub async fn delay(&self, ai: bool, index: usize, url: &str) -> DelayResult {
        let name = self
            .outlet(ai)
            .ok()
            .and_then(|o| o.nodes.get(index))
            .ok_or(DelayError::Failed)?;
        let name = &name.name;
        let target = self.engine.profile_target(name).ok_or(DelayError::Failed)?;
        let probe = self.engine.prepare_delay(url, Default::default(), 5000);
        match probe.run(&target, name).await.value {
            n if n > 0 => Ok(n as u32),
            -1 => Err(DelayError::TimedOut),
            _ => Err(DelayError::Failed),
        }
    }
    /// Probe on demand. A failed round never changes the selection.
    pub async fn best(&mut self, ai: bool) -> Result<usize> {
        self.best_against(ai, &[PRIMARY_TARGET, ALTERNATE_TARGET])
            .await
    }

    async fn best_against(&mut self, ai: bool, targets: &[&str]) -> Result<usize> {
        use futures_util::{StreamExt, stream};
        let nodes = &self.outlet(ai)?.nodes;
        let mut candidates: Vec<_> = (0..nodes.len()).collect();
        candidates.sort_by_key(|&i| {
            let n = &nodes[i];
            (
                ai && n.restricted,
                n.delay.err.is_some(),
                n.delay.score().unwrap_or(u32::MAX),
            )
        });
        candidates.truncate(12);
        let mut results = Vec::new();
        for url in targets {
            results = stream::iter(candidates.iter().copied().map(|i| {
                let node = &nodes[i].name;
                let engine = &self.engine;
                let verify = ai && self.protected;
                let future = self.delay(ai, i, url);
                async move {
                    let mut result = future.await;
                    if verify && result.is_ok() && !engine.orbsi_tunnel().orbsi_verified(node).await
                    {
                        result = Err(DelayError::Failed);
                    }
                    (i, result)
                }
            }))
            .buffer_unordered(6)
            .collect::<Vec<_>>()
            .await;
            if results.iter().any(|(_, r)| r.is_ok()) {
                break;
            }
        }
        let outlet = if ai {
            self.ai.as_mut().ok_or(Error::Selection)?
        } else {
            &mut self.daily
        };
        let (_, _, _, index) = results
            .into_iter()
            .filter_map(|(i, result)| {
                let n = &mut outlet.nodes[i];
                n.delay.apply(result);
                Some((ai && n.restricted, n.delay.score()?, result.ok()?, i))
            })
            .min()
            .ok_or(Error::Selection)?;
        self.select(ai, index).await?;
        Ok(index)
    }

    pub fn network_changed(&mut self) {
        for node in self
            .daily
            .nodes
            .iter_mut()
            .chain(self.ai.iter_mut().flat_map(|o| o.nodes.iter_mut()))
        {
            node.delay = NodeDelay::default();
        }

        self.engine.orbsi_tunnel().orbsi_guard().invalidate(None);
        if self.engine.open_connection_count() == 0 {
            self.engine.reset_network()
        } else {
            self.engine.network_changed();
            self.engine.retire_sessions();
        }
    }
    pub fn status(&self) -> Status {
        let (uploaded, downloaded) = self.engine.traffic_total(false);
        // selections() lists explicit choices only. Report the actual first
        // member too when the group is using its default.
        let views = self.engine.proxy_views();
        let mut warnings = BTreeMap::new();
        for warning in self.engine.warnings() {
            *warnings.entry(warning.code()).or_default() += 1;
        }
        let index = |outlet: &Outlet| {
            let name = views.proxies.iter().find_map(|(group, view)| match view {
                concord_engine::ProxyView::Group(v) if group.as_ref() == outlet.group => {
                    v.now.as_deref()
                }
                _ => None,
            })?;
            outlet
                .nodes
                .iter()
                .position(|n| n.name == name)
                .map(|i| i + 1)
        };
        Status {
            selected: index(&self.daily),
            selected_ai: self.ai.as_ref().and_then(index),
            running: self.engine.is_running(),
            connections: self.engine.open_connection_count(),
            uploaded,
            downloaded,
            rules: self.engine.rules().len(),
            nodes: self.daily.nodes.len(),
            ai_nodes: self.ai.as_ref().map_or(0, |o| o.nodes.len()),
            warnings,
            faults: self.engine.faults().len(),
        }
    }
    pub async fn shutdown(self) {
        self.engine.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_names_bypass_fake_ip_in_bundled_policy() {
        use concord_rules::mrs::{MrsBehavior, MrsPayload, decode};
        let (_, bytes) = SNAPSHOT
            .iter()
            .find(|(name, _)| *name == "geosite/private.mrs")
            .unwrap();
        let MrsPayload::Domain(set) = decode(bytes, MrsBehavior::Domain).unwrap().payload else {
            unreachable!()
        };
        assert!(set.has("sample.invalid"));
        assert!(!set.has("sample.orbsi-probe"));
    }

    #[tokio::test]
    async fn refuse_bad_profiles_and_do_not_disclose_node_names() {
        let settings = AppSettings::default();
        assert!(Kernel::load("proxies: []", &settings, None).await.is_err());
        let bad = "proxies: [{name: orphan, type: vless, server: 127.0.0.1, port: 32123}]";
        assert!(Kernel::load(bad, &settings, None).await.is_err());
        // A string user ID is valid VLESS. A missing ID or a quarantined TLS
        // layer must not silently turn into an available or direct route.
        let unsupported = r#"proxies:
  - {name: valid, type: http, server: 127.0.0.1, port: 30001}
  - {name: bad, type: vless, server: 127.0.0.1, port: 30002, uuid: synthetic, network: xhttp, xhttp-opts: {download-settings: {restls-opts: {password: synthetic}}}}
"#;
        assert!(Kernel::load(unsupported, &settings, None).await.is_err());
        let fixture = r#"proxies:
  - {name: never-export-a, type: anytls, server: 127.0.0.1, port: 34100, password: synthetic}
  - {name: never-export-g, type: vless, server: 127.0.0.1, port: 34101, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: grpc, grpc-opts: {grpc-service-name: test}}
  - {name: never-export-x, type: vless, server: 127.0.0.1, port: 34102, uuid: 00000000-0000-4000-8000-000000000002, tls: true, network: xhttp, xhttp-opts: {mode: stream-up, path: /test}}
"#;
        let mut k = Kernel::load(fixture, &settings, None).await.unwrap();
        let home = k._home.path().to_owned();
        assert_eq!(k.status().nodes, 3);
        assert_eq!(k.status().selected, Some(1));
        let header = home.join("accepted.json");
        let before = std::fs::read(&header).unwrap();
        k.select(false, 1).await.unwrap();
        assert!(k.select(false, 3).await.is_err());
        k.network_changed();
        assert_eq!(k.status().selected, Some(2));
        assert!(std::fs::read(header).unwrap() == before);
        let data = serde_json::to_string(&k.status()).unwrap();
        for token in ["never-export", "127.0.0.1", "synthetic"] {
            assert!(!data.contains(token))
        }
        k.shutdown().await;
        assert!(!home.exists());
    }

    #[tokio::test]
    async fn check_policy() {
        let k = Kernel::load(
            "proxies:\n  - {name: synthetic, type: http, server: 127.0.0.1, port: 31002}\n",
            &AppSettings::default(),
            None,
        )
        .await
        .unwrap();
        assert!(
            k.engine
                .warnings()
                .iter()
                .all(|w| matches!(w.code(), "dhcp_as_system" | "rule_unreachable"))
        );
        let general = k.engine.general().await.unwrap();
        assert!(!general.allow_lan);
        assert_eq!(
            (general.port, general.mixed_port, general.socks_port),
            (0, 0, 0)
        );
        assert!(!k.engine.is_running());
        k.shutdown().await;
    }

    #[tokio::test]
    async fn fresh_probe_can_switch_but_total_failure_preserves_choice() {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::TcpListener,
            time::{Duration, timeout},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let yaml = format!(
            "proxies:
  - {{name: down, type: http, server: 127.0.0.1, port: 1}}
  - {{name: up, type: http, server: 127.0.0.1, port: {port}}}
"
        );
        let mut k = Kernel::load(&yaml, &AppSettings::default(), None)
            .await
            .unwrap();
        let mock = async move {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            for method in ["CONNECT", "HEAD", "HEAD"] {
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert!(line.starts_with(method));
                loop {
                    line.clear();
                    assert!(stream.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let reply = if method == "CONNECT" {
                    "HTTP/1.1 200 OK\r\n\r\n"
                } else {
                    "HTTP/1.1 204 No Content\r\n\r\n"
                };
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let url = ["http://probe.invalid/ping"];
        let attempt = async { tokio::join!(mock, k.best_against(false, &url)) };
        let (_, winner) = timeout(Duration::from_secs(4), attempt).await.unwrap();
        assert_eq!(winner, Ok(1));
        let picked = k.engine.selections();
        assert_eq!(picked.get(&k.daily.group).map(String::as_str), Some("up"));
        assert_eq!(k.best_against(false, &url).await, Err(Error::Selection));
        assert_eq!(k.engine.selections(), picked);
        k.shutdown().await;
    }
}
