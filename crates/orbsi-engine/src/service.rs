//! The app sidecar. Reuse the authenticated dashboard wire format, never a
//! profile's file paths, controller, arbitrary RPC methods or persistent home.
use super::{Error, Result, prepare_rules};
use concord_api::{Control, ControlOptions, EventBus, LogBridge};
use concord_common::{Tasks, TunnelMode};
use concord_controller::{
    http::{Body, empty, json, segments},
    routes::Routes,
    stream,
};
use concord_engine::{
    Engine, EngineConfig, GeneralPatch, HostProfile, ProfileSource, SetupRequest, TunOwner,
};
use futures_util::StreamExt;
use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use orbsi_core::parser::{
    MAX_SUBSCRIPTION_YAML_BYTES, build_tun_value, validate_helper_runtime_yaml,
};
use serde_json::{Value, json};
use serde_yaml_ng::Value as Yaml;
use std::{
    convert::Infallible,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

struct Config {
    address: SocketAddr,
    token: String,
    tun: bool,
    ipv6: bool,
    protected: bool,
    data: Vec<u8>,
}
impl Config {
    fn parse(raw: &str, home: &Path) -> Result<Self> {
        validate_helper_runtime_yaml(raw).map_err(|_| Error::Profile)?;
        let mut cfg: Yaml = serde_yaml_ng::from_str(raw).map_err(|_| Error::Profile)?;
        let address: SocketAddr = cfg["external-controller"]
            .as_str()
            .and_then(|v| v.parse().ok())
            .filter(|a: &SocketAddr| a.ip().is_loopback())
            .ok_or(Error::Profile)?;
        let token = format!("Bearer {}", cfg["secret"].as_str().ok_or(Error::Profile)?);
        let tun = cfg
            .get("tun")
            .and_then(|t| t.get("enable"))
            .and_then(Yaml::as_bool)
            .unwrap_or(false);
        let ipv6 = cfg.get("ipv6").and_then(Yaml::as_bool).unwrap_or(false);
        let protected = cfg
            .get("orbsi-claude-us")
            .and_then(Yaml::as_bool)
            .unwrap_or(false);
        let map = cfg.as_mapping_mut().ok_or(Error::Profile)?;
        for key in ["external-controller", "secret", "orbsi-claude-us", "tun"] {
            map.remove(key);
        }
        if protected {
            map.insert("find-process-mode".into(), "always".into());
        }
        if tun && !cfg!(target_os = "android") {
            map.insert("tun".into(), build_tun_value(true, ipv6));
        }
        if let Some(port) = map.get("mixed-port")
            && !matches!(port.as_u64(), Some(0 | 1024..=65535))
        {
            return Err(Error::Profile);
        }
        let allow = map.get("allow-lan").and_then(Yaml::as_bool) == Some(true);
        map.insert(
            "bind-address".into(),
            if allow { "*" } else { "127.0.0.1" }.into(),
        );
        prepare_rules(&mut cfg, home, true)?;
        let data = serde_yaml_ng::to_string(&cfg)
            .map_err(|_| Error::Profile)?
            .into_bytes();
        Ok(Self {
            address,
            token,
            tun,
            ipv6,
            protected,
            data,
        })
    }
    fn request(self) -> SetupRequest {
        SetupRequest {
            source: ProfileSource::Text(self.data),
            selected: Default::default(),
            options: Default::default(),
        }
    }
}

struct Service {
    routes: Routes,
    home: tempfile::TempDir,
    address: SocketAddr,
    token: String,
    protected: bool,
    tun: AtomicBool,
    changes: Mutex<()>,
}

async fn payload(req: Request<Incoming>) -> Result<Value> {
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        Limited::new(req.into_body(), MAX_SUBSCRIPTION_YAML_BYTES * 2).collect(),
    )
    .await
    .map_err(|_| Error::Profile)?
    .map_err(|_| Error::Profile)?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| Error::Profile)
}

impl Service {
    async fn dispatch(&self, req: Request<Incoming>) -> Result<Response<Body>> {
        if req.headers().get("authorization").map(|s| s.as_bytes()) != Some(self.token.as_bytes()) {
            return Ok(empty(StatusCode::UNAUTHORIZED));
        }
        let path = segments(req.uri().path());
        let parts: Vec<_> = path.iter().map(String::as_str).collect();
        let engine = self.routes.control.engine();
        let tunnel = engine.orbsi_tunnel();
        let guard = tunnel.orbsi_guard();
        match (req.method(), parts.as_slice()) {
            (&Method::GET, ["version"]) => {
                return Ok(json(
                    &json!({"version":concat!("v",env!("CARGO_PKG_VERSION")),"engine":"orbsi-rust"}),
                ));
            }
            (&Method::GET, ["configs"]) => {
                return Ok(json(
                    &json!({"tun":{"enable":self.tun.load(Ordering::Acquire)&&engine.tun_fault().is_none()}}),
                ));
            }
            (&Method::GET, ["traffic"]) => {
                let engine = engine.clone();
                let frames = stream::traffic(&self.routes.control)
                    .await
                    .map(move |frame| {
                        let Ok(mut sample) = serde_json::from_str::<Value>(&frame) else {
                            return frame;
                        };
                        sample["claudeBlocked"] =
                            json!(engine.orbsi_tunnel().orbsi_guard().blocked());
                        sample.to_string()
                    })
                    .boxed();
                return Ok(stream::respond(req, frames, &self.routes.sessions));
            }
            (&Method::GET, ["proxies", _, "delay"]) => {
                use orbsi_core::mihomo::{ALTERNATE_TARGET, PRIMARY_TARGET};
                // The app issues only these two probes. No arbitrary controller fetch
                // may sidestep the protected path or reach a local service.
                let url = concord_controller::http::query(req.uri(), "url");
                if !matches!(url.as_deref(), Some(PRIMARY_TARGET | ALTERNATE_TARGET)) {
                    return Err(Error::Profile);
                }
                return Ok(self.routes.handle(req).await);
            }
            (&Method::GET, ["proxies", name, "orbsi-us"]) => {
                return Ok(empty(if tunnel.orbsi_verified(name).await {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::FORBIDDEN
                }));
            }
            (&Method::PUT, ["proxies", group]) => {
                let patch = payload(req).await?;
                let member = patch["name"].as_str().ok_or(Error::Profile)?;
                let _lock = self.changes.lock().await;
                engine
                    .select_transient(group, member)
                    .await
                    .map_err(|_| Error::Selection)?;
                guard.invalidate(Some(group));
            }
            (&Method::POST, ["cache", "transport", "reset"]) => {
                let _lock = self.changes.lock().await;
                guard.invalidate(None);
                if engine.open_connection_count() == 0 {
                    engine.reset_network()
                } else {
                    engine.network_changed();
                    engine.retire_sessions();
                }
            }
            (&Method::PATCH, ["configs"]) => {
                let patch = payload(req).await?;
                let _lock = self.changes.lock().await;
                if patch == json!({"tun":{"enable":false}}) {
                    #[cfg(target_os = "android")]
                    engine.stop_vpn_tun().await;
                    #[cfg(not(target_os = "android"))]
                    if self.tun.load(Ordering::Acquire) {
                        engine.disable_tun().await.map_err(|_| Error::Start)?;
                    }
                    self.tun.store(false, Ordering::Release);
                } else {
                    let mode = match patch["mode"].as_str() {
                        Some("rule") => TunnelMode::Rule,
                        Some("global") => TunnelMode::Global,
                        Some("direct") => TunnelMode::Direct,
                        _ => return Err(Error::Profile),
                    };
                    engine
                        .update(
                            GeneralPatch {
                                mode: Some(mode),
                                ..Default::default()
                            }
                            .into(),
                        )
                        .await
                        .map_err(|_| Error::Profile)?;
                }
                guard.invalidate(None);
            }
            (&Method::PUT, ["configs"]) => {
                let request = payload(req).await?;
                let _lock = self.changes.lock().await;
                let cfg = Config::parse(
                    request["payload"].as_str().ok_or(Error::Profile)?,
                    self.home.path(),
                )?;
                // A reload must neither introduce a listener/TUN into a probe process
                // nor disarm the guard or move the authenticated control endpoint.
                if cfg.address != self.address
                    || cfg.token != self.token
                    || cfg.protected != self.protected
                    || cfg.tun != self.tun.load(Ordering::Acquire)
                {
                    return Err(Error::Profile);
                }
                engine
                    .setup(cfg.request())
                    .await
                    .map_err(|_| Error::Profile)?;
                guard.invalidate(None);
                if !engine.faults().is_empty() {
                    return Err(Error::Start);
                }
            }
            (&Method::GET, ["connections"] | ["logs"] | ["providers", "rules"])
            | (&Method::PUT, ["providers", "rules", _])
            | (&Method::DELETE, ["connections"] | ["connections", _])
            | (&Method::POST, ["cache", "dns" | "fakeip", "flush"]) => {
                return Ok(self.routes.handle(req).await);
            }
            _ => return Ok(empty(StatusCode::NOT_FOUND)),
        }
        Ok(empty(StatusCode::NO_CONTENT))
    }
}

async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

pub async fn run(raw: String, validate: bool) -> Result<()> {
    let home = tempfile::Builder::new()
        .prefix("orbsi-session-")
        .tempdir()
        .map_err(|_| Error::Storage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::Storage)?;
    }
    let raw = if validate {
        let validation =
            orbsi_core::parser::build_validation_config(&raw).map_err(|_| Error::Profile)?;
        let mut doc: Yaml = serde_yaml_ng::from_str(&validation).map_err(|_| Error::Profile)?;
        doc["external-controller"] = "127.0.0.1:1".into();
        doc["secret"] = "validation-no-listener".into();
        serde_yaml_ng::to_string(&doc).map_err(|_| Error::Profile)?
    } else {
        raw
    };
    let cfg = Config::parse(&raw, home.path())?;
    let bus = EventBus::new();
    let _ = tracing_subscriber::registry()
        .with(LogBridge::new(bus.gate().clone(), bus.clone(), false))
        .try_init();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        platform: Arc::new(concord_platform::NativePlatform::new()),
        host: HostProfile {
            mitm: false,
            can_set_clock: false,
            tun: if cfg!(target_os = "android") || !cfg.tun || validate {
                TunOwner::Host
            } else {
                TunOwner::Core
            },
            #[cfg(target_os = "android")]
            platform: concord_engine::Platform::Android,
            ..HostProfile::native()
        },
    });
    let control = Control::new(
        engine.clone(),
        bus,
        ControlOptions {
            privileged: true,
            ..Default::default()
        },
    );
    engine
        .init_async(home.path().to_str().ok_or(Error::Storage)?, 0)
        .await
        .map_err(|_| Error::Storage)?;
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let service = Arc::new(Service {
        home,
        address: cfg.address,
        token: cfg.token.clone(),
        protected: cfg.protected,
        tun: AtomicBool::new(cfg.tun),
        changes: Mutex::new(()),
        routes: Routes {
            control,
            sessions: Tasks::current(tracker.clone(), stop.clone()),
            ui: None,
        },
    });
    let result = listen(&engine, &service, cfg, validate, &stop, &tracker).await;
    stop.cancel();
    tracker.close();
    engine.shutdown().await;
    result
}

async fn listen(
    engine: &Arc<Engine>,
    service: &Arc<Service>,
    cfg: Config,
    validate: bool,
    stop: &CancellationToken,
    tracker: &TaskTracker,
) -> Result<()> {
    let tun = cfg.tun;
    let _ipv6 = cfg.ipv6;
    engine.orbsi_tunnel().orbsi_guard().enable(cfg.protected);
    engine
        .setup(cfg.request())
        .await
        .map_err(|_| Error::Unsupported)?;
    if validate {
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(service.address)
        .await
        .map_err(|_| Error::Start)?;
    engine.start_listeners().await;
    if !engine.is_running() || !engine.faults().is_empty() {
        return Err(Error::Start);
    }
    #[cfg(target_os = "android")]
    if tun {
        use std::os::fd::BorrowedFd;
        // Orbsi's Android parent duplicates its VpnService lease to FD 3.
        let fd = unsafe { BorrowedFd::borrow_raw(3) }
            .try_clone_to_owned()
            .map_err(|_| Error::Start)?;
        let mut address = vec!["198.18.0.1/30".into()];
        let mut dns = vec!["198.18.0.2".into()];
        if _ipv6 {
            address.push("fdfe:dcba:9876::1/126".into());
            dns.push("fdfe:dcba:9876::2".into());
        }
        engine
            .start_inherited_tun(
                fd,
                concord_engine::InheritedTun {
                    mtu: Some(1280),
                    address,
                    dns,
                    congestion_controller: None,
                },
            )
            .await
            .map_err(|_| Error::Start)?;
    }
    if tun && engine.tun_fault().is_some() {
        return Err(Error::Start);
    }
    let slots = Arc::new(Semaphore::new(64));
    let signal = interrupted();
    tokio::pin!(signal);
    loop {
        let (socket, _) = tokio::select! {
            _=&mut signal=>break,
            incoming=listener.accept()=>incoming.map_err(|_|Error::Start)?
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let service = service.clone();
        let stop = stop.clone();
        tracker.spawn(async move {
            let _permit=permit;
            let handler=service_fn(move|req| {
                let s=service.clone();
                async move {Ok::<_,Infallible>(s.dispatch(req).await.unwrap_or_else(|_|empty(StatusCode::BAD_REQUEST)))}
            });
            let mut http=http1::Builder::new();
            http.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
            tokio::select!{_=stop.cancelled()=>{},_=http.serve_connection(TokioIo::new(socket),handler)=>{}}
        });
    }
    Ok(())
}
