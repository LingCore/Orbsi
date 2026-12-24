use crate::config::{AppPaths, AppProxyMode, AppSettings, normalize_package_list};
use crate::mihomo::{
    ANDROID_STATE_CONNECTED, ANDROID_STATE_CONNECTING, ANDROID_STATE_DISCONNECTED,
    ANDROID_STATE_UNAVAILABLE, ProxyEngine,
};
use crate::parser::{pick_default_node, subscription_nodes};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{jint, jstring},
};
use std::{
    os::fd::{FromRawFd, OwnedFd},
    path::PathBuf,
    sync::OnceLock,
};

struct AndroidHost {
    vm: JavaVM,
    app_ctx: GlobalRef,
}

static ANDROID_HOST: OnceLock<AndroidHost> = OnceLock::new();
static TILE_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn tile_runtime() -> &'static tokio::runtime::Runtime {
    TILE_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build android tile runtime")
    })
}

/// Captures the JVM and ApplicationContext from TileService JNI calls without
/// touching `ndk_context`, so opening NSH's `AppActivity` later can still
/// initialize `ndk_context` once without panicking.
fn register_host(env: &mut JNIEnv, ctx: &JObject) {
    if ANDROID_HOST.get().is_some() || ctx.is_null() {
        return;
    }
    let Ok(vm) = env.get_java_vm() else {
        return;
    };
    let app = env
        .call_method(ctx, "getApplicationContext", "()Landroid/content/Context;", &[])
        .and_then(|v| v.l())
        .ok()
        .filter(|o| !o.is_null());
    let target = app.as_ref().unwrap_or(ctx);
    if let Ok(global) = env.new_global_ref(target) {
        let _ = ANDROID_HOST.set(AndroidHost {
            vm,
            app_ctx: global,
        });
    } else {
        let _ = env.exception_clear();
    }
}

fn with_context<T>(
    call: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
) -> Result<T, String> {
    if let Some(host) = ANDROID_HOST.get() {
        let mut env = host
            .vm
            .attach_current_thread()
            .map_err(|e| e.to_string())?;
        let ctx = host.app_ctx.as_obj();
        return run_jni_call(&mut env, ctx, call);
    }
    let android = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(android.vm().cast()) }.map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let ctx = unsafe { JObject::from_raw(android.context().cast()) };
    run_jni_call(&mut env, &ctx, call)
}

fn run_jni_call<T>(
    env: &mut JNIEnv,
    ctx: &JObject,
    call: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
) -> Result<T, String> {
    match call(env, ctx) {
        Ok(value) => Ok(value),
        Err(error) => {
            let exception = env.exception_occurred().ok();
            let _ = env.exception_clear();
            let message = exception
                .filter(|e| !e.is_null())
                .and_then(|e| {
                    env.call_method(e, "getMessage", "()Ljava/lang/String;", &[])
                        .ok()?
                        .l()
                        .ok()
                })
                .and_then(|s| env.get_string(&JString::from(s)).ok().map(String::from));
            Err(message.unwrap_or_else(|| error.to_string()))
        }
    }
}

fn load_class<'a>(env: &mut JNIEnv<'a>, ctx: &JObject, name: &str) -> jni::errors::Result<JClass<'a>> {
    let loader = env
        .call_method(ctx, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let class_name = env.new_string(name)?;
    Ok(env
        .call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&class_name)],
        )?
        .l()?
        .into())
}

fn bridge<'a>(env: &mut JNIEnv<'a>, ctx: &JObject) -> jni::errors::Result<JClass<'a>> {
    load_class(env, ctx, "dev.lingcore.orbsi.OrbsiVpn")
}

pub fn data_dir() -> Result<PathBuf, String> {
    with_context(|env, ctx| {
        let file = env
            .call_method(ctx, "getFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        let path = env
            .call_method(file, "getAbsolutePath", "()Ljava/lang/String;", &[])?
            .l()?;
        Ok(PathBuf::from(String::from(env.get_string(&path.into())?)))
    })
}

pub fn native_library_dir() -> Result<PathBuf, String> {
    with_context(|env, ctx| {
        let info = env
            .call_method(
                ctx,
                "getApplicationInfo",
                "()Landroid/content/pm/ApplicationInfo;",
                &[],
            )?
            .l()?;
        let path = env
            .get_field(info, "nativeLibraryDir", "Ljava/lang/String;")?
            .l()?;
        Ok(PathBuf::from(String::from(env.get_string(&path.into())?)))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub package_name: String,
    pub label: String,
    pub is_system: bool,
}

pub fn parse_installed_apps_tsv(raw: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in raw.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(pkg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(sys) = parts.next() else {
            continue;
        };
        let label = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(pkg);
        apps.push(InstalledApp {
            package_name: pkg.to_string(),
            label: label.to_string(),
            is_system: sys == "1",
        });
    }
    apps.sort_by(|a, b| {
        a.is_system
            .cmp(&b.is_system)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    apps
}

pub fn list_installed_apps() -> Result<Vec<InstalledApp>, String> {
    let raw = with_context(|env, ctx| {
        let cls = load_class(env, ctx, "dev.lingcore.orbsi.OrbsiApps")?;
        let text = env
            .call_static_method(
                cls,
                "listInstalledApps",
                "(Landroid/content/Context;)Ljava/lang/String;",
                &[JValue::Object(ctx)],
            )?
            .l()?;
        if text.is_null() {
            return Ok(String::new());
        }
        Ok(String::from(env.get_string(&JString::from(text))?))
    })?;
    Ok(parse_installed_apps_tsv(&raw))
}

pub struct Lease {
    pub id: i32,
    pub fd: OwnedFd,
}

impl Lease {
    pub fn acquire(
        ipv6: bool,
        app_mode: AppProxyMode,
        app_packages: &[String],
    ) -> Result<Self, String> {
        let normalized = normalize_package_list(app_packages);
        if app_mode == AppProxyMode::OnlySelected && normalized.is_empty() {
            return Err("「仅代理所选」模式下请先至少选择一个应用".to_string());
        }
        let joined = normalized.join("\n");
        let value = with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            let pkg_str = env.new_string(&joined)?;
            env.call_static_method(
                cls,
                "acquire",
                "(Landroid/content/Context;ZILjava/lang/String;)J",
                &[
                    JValue::Object(ctx),
                    JValue::Bool(ipv6.into()),
                    JValue::Int(app_mode.as_android_int() as jint),
                    JValue::Object(&pkg_str),
                ],
            )?
            .j()
        })?;
        Ok(Self {
            id: (value >> 32) as i32,
            fd: unsafe { OwnedFd::from_raw_fd(value as i32) },
        })
    }

    pub fn await_revocation(id: i32) -> Result<(), String> {
        with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            env.call_static_method(cls, "awaitRevocation", "(I)V", &[JValue::Int(id)])?
                .v()
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            env.call_static_method(
                cls,
                "release",
                "(Landroid/content/Context;I)V",
                &[JValue::Object(ctx), JValue::Int(self.id)],
            )?
            .v()
        });
    }
}

pub fn finish_activity() -> Result<(), String> {
    with_context(|env, ctx| {
        let cls = bridge(env, ctx)?;
        env.call_static_method(
            cls,
            "finishActivity",
            "(Landroid/content/Context;)V",
            &[JValue::Object(ctx)],
        )?
        .v()
    })
}

pub(crate) fn sync_tile_state(state: u8, subtitle: &str) {
    let _ = with_context(|env, ctx| {
        let cls = load_class(env, ctx, "dev.lingcore.orbsi.OrbsiTileService")?;
        let text = env.new_string(subtitle)?;
        env.call_static_method(
            cls,
            "syncState",
            "(Landroid/content/Context;ILjava/lang/String;)V",
            &[
                JValue::Object(ctx),
                JValue::Int(state as jint),
                JValue::Object(&text),
            ],
        )?
        .v()
    });
}

fn active_profile_id(paths: &AppPaths, settings: &AppSettings) -> Option<String> {
    let profiles = paths.load_profiles();
    settings
        .active_profile_id
        .clone()
        .filter(|id| profiles.iter().any(|p| &p.id == id))
        .or_else(|| profiles.first().map(|p| p.id.clone()))
        .filter(|id| paths.profile_yaml_path(id).is_file())
}

fn has_ready_profile(paths: &AppPaths) -> bool {
    let settings = paths.load_settings();
    settings.disclaimer_accepted && active_profile_id(paths, &settings).is_some()
}

fn load_ready_profile(paths: &AppPaths) -> Option<(AppSettings, String)> {
    let mut settings = paths.load_settings();
    if !settings.disclaimer_accepted {
        return None;
    }
    let id = active_profile_id(paths, &settings)?;
    let raw = paths.load_profile_yaml(&id).ok()?;
    let (normalized, nodes) = if raw.contains("proxy-providers") {
        let (parsed, _) = crate::providers::restore(&raw).ok()?;
        (parsed.normalized_yaml, parsed.nodes)
    } else {
        let nodes = subscription_nodes(&raw).ok()?;
        (raw, nodes)
    };
    let selected = settings
        .selected_node
        .clone()
        .filter(|name| {
            nodes
                .iter()
                .any(|n| n.name == *name && !n.is_info_placeholder())
        })
        .or_else(|| pick_default_node(&nodes));
    settings.active_profile_id = Some(id);
    settings.selected_node = selected;
    let _ = paths.save_settings(&settings);
    Some((settings, normalized))
}

/// Refreshes the Quick Settings tile after non-connection state changes
/// (disclaimer accepted, profile imported/deleted, node changed while idle).
pub fn refresh_tile_from_disk(paths: &AppPaths) {
    let engine = ProxyEngine::for_android_service(paths.clone());
    let snap = engine.android_snapshot();
    if snap.state == ANDROID_STATE_CONNECTED || snap.state == ANDROID_STATE_CONNECTING {
        sync_tile_state(snap.state, snap.node_name.as_deref().unwrap_or(""));
        return;
    }
    if has_ready_profile(paths) {
        let settings = paths.load_settings();
        sync_tile_state(
            ANDROID_STATE_DISCONNECTED,
            settings.selected_node.as_deref().unwrap_or(""),
        );
    } else {
        sync_tile_state(ANDROID_STATE_UNAVAILABLE, "");
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_lingcore_orbsi_OrbsiTileService_nativeQueryState(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
) -> jint {
    register_host(&mut env, &ctx);
    let Ok(paths) = AppPaths::default_app() else {
        return ANDROID_STATE_UNAVAILABLE as jint;
    };
    let engine = ProxyEngine::for_android_service(paths.clone());
    let snap = engine.android_snapshot();
    if snap.state == ANDROID_STATE_CONNECTED || snap.state == ANDROID_STATE_CONNECTING {
        return snap.state as jint;
    }
    if has_ready_profile(&paths) {
        ANDROID_STATE_DISCONNECTED as jint
    } else {
        ANDROID_STATE_UNAVAILABLE as jint
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_lingcore_orbsi_OrbsiTileService_nativeQuerySubtitle(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
) -> jstring {
    register_host(&mut env, &ctx);
    let subtitle = AppPaths::default_app()
        .ok()
        .map(|paths| {
            let engine = ProxyEngine::for_android_service(paths.clone());
            let snap = engine.android_snapshot();
            match snap.state {
                ANDROID_STATE_CONNECTED => snap
                    .node_name
                    .or_else(|| paths.load_settings().selected_node)
                    .unwrap_or_default(),
                ANDROID_STATE_CONNECTING => "连接中…".to_string(),
                _ => {
                    if has_ready_profile(&paths) {
                        paths.load_settings().selected_node.unwrap_or_default()
                    } else {
                        String::new()
                    }
                }
            }
        })
        .unwrap_or_default();
    env.new_string(subtitle)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_lingcore_orbsi_OrbsiTileService_nativeConnect(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
) {
    register_host(&mut env, &ctx);
    let Ok(paths) = AppPaths::default_app() else {
        sync_tile_state(ANDROID_STATE_UNAVAILABLE, "");
        return;
    };
    let engine = ProxyEngine::for_android_service(paths.clone());
    tile_runtime().spawn(async move {
        let Some((mut settings, raw)) = load_ready_profile(&paths) else {
            sync_tile_state(ANDROID_STATE_UNAVAILABLE, "");
            return;
        };
        if engine.start_tun(&raw, &settings).await.is_ok() && !settings.last_connected {
            settings.last_connected = true;
            let _ = paths.save_settings(&settings);
        }
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_lingcore_orbsi_OrbsiTileService_nativeDisconnect(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
) {
    register_host(&mut env, &ctx);
    let Ok(paths) = AppPaths::default_app() else {
        sync_tile_state(ANDROID_STATE_DISCONNECTED, "");
        return;
    };
    let engine = ProxyEngine::for_android_service(paths.clone());
    tile_runtime().spawn(async move {
        engine.stop_tun().await;
        let mut settings = paths.load_settings();
        if settings.last_connected {
            settings.last_connected = false;
            let _ = paths.save_settings(&settings);
        }
        refresh_tile_from_disk(&paths);
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_lingcore_orbsi_OrbsiVpn_nativeOnNetworkChanged(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
) {
    register_host(&mut env, &ctx);
    let Ok(paths) = AppPaths::default_app() else {
        return;
    };
    let engine = ProxyEngine::for_android_service(paths);
    let operation = engine.current_operation();
    tile_runtime().spawn(async move {
        engine.on_network_changed(operation).await;
    });
}

/// Keeps JNI entry points reachable through LTO and section GC in `libnsh.so`.
pub fn keep_tile_jni_symbols() {
    let ptrs: [usize; 5] = [
        Java_dev_lingcore_orbsi_OrbsiTileService_nativeQueryState as *const () as usize,
        Java_dev_lingcore_orbsi_OrbsiTileService_nativeQuerySubtitle as *const () as usize,
        Java_dev_lingcore_orbsi_OrbsiTileService_nativeConnect as *const () as usize,
        Java_dev_lingcore_orbsi_OrbsiTileService_nativeDisconnect as *const () as usize,
        Java_dev_lingcore_orbsi_OrbsiVpn_nativeOnNetworkChanged as *const () as usize,
    ];
    std::hint::black_box(ptrs);
}
