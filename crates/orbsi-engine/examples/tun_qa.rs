//! Only linked into the disposable Android TUN comparison APK.
//! Both engines use the same Orbsi policy and local SOCKS5 endpoints.
#[cfg(not(target_os = "android"))]
fn main() {
    eprintln!("Android VPN test only");
}

#[cfg(target_os = "android")]
#[tokio::main(worker_threads = 2)]
async fn main() {
    use orbsi_core::{
        config::AppSettings,
        parser::{RuntimeConfigOptions, RuntimePolicyOverrides, build_runtime_config_with_policy},
    };
    use std::{io::Read, os::fd::AsFd};
    use tokio::signal::unix::{SignalKind, signal};
    std::panic::set_hook(Box::new(|_| eprintln!("test host stopped")));
    let raw = std::fs::read_to_string("profile.yaml").unwrap();
    let command = std::env::args().nth(1);
    let settings = AppSettings {
        claude_us_only: command.as_deref() == Some("prepare-service"),
        use_global_rules: false,
        override_dns: true,
        ..Default::default()
    };
    if matches!(command.as_deref(), Some("prepare" | "prepare-service")) {
        let mut secret = String::new();
        std::io::stdin()
            .take(65)
            .read_to_string(&mut secret)
            .unwrap();
        assert_eq!(secret.len(), 64);
        let opts = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:38777".into(),
            controller_secret: secret,
            mode: settings.mode,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        };
        let built = build_runtime_config_with_policy(
            &raw,
            &opts,
            &RuntimePolicyOverrides::from_settings(&settings),
        )
        .unwrap();
        // This is a private pipe to the materializer, never a diagnostic stream.
        print!("{}", built.yaml);
        return;
    }
    let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
    let mut stop = signal(SignalKind::terminate()).unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let control =
        tokio::net::UnixListener::bind(format!("qa-{}.sock", std::process::id())).unwrap();
    let mut kernel = orbsi_engine::Kernel::load(&raw, &settings, None)
        .await
        .unwrap();
    kernel
        .start_tun(
            fd,
            1280,
            vec!["198.18.0.1/30".into()],
            vec!["198.18.0.2".into()],
        )
        .await
        .unwrap();
    println!("{}", serde_json::to_string(&kernel.status()).unwrap());
    loop {
        tokio::select! {
            _=stop.recv()=>break,
            incoming=control.accept()=>{
                let (mut s,_)=incoming.unwrap();
                let Ok(Ok(op))=tokio::time::timeout(std::time::Duration::from_secs(1),s.read_u8()).await else {continue};
                let ok=match op{
                    0=>{kernel.network_changed(); true},
                    1|2=>kernel.select(false,usize::from(op)-1).await.is_ok(),
                    _=>false,
                };
                let _=s.write_u8(u8::from(ok)).await;
            }
        }
    }
    kernel.shutdown().await;
}
