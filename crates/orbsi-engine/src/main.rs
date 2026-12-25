use orbsi_core::{
    config::AppSettings,
    parser::{AiOutletConfig, MAX_SUBSCRIPTION_YAML_BYTES},
};
use orbsi_engine::{Error, Kernel};
use std::{env, fs::File, io::Read, process::ExitCode};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

fn read(path: &str) -> Result<String, Error> {
    let mut text = String::new();
    let file = File::open(path).map_err(|_| Error::Profile)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Error::Profile);
    }
    file.take(MAX_SUBSCRIPTION_YAML_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| Error::Profile)?;
    if text.len() > MAX_SUBSCRIPTION_YAML_BYTES {
        return Err(Error::Profile);
    }
    Ok(text)
}

fn show(kernel: &Kernel) {
    println!(
        "{}",
        serde_json::to_string(&kernel.status()).expect("numeric status")
    );
}

async fn run() -> Result<(), Error> {
    let mut args = env::args().skip(1);
    let command = args.next();
    if matches!(command.as_deref(), Some("-d" | "-t")) {
        let validate = command.as_deref() == Some("-t");
        if validate && args.next().as_deref() != Some("-d") {
            return Err(Error::Profile);
        }
        let _home = args.next().ok_or(Error::Profile)?;
        if args.next().as_deref() != Some("-f") {
            return Err(Error::Profile);
        }
        let raw = read(&args.next().ok_or(Error::Profile)?)?;
        if args.next().is_some() {
            return Err(Error::Profile);
        }
        return orbsi_engine::service::run(raw, validate).await;
    }
    let serve = match command.as_deref() {
        Some("check") => false,
        Some("serve") => true,
        None | Some("--help") => {
            println!(
                "orbsi-engine check PROFILE [--ai PROFILE] [--profile-rules]\norbsi-engine serve PROFILE --port PORT [--ai PROFILE] [--profile-rules]\nstdin: status | select INDEX | select-ai INDEX | best | best-ai | network | quit"
            );
            return Ok(());
        }
        _ => return Err(Error::Profile),
    };
    let path = args.next().ok_or(Error::Profile)?;
    let mut settings = AppSettings::default();
    let mut ai = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" if serve => {
                settings.local_proxy_port = Some(
                    args.next()
                        .and_then(|n| n.parse::<u16>().ok())
                        .filter(|&n| n >= 1024)
                        .ok_or(Error::Profile)?,
                )
            }
            "--ai" => {
                ai = Some(AiOutletConfig {
                    raw_yaml: read(&args.next().ok_or(Error::Profile)?)?,
                    selected_node: None,
                    distinct_profile: true,
                })
            }
            "--profile-rules" => settings.use_global_rules = false,
            _ => return Err(Error::Profile),
        }
    }
    if serve && settings.local_proxy_port.is_none() {
        return Err(Error::Profile);
    }
    let mut kernel = Kernel::load(&read(&path)?, &settings, ai).await?;
    let result = if serve {
        serve_commands(&mut kernel).await
    } else {
        show(&kernel);
        Ok(())
    };
    kernel.shutdown().await;
    result
}

async fn serve_commands(kernel: &mut Kernel) -> Result<(), Error> {
    kernel.start().await?;
    show(kernel);
    let mut input = BufReader::new(tokio::io::stdin());
    loop {
        let mut line = String::new();
        let mut bounded = (&mut input).take(128);
        tokio::select! {
            _=tokio::signal::ctrl_c()=>break,
            read=bounded.read_line(&mut line)=>match read {
                Ok(0)=>break, Ok(1..=127)=>(), _=>return Err(Error::Profile),
            }
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["quit"] => break,
            ["network"] => kernel.network_changed(),
            ["status"] => {}
            [op @ ("best" | "best-ai")] => {
                match kernel.best(*op == "best-ai").await {
                    Ok(i) => println!("selected {}", i + 1),
                    Err(_) => println!("unavailable"),
                }
                continue;
            }
            [op @ ("select" | "select-ai"), n] => {
                let Some(index) = n.parse::<usize>().ok().and_then(|n| n.checked_sub(1)) else {
                    println!("invalid");
                    continue;
                };
                if kernel.select(*op == "select-ai", index).await.is_err() {
                    println!("invalid");
                    continue;
                }
            }
            _ => {
                println!("invalid");
                continue;
            }
        }
        show(kernel);
    }
    Ok(())
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("engine stopped")));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .expect("runtime");
    let result = runtime.block_on(run());
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("engine error {e:?}");
            ExitCode::FAILURE
        }
    }
}
