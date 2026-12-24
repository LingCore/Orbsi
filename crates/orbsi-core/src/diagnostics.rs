//! Desktop diagnostics. Both disk and ZIP use a closed schema: no free-form strings,
//! addresses, identifiers, configuration payloads or raw controller errors.
use crate::config::{AppSettings, DelayError, DelayResult, ProxyMode};
use crate::win_net::{self, HelperServiceState};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::time::{SystemTime, UNIX_EPOCH};
use zip::{ZipWriter, write::SimpleFileOptions};

const LIMIT: u64 = 512 * 1024;
const CURRENT: &str = "network.jsonl";
const PREVIOUS: &str = "network.previous.jsonl";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FailureCounts {
    pub certificate: usize,
    pub tls: usize,
    pub dns: usize,
    pub reset: usize,
    pub controller: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Counts {
    pub ok: usize,
    pub timeout: usize,
    pub failed: usize,
    #[serde(default)]
    pub details: FailureCounts,
}

impl Counts {
    pub fn add(&mut self, result: DelayResult) {
        match result {
            Ok(_) => self.ok += 1,
            Err(DelayError::TimedOut) => self.timeout += 1,
            Err(error) => {
                self.failed += 1;
                match error {
                    DelayError::Certificate => self.details.certificate += 1,
                    DelayError::Tls => self.details.tls += 1,
                    DelayError::Dns => self.details.dns += 1,
                    DelayError::Reset => self.details.reset += 1,
                    DelayError::Controller => self.details.controller += 1,
                    _ => {}
                }
            }
        }
    }

    pub fn all_timed_out(self, total: usize) -> bool {
        total > 0 && self.timeout == total && self.ok == 0 && self.failed == 0
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Errors {
    pub dns: u32,
    pub timeout: u32,
    pub unreachable: u32,
    pub refused_or_reset: u32,
    pub tls: u32,
    #[serde(default, skip_serializing_if = "zero")]
    pub certificate: u32,
    #[serde(default, skip_serializing_if = "zero")]
    pub tls_timeout: u32,
    #[serde(default, skip_serializing_if = "zero")]
    pub eof: u32,
    pub other: u32,
    pub proxy_timeouts: u32,
    #[serde(default)]
    pub proxy_failures: u32,
    pub proxy_routes: u32,
    pub direct_routes: u32,
    #[serde(default)]
    pub ai_proxy_failures: u32,
    #[serde(default)]
    pub ai_proxy_routes: u32,
}

fn zero(v: &u32) -> bool { *v == 0 }

impl Errors {
    pub(crate) fn ingest_event(&mut self, level: &str, payload: &str, ai_group: Option<&str>) {
        let warning = matches!(
            level.trim().to_ascii_lowercase().as_str(),
            "warning" | "warn" | "error" | "fatal"
        );
        let ai_lower = ai_group.map(str::to_ascii_lowercase);
        if !warning {
            if let Some((route, chain)) = payload.rsplit_once(" using ")
                && route.contains(" --> ")
                && !route.contains("mihomo --> ")
            {
                let chain = chain.trim().trim_end_matches('"');
                if chain == "DIRECT" || chain.ends_with("[DIRECT]") {
                    self.direct_routes += 1;
                } else if !chain.contains("REJECT") {
                    let is_ai = ai_lower.as_deref().is_some_and(|ai| {
                        let c_low = chain.to_ascii_lowercase();
                        c_low == ai || c_low.starts_with(&format!("{ai}["))
                    });
                    if is_ai {
                        self.ai_proxy_routes += 1;
                    } else {
                        self.proxy_routes += 1;
                    }
                }
            }
            return;
        }
        let line = payload.to_ascii_lowercase();
        let timeout = line.contains("timeout")
            || line.contains("deadline exceeded")
            || line.contains("timed out");
        let certificate = line.contains("certificate") || line.contains("x509:");
        let tls = certificate || line.contains("tls:") || line.contains("tls handshake")
            || line.contains("tls alert") || line.contains("tls error");
        let eof = line.ends_with("eof") || line.ends_with("eof\"");
        // Detail counters overlap the primary category, e.g. a reset during TLS.
        self.certificate += u32::from(certificate);
        self.tls_timeout += u32::from(tls && timeout);
        self.eof += u32::from(eof);
        let is_proxy_dial = line.contains("[tcp] dial ")
            && !line.contains("dial direct ")
            && !line.contains("dial reject");
        if is_proxy_dial {
            let is_ai_dial = ai_lower.as_deref().is_some_and(|ai| {
                line.contains(&format!("dial {ai} ")) || line.contains(&format!("dial {ai}["))
            });
            let is_hard_failure = timeout
                || line.contains("refused")
                || line.contains("reset by peer")
                || line.contains("eof")
                || tls
                || line.contains("handshake")
                || line.contains("unreachable")
                || line.contains("no route")
                || line.contains("broken pipe")
                || line.contains("connect failed")
                || line.contains("no such host")
                || line.contains("resolve");
            if is_hard_failure {
                if is_ai_dial {
                    self.ai_proxy_failures += 1;
                } else {
                    if timeout {
                        self.proxy_timeouts += 1;
                    }
                    self.proxy_failures += 1;
                }
            }
        }
        if line.contains("dns") || line.contains("resolve") || line.contains("no such host") {
            self.dns += 1;
        } else if line.contains("unreachable")
            || line.contains("no route")
            || line.contains("network is down")
        {
            self.unreachable += 1;
        } else if line.contains("refused") || line.contains("reset by peer") {
            self.refused_or_reset += 1;
        } else if tls {
            self.tls += 1;
        } else if timeout {
            self.timeout += 1;
        } else {
            self.other += 1;
        }
    }

    fn from_log(raw: &str) -> Self {
        let mut counts = Self::default();
        for line in raw.lines() {
            let level = if line.contains("level=fatal") {
                "fatal"
            } else if line.contains("level=error") {
                "error"
            } else if line.contains("level=warning") {
                "warning"
            } else {
                "info"
            };
            counts.ingest_event(level, line, None);
        }
        counts
    }
}

// Read at most the newest 64 KiB, handling truncation by session log maintenance.
pub(crate) fn sample_log(path: &Path, offset: u64) -> io::Result<(Errors, u64)> {
    let mut file = File::open(path)?;
    let end = file.metadata()?.len();
    let offset = if offset > end { 0 } else { offset };
    let start = offset.max(end.saturating_sub(65536));
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.take(end - start).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let raw = if start > offset {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    } else {
        &text
    };
    Ok((Errors::from_log(raw), end))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Health {
    pub physical_up: bool,
    pub adapter_up: bool,
    pub tun_enabled: Option<bool>,
    pub traffic_fresh: bool,
    pub log: Option<Errors>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    AllTimeout,
    Wake,
    AdapterLost,
    NetworkReturned,
    PathChanged,
    FollowUp,
    ProbeFailed,
    ProxyTimeouts,
    AiOutletTimeouts,
    Manual,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Boot,
    Connecting {
        mode: ProxyMode,
        ipv6: bool,
        override_dns: bool,
        builtin_rules: bool,
    },
    Connected,
    ConnectFailed,
    Disconnect,
    ControllerLost,
    Mode {
        mode: ProxyMode,
    },
    NodeSwitch {
        ok: bool,
    },
    Probe {
        result: DelayResult,
    },
    BatchStart {
        live: bool,
        nodes: usize,
    },
    Batch {
        live: bool,
        counts: Counts,
        complete: bool,
    },
    Wake,
    Health {
        state: Health,
    },
    Check {
        reason: Reason,
        before: Option<Health>,
    },
    TransportReset { ok: bool },
    DnsFlush {
        ok: bool,
    },
    OutletUnavailable { ai: bool },
    OutletRecovered { ai: bool, observed_ms: u64 },
    ActiveStream { reason: Reason },
    CheckDeferred { reason: Reason },
    Selection { ai: bool, counts: Counts, selected_ms: Option<u32> },
    PathChanged { interface_changed: bool },
    Recheck {
        reason: Reason,
        result: DelayResult,
        physical_up: bool,
    },
    Reconnect {
        reason: Reason,
    },
    Backoff {
        reason: Reason,
    },
}

#[derive(Serialize, Deserialize)]
struct Entry {
    unix_ms: u64,
    #[serde(flatten)]
    event: Event,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Serialize)]
pub struct Snapshot {
    unix_ms: u64,
    app: &'static str,
    platform: &'static str,
    arch: &'static str,
    mode: ProxyMode,
    ipv6: bool,
    override_dns: bool,
    builtin_rules: bool,
    ai_configured: bool,
    system_proxy_warning: bool,
    helper_running: bool,
    physical_up: bool,
    adapter_up: bool,
    connected: bool,
    current: Option<Health>,
    history_write_error: bool,
}

impl Snapshot {
    pub(crate) fn new(settings: &AppSettings, current: Option<Health>) -> Self {
        Self {
            unix_ms: now_ms(),
            app: env!("CARGO_PKG_VERSION"),
            platform: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            mode: settings.mode,
            ipv6: settings.ipv6,
            override_dns: settings.override_dns,
            builtin_rules: settings.use_global_rules,
            ai_configured: settings.ai_profile_id.is_some(),
            system_proxy_warning: win_net::detect_system_proxy_warning().is_some(),
            helper_running: matches!(
                win_net::query_helper_state(),
                HelperServiceState::Running { .. }
            ),
            physical_up: win_net::has_operational_physical_nic(),
            adapter_up: win_net::is_tun_adapter_up("Orbsi"),
            connected: current.is_some(),
            current,
            history_write_error: false,
        }
    }
}

enum Job {
    Record(Entry),
    Export(
        Snapshot,
        PathBuf,
        tokio::sync::oneshot::Sender<io::Result<PathBuf>>,
    ),
}

#[derive(Clone)]
pub struct Journal(SyncSender<Job>);

impl Journal {
    // One ordered writer. Slow portable media cannot block the UI or the traffic reader.
    pub fn new(root: PathBuf) -> Self {
        let (tx, rx) = mpsc::sync_channel(128);
        let _ = std::thread::Builder::new()
            .name("orbsi-diag".into())
            .spawn(move || {
                let mut write_error = false;
                for job in rx {
                    match job {
                        Job::Record(entry) => write_error |= append(&root, &entry).is_err(),
                        Job::Export(mut snapshot, dir, reply) => {
                            snapshot.history_write_error = write_error;
                            let _ = reply.send(export(&root, &dir, &snapshot));
                        }
                    }
                }
            });
        Self(tx)
    }

    pub fn record(&self, event: Event) {
        let _ = self.0.try_send(Job::Record(Entry {
            unix_ms: now_ms(),
            event,
        }));
    }

    pub async fn export(&self, snapshot: Snapshot) -> Result<PathBuf, String> {
        let dir = dirs::download_dir().ok_or("找不到系统下载文件夹")?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0
            .try_send(Job::Export(snapshot, dir, tx))
            .map_err(|_| "诊断记录繁忙，请稍后重试")?;
        rx.await
            .map_err(|_| "诊断任务中断")?
            .map_err(|_| "导出失败，请检查下载文件夹权限和剩余空间".to_string())
    }
}

fn append(root: &Path, entry: &Entry) -> io::Result<()> {
    let path = root.join(CURRENT);
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.is_file() {
            return Err(io::Error::other("invalid journal"));
        }
        if meta.len() + line.len() as u64 > LIMIT {
            fs::rename(&path, root.join(PREVIOUS))?;
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)?.write_all(&line)
}

fn export(root: &Path, dir: &Path, snapshot: &Snapshot) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    {
        let writer = io::BufWriter::with_capacity(64 * 1024, file.as_file_mut());
        let mut zip = ZipWriter::new(writer);
        zip.start_file("summary.json", opts)?;
        let summary = serde_json::to_vec_pretty(snapshot)?;
        zip.write_all(&summary)?;
        zip.start_file("events.jsonl", opts)?;
        let mut line_buf = Vec::with_capacity(512);
        for name in [PREVIOUS, CURRENT] {
            let path = root.join(name);
            if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                continue;
            }
            let mut bytes = Vec::new();
            File::open(path)?.take(LIMIT).read_to_end(&mut bytes)?;
            // Never archive raw bytes, even if someone edited the files or killed us mid-write.
            for line in bytes.split(|b| *b == b'\n') {
                if let Ok(entry) = serde_json::from_slice::<Entry>(line) {
                    line_buf.clear();
                    serde_json::to_writer(&mut line_buf, &entry)?;
                    line_buf.push(b'\n');
                    zip.write_all(&line_buf)?;
                }
            }
        }
        let mut writer = zip.finish()?;
        writer.flush()?;
    }
    file.as_file_mut().sync_all()?;
    let path = dir.join(format!("Orbsi-Diagnostics-{}.zip", snapshot.unix_ms));
    file.persist_noclobber(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stability_classifies_tls_without_exporting_payloads_or_counting_protocol_names() {
        let mut e = Errors::default();
        for msg in ["[TCP] dial proxy TLS handshake timeout", "x509: certificate invalid for private.invalid",
            "AnyTLS connection reset by peer", "unexpected EOF"] {
            e.ingest_event("warning", msg, None);
        }
        assert_eq!((e.tls, e.certificate, e.tls_timeout, e.eof), (2, 1, 1, 1));
        assert_eq!((e.proxy_failures, e.proxy_timeouts, e.refused_or_reset), (1, 1, 1));
        assert!(!serde_json::to_string(&e).unwrap().contains("private"));
        let old: Counts = serde_json::from_str(r#"{"ok":1,"timeout":0,"failed":2}"#).unwrap();
        assert_eq!(old.details, FailureCounts::default());
    }

    #[test]
    fn log_sampling_tracks_only_new_errors_and_survives_truncation() {
        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("mihomo.log");
        fs::write(&log, concat!(
            "level=warning msg=\"[TCP] dial PROXY (match RuleSet) node-SECRET error: i/o timeout\"\n",
            "level=warning msg=\"[TCP] dial DIRECT connection timeout\"\n",
            "level=warning msg=\"[TCP] dial PROXY dns resolve failed\"\n",
            "level=error msg=\"TLS handshake failed\"\n",
            "level=info msg=\"[TCP] localhost --> private.example using DIRECT\"\n",
            "level=info msg=\"[TCP] localhost --> private.example using PROXY[secret]\"\n",
        )).unwrap();
        let (counts, offset) = sample_log(&log, 0).unwrap();
        assert_eq!(
            counts,
            Errors {
                proxy_timeouts: 1,
                proxy_failures: 2,
                timeout: 2,
                dns: 1,
                tls: 1,
                direct_routes: 1,
                proxy_routes: 1,
                ..Default::default()
            }
        );
        assert_eq!(sample_log(&log, offset).unwrap().0, Errors::default());
        fs::write(&log, "level=error network unreachable\n").unwrap();
        assert_eq!(sample_log(&log, offset).unwrap().0.unreachable, 1);
    }

    #[test]
    fn export_retains_prior_boot_but_drops_untrusted_fields_and_partial_lines() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let secret = "https://private.example/key?token=SECRET";
        let settings = AppSettings {
            selected_node: Some(secret.into()),
            subscription_user_agent: Some(secret.into()),
            ..AppSettings::default()
        };
        let snapshot = Snapshot::new(&settings, None);
        fs::write(
            dir.join(PREVIOUS),
            format!("{{\"unix_ms\":1,\"event\":\"boot\",\"raw\":\"{secret}\"}}\n"),
        )
        .unwrap();
        fs::write(dir.join("mihomo.log"), secret).unwrap();
        fs::write(dir.join("config.yaml"), secret).unwrap();
        append(
            dir,
            &Entry {
                unix_ms: 2,
                event: Event::Probe {
                    result: Err(DelayError::TimedOut),
                },
            },
        )
        .unwrap();
        append(
            dir,
            &Entry {
                unix_ms: 3,
                event: Event::Boot,
            },
        )
        .unwrap();
        OpenOptions::new()
            .append(true)
            .open(dir.join(CURRENT))
            .unwrap()
            .write_all(b"{\"event\":\"SECRET\"}\n{\"event\":")
            .unwrap();
        let path = export(dir, dir, &snapshot).unwrap();
        assert!(
            export(dir, dir, &snapshot).is_err(),
            "must not replace a previous export"
        );
        let mut archive = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
        assert_eq!(archive.len(), 2);
        for name in ["summary.json", "events.jsonl"] {
            let mut body = String::new();
            archive
                .by_name(name)
                .unwrap()
                .read_to_string(&mut body)
                .unwrap();
            assert!(!body.contains("SECRET") && !body.contains("private.example"));
            if name == "events.jsonl" {
                let events: Vec<Entry> = body
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
                assert_eq!(events.len(), 3);
                assert_eq!(events[0].unix_ms, 1);
                assert!(matches!(
                    events[1].event,
                    Event::Probe {
                        result: Err(DelayError::TimedOut)
                    }
                ));
                assert_eq!(events[2].unix_ms, 3);
            }
        }
    }

    #[test]
    fn history_is_bounded_and_keeps_the_latest_two_segments() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        for i in 1..=3 {
            fs::write(dir.join(CURRENT), vec![i; LIMIT as usize]).unwrap();
            append(
                dir,
                &Entry {
                    unix_ms: i as u64,
                    event: Event::Boot,
                },
            )
            .unwrap();
            assert_eq!(fs::read(dir.join(PREVIOUS)).unwrap()[0], i);
            assert!(dir.join(CURRENT).metadata().unwrap().len() < LIMIT);
        }
        assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    }
}
