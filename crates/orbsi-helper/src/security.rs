use std::io::BufRead;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub const MAX_CONCURRENT_CLIENTS: usize = 16;
pub const MAX_REQ_LINE_BYTES: usize = 2048;
pub const MAX_HEADER_LINE_BYTES: usize = 4096;
pub const MAX_HEADERS: usize = 32;
pub const MAX_BODY_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    pub content_length: usize,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParseError {
    BadRequest(&'static str),
    Forbidden(&'static str),
    PayloadTooLarge(&'static str),
    Io,
}

impl HttpParseError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::BadRequest(_) | Self::Io => "400 Bad Request",
            Self::Forbidden(_) => "403 Forbidden",
            Self::PayloadTooLarge(_) => "413 Payload Too Large",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::BadRequest(m) | Self::Forbidden(m) | Self::PayloadTooLarge(m) => m,
            Self::Io => "failed to read request",
        }
    }
}

pub struct ClientSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ClientSlotGuard {
    pub fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, HttpParseError> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().map_err(|_| HttpParseError::Io)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(HttpParseError::BadRequest("request header line too long"));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(HttpParseError::BadRequest("request header line too long"));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| HttpParseError::BadRequest("invalid utf-8 in http header"))
}

pub fn parse_http_request_head<R: BufRead>(
    reader: &mut R,
) -> Result<HttpRequestHead, HttpParseError> {
    let Some(req_line) = read_bounded_line(reader, MAX_REQ_LINE_BYTES)? else {
        return Err(HttpParseError::BadRequest("empty request"));
    };
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpParseError::BadRequest("missing method"))?
        .to_string();
    let path = parts
        .next()
        .filter(|s| s.starts_with('/'))
        .ok_or(HttpParseError::BadRequest("invalid path"))?
        .to_string();

    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut header_count = 0usize;

    while let Some(line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(HttpParseError::BadRequest("too many headers"));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest("malformed header"));
        };
        let key = name.trim();
        let val = val.trim();
        // Browser cross-origin / fetch metadata headers are forbidden in browser JS to strip;
        // rejecting them prevents browser CSRF against local loopback IPC.
        if key.eq_ignore_ascii_case("origin")
            || key.eq_ignore_ascii_case("sec-fetch-site")
            || key.eq_ignore_ascii_case("sec-fetch-mode")
        {
            return Err(HttpParseError::Forbidden("forbidden browser header"));
        }
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| HttpParseError::BadRequest("invalid content-length"))?;
            if parsed > MAX_BODY_BYTES {
                return Err(HttpParseError::PayloadTooLarge("request body too large"));
            }
            if let Some(prev) = content_length
                && prev != parsed {
                    return Err(HttpParseError::BadRequest("conflicting content-length"));
                }
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case("content-type") {
            content_type = Some(val.to_string());
        }
    }

    Ok(HttpRequestHead {
        method,
        path,
        content_length: content_length.unwrap_or(0),
        content_type,
    })
}

pub fn is_json_content_type(ct: Option<&str>) -> bool {
    let Some(raw) = ct else {
        return false;
    };
    let media = raw.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

/// Validates Windows SID string syntax (`S-1-<authority>-<subauth>...`) strictly so it can never
/// inject command-line arguments or registry subkeys.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_valid_windows_sid(sid: &str) -> bool {
    if sid.len() < 7 || sid.len() > 128 {
        return false;
    }
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return false;
    }
    let mut count = 0usize;
    for seg in parts {
        if seg.is_empty() || seg.len() > 16 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Builds a Protected SDDL DACL for the Windows `OrbsiTunHelper` Named Pipe.
///
/// - Production `--service` mode (`console_mode == false`): grants `LocalSystem` (`SY`)
///   full control (`GA`) and grants ONLY the installed `owner_sid` read/write (`GRGW`),
///   so non-owner users, AppContainers, browsers, and network peers are rejected by the kernel
///   and even the owner cannot create additional pipe instances.
/// - Isolated `--console` self-test mode (`console_mode == true`): grants `owner_sid` `GA`
///   so the non-elevated test harness process can spawn subsequent pipe instances while
///   still blocking all other local users.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_pipe_sddl(owner_sid: &str, console_mode: bool) -> Result<String, String> {
    if !is_valid_windows_sid(owner_sid) {
        return Err("无效的用户 SID，无法生成 Named Pipe 安全描述符".to_string());
    }
    let owner_rights = if console_mode { "GA" } else { "GRGW" };
    Ok(format!("D:P(A;;GA;;;SY)(A;;{owner_rights};;;{owner_sid})"))
}

/// Verifies that canonicalized `home` and `cfg` paths live strictly inside canonical `allowed`
/// with no `ParentDir` components.
pub fn validate_contained_paths(
    allowed_canon: &Path,
    home_canon: &Path,
    cfg_canon: &Path,
) -> Result<(), String> {
    for p in [allowed_canon, home_canon, cfg_canon] {
        if p.as_os_str().is_empty()
            || p.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err("配置路径包含非法目录跳转".to_string());
        }
    }
    if !home_canon.starts_with(allowed_canon) || !cfg_canon.starts_with(allowed_canon) {
        return Err("配置路径不在允许的 Orbsi 用户数据目录内".to_string());
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn validate_macos_install_params(
    owner_uid: u32,
    owner_gid: u32,
    allowed_root: &Path,
) -> Result<(), String> {
    if owner_uid == 0 || owner_gid == 0 {
        return Err("不允许将 root 或 wheel 设为服务所有者".to_string());
    }
    let raw = allowed_root.to_string_lossy();
    let has_parent_dir = raw.split('/').any(|seg| seg == "..")
        || allowed_root
            .components()
            .any(|c| matches!(c, Component::ParentDir));
    if !raw.starts_with('/') || has_parent_dir {
        return Err("允许的数据目录必须是无相对跳转的绝对路径".to_string());
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn render_launchd_plist(
    label: &str,
    install_dir: &Path,
    socket_path: &str,
    helper: &Path,
    owner_uid: u32,
    owner_gid: u32,
    allowed_root: &Path,
    core: &Path,
) -> String {
    let log_path = install_dir.join("helper.log");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{helper}</string>
        <string>--service</string>
        <string>--owner-uid</string>
        <string>{owner_uid}</string>
        <string>--owner-gid</string>
        <string>{owner_gid}</string>
        <string>--allowed-root</string>
        <string>{allowed}</string>
        <string>--core</string>
        <string>{core}</string>
        <string>--socket</string>
        <string>{socket}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        helper = xml_escape(&helper.to_string_lossy()),
        allowed = xml_escape(&allowed_root.to_string_lossy()),
        core = xml_escape(&core.to_string_lossy()),
        socket = xml_escape(socket_path),
        log = xml_escape(&log_path.to_string_lossy()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn windows_sid_validation_blocks_injection_and_accepts_standard_sids() {
        assert!(is_valid_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013"));
        assert!(is_valid_windows_sid("S-1-5-18"));
        assert!(!is_valid_windows_sid(""));
        assert!(!is_valid_windows_sid("S-1-5"));
        assert!(!is_valid_windows_sid("S-2-5-21-1000"));
        assert!(!is_valid_windows_sid("S-1-5-21-1000\" --core \"C:\\evil.exe"));
        assert!(!is_valid_windows_sid("S-1-5-21-1000\\..\\evil"));
        assert!(!is_valid_windows_sid("S-1-5-21-abc"));

        let prod_sddl =
            build_windows_pipe_sddl("S-1-5-21-3623811015-3361044348-30300820-1013", false)
                .unwrap();
        assert_eq!(
            prod_sddl,
            "D:P(A;;GA;;;SY)(A;;GRGW;;;S-1-5-21-3623811015-3361044348-30300820-1013)"
        );
        let test_sddl =
            build_windows_pipe_sddl("S-1-5-21-3623811015-3361044348-30300820-1013", true).unwrap();
        assert_eq!(
            test_sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-21-3623811015-3361044348-30300820-1013)"
        );
        assert!(build_windows_pipe_sddl("S-1-5-21-1000)(A;;GA;;;WD)", false).is_err());
    }

    #[test]
    fn path_containment_rejects_sibling_prefix_and_parent_traversal() {
        let allowed = Path::new("/Users/alice/Library/Application Support/Orbsi");
        let good_home = allowed.join("runtime");
        let good_cfg = good_home.join("config.yaml");
        assert!(validate_contained_paths(allowed, &good_home, &good_cfg).is_ok());

        // Sibling prefix bypass: OrbsiEvil starts with string ".../Orbsi", but NOT component-wise
        let sibling = Path::new("/Users/alice/Library/Application Support/OrbsiEvil/runtime");
        assert!(validate_contained_paths(allowed, sibling, &good_cfg).is_err());

        // Lexical parent traversal must always be rejected
        let traversal = allowed.join("runtime").join("..").join("..").join("etc");
        assert!(validate_contained_paths(allowed, &traversal, &good_cfg).is_err());
    }

    #[test]
    fn http_parser_enforces_bounds_and_blocks_browser_csrf_headers() {
        let ok_req = b"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 42\r\n\r\n";
        let head = parse_http_request_head(&mut Cursor::new(&ok_req[..])).unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.path, "/start");
        assert_eq!(head.content_length, 42);
        assert!(is_json_content_type(head.content_type.as_deref()));

        let csrf_origin = b"POST /stop HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n";
        assert!(matches!(
            parse_http_request_head(&mut Cursor::new(&csrf_origin[..])),
            Err(HttpParseError::Forbidden(_))
        ));

        let csrf_fetch = b"POST /stop HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\n\r\n";
        assert!(matches!(
            parse_http_request_head(&mut Cursor::new(&csrf_fetch[..])),
            Err(HttpParseError::Forbidden(_))
        ));

        let huge_body = b"POST /start HTTP/1.1\r\nContent-Length: 9999999\r\n\r\n";
        assert!(matches!(
            parse_http_request_head(&mut Cursor::new(&huge_body[..])),
            Err(HttpParseError::PayloadTooLarge(_))
        ));

        let long_line = vec![b'A'; MAX_REQ_LINE_BYTES + 10];
        assert!(matches!(
            parse_http_request_head(&mut Cursor::new(&long_line[..])),
            Err(HttpParseError::BadRequest(_))
        ));

        let mut many_headers = b"GET /ping HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many_headers.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
        }
        many_headers.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_http_request_head(&mut Cursor::new(&many_headers[..])),
            Err(HttpParseError::BadRequest(_))
        ));
    }

    #[test]
    fn macos_install_validation_and_plist_xml_escaping() {
        assert!(validate_macos_install_params(0, 20, Path::new("/Users/a")).is_err());
        assert!(validate_macos_install_params(501, 0, Path::new("/Users/a")).is_err());
        assert!(validate_macos_install_params(501, 20, Path::new("relative/dir")).is_err());
        assert!(validate_macos_install_params(501, 20, Path::new("/Users/a/../b")).is_err());
        assert!(validate_macos_install_params(501, 20, Path::new("/Users/a/Orbsi")).is_ok());

        let plist = render_launchd_plist(
            "dev.lingcore.orbsi.helper",
            Path::new("/Library/Application Support/Orbsi"),
            "/var/run/orbsi-helper.sock",
            Path::new("/Library/Application Support/Orbsi/orbsi-helper"),
            501,
            20,
            Path::new("/Users/a&b/<orbsi>"),
            Path::new("/Library/Application Support/Orbsi/mihomo"),
        );
        assert!(plist.contains("/Users/a&amp;b/&lt;orbsi&gt;"));
        assert!(!plist.contains("<orbsi>"));
    }

    #[test]
    fn client_slot_guard_caps_concurrency_and_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let g1 = ClientSlotGuard::try_acquire(&counter, 2).unwrap();
        let g2 = ClientSlotGuard::try_acquire(&counter, 2).unwrap();
        assert!(ClientSlotGuard::try_acquire(&counter, 2).is_none());
        drop(g1);
        let _g3 = ClientSlotGuard::try_acquire(&counter, 2).unwrap();
        drop(g2);
        assert_eq!(counter.load(Ordering::Acquire), 1);
    }
}
