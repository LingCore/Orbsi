pub fn format_delay(ms: Option<u32>, error: Option<orbsi_core::config::DelayError>) -> String {
    match (ms, error) {
        (Some(ms), _) => format!("{ms}ms"),
        (None, Some(reason)) => reason.label_zh().into(),
        (None, None) => "—".into(),
    }
}

pub fn infer_name_from_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    "远程订阅".to_string()
}

pub fn format_speed(bps: u64) -> String {
    let (num, unit) = format_speed_parts(bps);
    format!("{num} {unit}")
}

/// Splits throughput into a compact figure (`<= 4` chars, e.g. `"0"`, `"17"`, `"12.4"`, `"512"`)
/// and unit (`"B/s"`, `"KB/s"`, `"MB/s"`, `"GB/s"`) for two-tone typography in the compact mini bar.
pub fn format_speed_parts(bps: u64) -> (String, &'static str) {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bps < KB {
        (bps.to_string(), "B/s")
    } else if bps < 100 * KB {
        let kb = bps as f64 / KB as f64;
        if kb < 10.0 {
            (format!("{kb:.1}"), "KB/s")
        } else {
            (format!("{}", kb.round() as u64), "KB/s")
        }
    } else if bps < MB {
        (format!("{}", bps / KB), "KB/s")
    } else if bps < 100 * MB {
        (format!("{:.1}", bps as f64 / MB as f64), "MB/s")
    } else if bps < GB {
        (format!("{}", bps / MB), "MB/s")
    } else {
        (format!("{:.1}", bps as f64 / GB as f64), "GB/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Visual-width truncation calibrated for proportional `Microsoft YaHei UI` (in tenths of a
/// lowercase ASCII width so wide uppercase letters like `W`/`M`/`S` never overflow narrow slots).
/// `max_units` keeps the familiar half-CJK scale (e.g. `20` ≈ 10 CJK, ~15 uppercase, ~20 lowercase).
pub fn truncate_visual(s: &str, max_units: usize) -> String {
    let limit = max_units * 10;
    let total: usize = s.chars().map(char_visual_tenths).sum();
    if total <= limit {
        return s.to_string();
    }
    let budget = limit.saturating_sub(14);
    let mut used = 0usize;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let w = char_visual_tenths(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn char_visual_tenths(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_ascii_uppercase() {
        13
    } else if matches!(ch, ' ' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | 'i' | 'l' | 'I' | '·' | '•')
    {
        6
    } else if ch.is_ascii() || matches!(ch, '—' | '–' | '…') {
        10
    } else if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
    {
        20
    } else {
        10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_labels_keep_untested_failed_and_timed_out_distinct() {
        use orbsi_core::config::DelayError;
        assert_eq!(format_delay(None, None), "—");
        assert_eq!(format_delay(None, Some(DelayError::Failed)), "失败");
        assert_eq!(format_delay(None, Some(DelayError::TimedOut)), "超时");
        assert_eq!(format_delay(Some(42), None), "42ms");
    }

    #[test]
    fn truncate_visual_respects_cjk_and_ascii_widths() {
        assert_eq!(truncate_visual("Singapore 01", 22), "Singapore 01");
        assert_eq!(truncate_visual("US · Silicon Valley 01", 22), "US · Silicon Valley 01");
        assert_eq!(truncate_visual("日本 · 东京高速节点 01", 22), "日本 · 东京高速节点 01");
        let upper = truncate_visual("US-SILICON-VALLEY-PREMIUM-GIA-02", 20);
        assert!(upper.ends_with('…'));
        assert!(upper.chars().map(char_visual_tenths).sum::<usize>() <= 200);
        let clipped = truncate_visual("超长中文节点名称测试一下会不会越界", 16);
        assert!(clipped.ends_with('…'));
        assert!(clipped.chars().map(char_visual_tenths).sum::<usize>() <= 160);
    }
}
