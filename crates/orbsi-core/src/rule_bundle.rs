use crate::global_rules::DEFAULT_GLOBAL_RULES_YAML;
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;

const FILE: &str = "BundleMRS.7z";
const ARCHIVE: &[u8] = include_bytes!("../rules/BundleMRS.7z");
const SOURCE: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/";

fn bundled_urls() -> &'static HashSet<&'static str> {
    static URLS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    URLS.get_or_init(|| {
        DEFAULT_GLOBAL_RULES_YAML
            .lines()
            .filter_map(|l| l.trim().strip_prefix("url: "))
            .collect()
    })
}

/// Match the upstream URL, not the provider's editable name. Never supply Orbsi data
/// for another source, or override an explicitly configured fallback.
pub(crate) fn attach(map: &mut Mapping) -> bool {
    let Some(Value::Mapping(providers)) = map.get_mut("rule-providers") else {
        return false;
    };
    let known = bundled_urls();
    let mut attached = false;
    for provider in providers.values_mut() {
        let Some(p) = provider.as_mapping_mut() else {
            continue;
        };
        if p.get("type").and_then(Value::as_str) != Some("http")
            || p.get("format").and_then(Value::as_str) != Some("mrs")
            || p.contains_key("path-in-bundle")
            || p.contains_key("payload")
        {
            continue;
        }
        let Some(url) = p.get("url").and_then(Value::as_str) else {
            continue;
        };
        let Some(path) = url.strip_prefix(SOURCE) else {
            continue;
        };
        let behavior = if path.starts_with("geoip/") {
            "ipcidr"
        } else {
            "domain"
        };
        if p.get("behavior").and_then(Value::as_str) == Some(behavior) && known.contains(url) {
            p.insert("path-in-bundle".into(), path.to_owned().into());
            attached = true;
        }
    }
    attached
}

/// The core reads a valid per-provider cache first, then the archive, and refreshes
/// stale entries asynchronously. Only publish a complete archive in the actual -d home.
pub(crate) fn install(home: &Path) -> io::Result<()> {
    let path = home.join(FILE);
    if let Ok(meta) = path.symlink_metadata()
        && meta.is_file()
        && meta.len() == ARCHIVE.len() as u64
        && std::fs::read(&path)?.as_slice() == ARCHIVE
    {
        return Ok(());
    }
    let mut tmp = tempfile::NamedTempFile::new_in(home)?;
    tmp.write_all(ARCHIVE)?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mirrors_known_sources_without_explicit_fallbacks() {
        let mut map: Mapping = serde_yaml_ng::from_str(DEFAULT_GLOBAL_RULES_YAML).unwrap();
        let p = &mut map["rule-providers"];
        p["ads"]["url"] = "https://example.org/ads.mrs".into();
        p["google"]["path-in-bundle"] = "custom.mrs".into();
        p["private_domain"]["payload"] = Value::Sequence(vec!["+.lan".into()]);
        p["cn_ip"]["behavior"] = "domain".into();
        assert!(attach(&mut map));
        let p = &map["rule-providers"];
        for key in ["ads", "private_domain", "cn_ip"] {
            assert!(p[key].get("path-in-bundle").is_none());
        }
        assert_eq!(p["google"]["path-in-bundle"], "custom.mrs");
        assert_eq!(p["telegram_ip"]["path-in-bundle"], "geoip/telegram.mrs");
        assert_eq!(
            p["telegram_domain"]["path-in-bundle"],
            "geosite/telegram.mrs"
        );
    }

    #[test]
    fn repairs_its_archive_without_overwriting_live_cache() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(FILE);
        let cache = home.path().join("ruleset/ads.mrs");
        std::fs::create_dir(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"newer").unwrap();
        std::fs::write(&path, vec![0; ARCHIVE.len()]).unwrap();
        install(home.path()).unwrap();
        install(home.path()).unwrap();
        assert_eq!(std::fs::read(path).unwrap().as_slice(), ARCHIVE);
        assert_eq!(std::fs::read(cache).unwrap(), b"newer");
    }

    #[test]
    fn embedded_archive_contains_every_default_global_rule_provider() {
        assert!(ARCHIVE.starts_with(b"7z\xbc\xaf\x27\x1c"), "invalid 7z header");
        let urls = bundled_urls();
        assert!(
            urls.len() >= 16,
            "expected at least 16 MetaCubeX MRS providers in DEFAULT_GLOBAL_RULES_YAML, got {}",
            urls.len()
        );
        for url in urls {
            let rel = url
                .strip_prefix(SOURCE)
                .unwrap_or_else(|| panic!("unexpected rule provider URL outside MetaCubeX SOURCE: {url}"));
            // 7z stores filenames as UTF-16LE NUL-terminated entries inside its header.
            let needle: Vec<u8> = rel
                .encode_utf16()
                .chain(std::iter::once(0u16))
                .flat_map(u16::to_le_bytes)
                .collect();
            assert!(
                ARCHIVE.windows(needle.len()).any(|w| w == needle.as_slice()),
                "BundleMRS.7z is missing embedded provider `{rel}` — run scripts/update-rule-bundle.py"
            );
        }
    }
}
