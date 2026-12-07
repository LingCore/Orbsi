use orbsi_core::config::{AppPaths, NodeItem, ProfileMeta, ProfileSource, StagedProfileYaml, new_profile_id, now_epoch_secs};
use orbsi_core::parser::{is_info_placeholder_node, parse_subscription_content, pick_default_node, subscription_nodes};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct LoadedProfile {
    pub raw: Arc<String>,
    pub nodes: Arc<Vec<NodeItem>>,
    pub selected: Option<String>,
}

impl LoadedProfile {
    pub fn read(paths: &AppPaths, id: &str) -> Result<Self, String> {
        Self::restore(paths, id, None)
    }

    pub fn restore(paths: &AppPaths, id: &str, saved: Option<String>) -> Result<Self, String> {
        let raw = paths.load_profile_yaml(id)?;
        let nodes = subscription_nodes(&raw).map_err(|e| format!("配置解析失败: {e}"))?;
        let selected = saved.filter(|name| !is_info_placeholder_node(name)
            && nodes.iter().any(|n| n.name == *name)).or_else(|| pick_default_node(&nodes));
        Ok(Self { raw: Arc::new(raw), nodes: Arc::new(nodes), selected })
    }
}

#[derive(Debug, Clone)]
pub struct PreparedImport {
    pub meta: ProfileMeta,
    pub profile: LoadedProfile,
    pub staged: Arc<StagedProfileYaml>,
    pub refresh: bool,
}

pub enum ImportInput { Text(String), File(std::path::PathBuf) }

pub fn prepare(paths: AppPaths, input: ImportInput, previous: Option<String>, id: Option<String>,
    title: Option<String>, source: ProfileSource) -> Result<PreparedImport, String> {
    let raw = match input {
        ImportInput::Text(raw) => raw,
        ImportInput::File(path) => std::fs::read_to_string(path).map_err(|e| format!("读取本地文件失败: {e}"))?,
    };
    let parsed = parse_subscription_content(&raw)?;
    let name = title.unwrap_or_else(|| match parsed.nodes.as_slice() {
        [node] => node.name.clone(),
        _ => "粘贴节点组".into(),
    });
    let selected = previous.filter(|n| !is_info_placeholder_node(n) && parsed.nodes.iter().any(|item| &item.name == n))
        .or_else(|| pick_default_node(&parsed.nodes));
    let refresh = id.is_some();
    let meta = ProfileMeta { id: id.unwrap_or_else(new_profile_id), name, source, node_count: parsed.nodes.len(),
        primary_group: parsed.primary_group, updated_at_secs: now_epoch_secs() };
    let staged = Arc::new(paths.stage_profile_yaml(&meta.id, &parsed.normalized_yaml)?);
    Ok(PreparedImport { meta, staged, refresh, profile: LoadedProfile {
        raw: Arc::new(parsed.normalized_yaml), nodes: Arc::new(parsed.nodes), selected,
    } })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sandbox(AppPaths);
    impl Sandbox {
        fn new() -> Self {
            Self(AppPaths::from_root(std::env::temp_dir().join(new_profile_id())).unwrap())
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0.root); }
    }

    #[test]
    fn incomplete_refresh_never_replaces_saved_profile() {
        let sandbox = Sandbox::new();
        let paths = sandbox.0.clone();
        let old = "proxies:\n  - {name: original, type: socks5, server: 127.0.0.1, port: 8080}\n";
        paths.save_profile_yaml("fixture", old).unwrap();
        let source = ProfileSource::LocalFile { original_path: "sandbox.yaml".into() };
        let prep = |raw: &str| prepare(paths.clone(), ImportInput::Text(raw.into()), None,
            Some("fixture".into()), None, source.clone());
        assert!(prep("proxies: []").is_err());
        let replacement = old.replace("original", "replacement");
        let prepared = prep(&replacement).unwrap();
        assert_eq!(prepared.meta.name, "replacement");
        assert_eq!(paths.load_profile_yaml("fixture").unwrap(), old);
        drop(prepared);
        assert_eq!(std::fs::read_dir(&paths.profiles_dir).unwrap().count(), 1);
        let imported = prep(&replacement).unwrap();
        imported.staged.publish().unwrap();
        let loaded = LoadedProfile::read(&paths, "fixture").unwrap();
        assert_eq!(loaded.selected.as_deref(), Some("replacement"));
        assert_eq!(loaded.raw, imported.profile.raw);
    }

    #[test]
    fn importing_file_preserves_existing_selected_node_and_title() {
        let sandbox = Sandbox::new();
        let paths = sandbox.0.clone();
        let path = paths.root.join("input.yaml");
        std::fs::write(&path, "proxies:\n  - {name: first, type: socks5, server: 127.0.0.1, port: 8080}\n  - {name: second, type: socks5, server: 127.0.0.1, port: 8081}\n").unwrap();
        let imported = prepare(paths, ImportInput::File(path), Some("second".into()), None, Some("local file".into()),
            ProfileSource::LocalFile { original_path: "input.yaml".into() }).unwrap();
        assert_eq!(imported.meta.node_count, 2);
        assert_eq!(imported.meta.name, "local file");
        assert_eq!(imported.profile.selected.as_deref(), Some("second"));
        imported.staged.publish().unwrap();
        for (saved, expected) in [("second", "second"), ("removed", "first")] {
            let restored = LoadedProfile::restore(&sandbox.0, &imported.meta.id, Some(saved.into())).unwrap();
            assert_eq!(restored.selected.as_deref(), Some(expected));
        }
        assert!(!imported.refresh);
    }
}
