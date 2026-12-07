use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};

/// SHA-256 digests (LF-normalized) of previous unmodified Orbsi built-in `global-rules.yaml`
/// templates, so `ensure_global_rules_file()` can seamlessly upgrade unmodified default files
/// while strictly preserving any user customization.
const PREVIOUS_DEFAULT_SHA256S: &[&str] = &[
    // v0.1.0 initial template (before broadcast/multicast LAN discovery direct rules)
    "9af0537d00bef3d85137c4683baa7ed3ffe3a4f480d7f2f9e7597869d8ebe797",
    // v0.2.0, before the removal of broad AI keyword matches.
    "c652678d9261ba4d1bad8fdfe00cc4e9c4d22115fd2f4f2dc0a04c4c77acc852",
];

/// Returns `true` if `existing` matches a previous unmodified built-in template (ignoring CRLF).
pub fn is_previous_unmodified_default(existing: &str) -> bool {
    let normalized = existing.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    PREVIOUS_DEFAULT_SHA256S.contains(&hex.as_str())
}

/// Orbsi built-in global routing rules template (materialized to `<data_dir>/global-rules.yaml`).
///
/// Users only need to import a subscription with proxy nodes — Orbsi automatically supplies:
/// - Local / LAN / private IP direct (protects local MCP servers & LAN devices)
/// - UDP/QUIC 443 rejection on Claude / Anthropic & anti-fraud domains (prevents QUIC IP leaks)
/// - Comprehensive Claude / Anthropic / MCP / KYC / Stripe / Statsig / Intercom / Datadog / OpenAI /
///   ChatGPT / Sora rules routed cleanly through the active node (`PROXY` -> primary group)
/// - Ad blocking (`ads` -> `REJECT`) placed AFTER Claude anti-fraud/telemetry domains
/// - Apple CN & iCloud direct
/// - Overseas traffic (`google`, `telegram`, `gfw`, `geolocation_not_cn`) -> `PROXY`
/// - Domestic CN direct & `MATCH,PROXY` fallback
///
/// Power users may freely edit `<data_dir>/global-rules.yaml` in any external text editor;
/// Orbsi reads it on every connection without shipping a bloated in-app rule editor.
pub const DEFAULT_GLOBAL_RULES_YAML: &str = r#"# ==============================================================================
# Orbsi 内置全局分流规则（global-rules.yaml）
#
# 说明：
# - 规则目标 `PROXY` 会在连接时自动映射到当前订阅的主节点组，`DIRECT` 为直连，`REJECT` 为拦截。
# - 命中 `PROXY` 的 UDP 流量在节点不支持 UDP 时会被拦截，避免回落到直连。
# - Orbsi 客户端本身不内置规则编辑器；如需自定义规则，可直接用记事本或代码编辑器修改本文件，
#   保存后重新连接（断开再点地球连接）即可生效。
# - 若不小心改坏，可在「设置 → 全局分流规则」中点击「恢复默认」。
# ==============================================================================

rule-providers:
  private_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.mrs
    interval: 86400
  anthropic:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.mrs
    interval: 86400
  openai:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.mrs
    interval: 86400
  icloud:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/icloud.mrs
    interval: 86400
  apple_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-cn.mrs
    interval: 86400
  google:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs
    interval: 86400
  telegram_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs
    interval: 86400
  telegram_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs
    interval: 86400
  gfw:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/gfw.mrs
    interval: 86400
  geolocation_not_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs
    interval: 86400
  cn_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs
    interval: 86400
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs
    interval: 86400

rules:
  # 1. 本机、局域网与广播/组播直连（保护本地 MCP Server、KDE Connect、LocalSend 等局域网设备发现）
  - RULE-SET,private_domain,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,240.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - IP-CIDR6,ff00::/8,DIRECT,no-resolve

  # 2. 禁止 Claude 及风控域名走 UDP/QUIC（强制走 TCP，杜绝 QUIC 漏 IP）
  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,anthropic)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,siftscience.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sift.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,withpersona.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,challenges.cloudflare.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,statsig.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,statsigapi.net)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,featuregates.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,beyondwickedmapping.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,assetsconfigcdn.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,intercom.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,datadoghq.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,segment.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sentry.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR,160.79.104.0/21,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR,153.61.224.0/22,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR6,2607:6bc0::/48,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT

  # 3. Claude / Anthropic / MCP 主站与生态 -> PROXY
  - DOMAIN-SUFFIX,anthropic.com,PROXY
  - DOMAIN-SUFFIX,anthropic.team,PROXY
  - DOMAIN-SUFFIX,anthropicusercontent.com,PROXY
  - DOMAIN-SUFFIX,anthropic.auth0.com,PROXY
  - DOMAIN-SUFFIX,anthropic.com.cdn.cloudflare.net,PROXY
  - DOMAIN-SUFFIX,anthropic-com.ghost.io,PROXY
  - DOMAIN,servd-anthropic-website.b-cdn.net,PROXY
  - DOMAIN-SUFFIX,ant.dev,PROXY
  - DOMAIN-SUFFIX,antspace.dev,PROXY
  - DOMAIN-SUFFIX,claude.ai,PROXY
  - DOMAIN-SUFFIX,claude.com,PROXY
  - DOMAIN-SUFFIX,claude.app,PROXY
  - DOMAIN-SUFFIX,claude.dev,PROXY
  - DOMAIN-SUFFIX,claude.new,PROXY
  - DOMAIN-SUFFIX,claude.site,PROXY
  - DOMAIN-SUFFIX,clau.de,PROXY
  - DOMAIN-SUFFIX,chatbotclaude.com,PROXY
  - DOMAIN-SUFFIX,claudeacademy.com,PROXY
  - DOMAIN-SUFFIX,claudeusercontent.com,PROXY
  - DOMAIN-SUFFIX,claudemcpclient.com,PROXY
  - DOMAIN-SUFFIX,claudemcpcontent.com,PROXY
  - DOMAIN-SUFFIX,claudepages.dev,PROXY
  - DOMAIN-SUFFIX,claudestudio.com,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.io,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.com,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.org,PROXY

  # 4. Claude 反欺诈 / KYC / 人机验证 / 支付风控 / 埋点（与主站同 IP，防止风控封号）
  - DOMAIN-SUFFIX,siftscience.com,PROXY
  - DOMAIN-SUFFIX,sift.com,PROXY
  - DOMAIN-SUFFIX,withpersona.com,PROXY
  - DOMAIN-SUFFIX,yoti.com,PROXY
  - DOMAIN-SUFFIX,hcaptcha.com,PROXY
  - DOMAIN,challenges.cloudflare.com,PROXY
  - DOMAIN-SUFFIX,stripe.com,PROXY
  - DOMAIN-SUFFIX,stripe.network,PROXY
  - DOMAIN-SUFFIX,assetsconfigcdn.org,PROXY
  - DOMAIN-SUFFIX,beyondwickedmapping.org,PROXY
  - DOMAIN-SUFFIX,prodregistryv2.org,PROXY
  - DOMAIN-SUFFIX,featuregates.org,PROXY
  - DOMAIN-SUFFIX,featureassets.org,PROXY
  - DOMAIN-SUFFIX,statsig.com,PROXY
  - DOMAIN-SUFFIX,statsigapi.net,PROXY
  - DOMAIN-SUFFIX,statsigcdn.com,PROXY
  - DOMAIN-SUFFIX,intercom.io,PROXY
  - DOMAIN-SUFFIX,intercomcdn.com,PROXY
  - DOMAIN-SUFFIX,intercom-chat.com,PROXY
  - DOMAIN-SUFFIX,intercom-sheets.com,PROXY
  - DOMAIN-SUFFIX,datadoghq.com,PROXY
  - DOMAIN-SUFFIX,datadoghq.eu,PROXY
  - DOMAIN-SUFFIX,browser-intake-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-datadoghq.eu,PROXY
  - DOMAIN-SUFFIX,browser-intake-ap1-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-ap2-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-us3-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-us5-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-ddog-gov.com,PROXY
  - DOMAIN-SUFFIX,segment.com,PROXY
  - DOMAIN-SUFFIX,segment.io,PROXY
  - DOMAIN-SUFFIX,sentry.io,PROXY
  - DOMAIN,api.honeycomb.io,PROXY
  - DOMAIN,cdn.growthbook.io,PROXY
  - DOMAIN,cdn.usefathom.com,PROXY

  # 5. ChatGPT / OpenAI / 语音 / 验证 -> PROXY
  - DOMAIN-SUFFIX,openai.com,PROXY
  - DOMAIN-SUFFIX,openai.org,PROXY
  - DOMAIN-SUFFIX,openaimerge.com,PROXY
  - DOMAIN-SUFFIX,openai.auth0.com,PROXY
  - DOMAIN-SUFFIX,chatgpt.com,PROXY
  - DOMAIN-SUFFIX,chat.com,PROXY
  - DOMAIN-SUFFIX,sora.com,PROXY
  - DOMAIN-SUFFIX,oaistatic.com,PROXY
  - DOMAIN-SUFFIX,oaistatsig.com,PROXY
  - DOMAIN-SUFFIX,oaiusercontent.com,PROXY
  - DOMAIN-SUFFIX,chatgpt.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,host.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,turn.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,openai.com.cdn.cloudflare.net,PROXY
  - DOMAIN-SUFFIX,openaiapi-site.azureedge.net,PROXY
  - DOMAIN-SUFFIX,openaiassets.blob.core.windows.net,PROXY
  - DOMAIN-SUFFIX,openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net,PROXY
  - DOMAIN-SUFFIX,openaicom.imgix.net,PROXY
  - DOMAIN-SUFFIX,openaicomproductionae4b.blob.core.windows.net,PROXY
  - DOMAIN-SUFFIX,production-openaicom-storage.azureedge.net,PROXY
  - DOMAIN-SUFFIX,arkoselabs.com,PROXY

  # 6. AI 正则 / 进程 / 官方 IPv4 & IPv6 / 规则集兜底
  - 'DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\.webpubsub\.azure\.com$,PROXY'
  - PROCESS-NAME,ChatGPT,PROXY
  - PROCESS-NAME,ChatGPT.exe,PROXY
  - PROCESS-NAME,Claude,PROXY
  - PROCESS-NAME,Claude.exe,PROXY
  - IP-CIDR,24.199.123.28/32,PROXY,no-resolve
  - IP-CIDR,64.23.132.171/32,PROXY,no-resolve
  - IP-CIDR,199.47.142.0/23,PROXY,no-resolve
  - IP-CIDR,160.79.104.0/21,PROXY,no-resolve
  - IP-CIDR,153.61.224.0/22,PROXY,no-resolve
  - IP-CIDR6,2607:6bc0::/48,PROXY,no-resolve
  - RULE-SET,openai,PROXY
  - RULE-SET,anthropic,PROXY

  # 7. 去广告（放在 Claude 风控域名之后，不误伤）
  - RULE-SET,ads,REJECT

  # 8. 苹果国内服务与 iCloud 直连
  - RULE-SET,icloud,DIRECT
  - RULE-SET,apple_cn,DIRECT

  # 9. 日常海外流量 -> PROXY
  - RULE-SET,google,PROXY
  - RULE-SET,telegram_domain,PROXY
  - RULE-SET,telegram_ip,PROXY,no-resolve
  - RULE-SET,gfw,PROXY
  - RULE-SET,geolocation_not_cn,PROXY

  # 10. 国内直连与兜底
  - DOMAIN-SUFFIX,cn,DIRECT
  - RULE-SET,cn_domain,DIRECT
  - RULE-SET,cn_ip,DIRECT
  - MATCH,PROXY
"#;

/// Applies a global rules YAML document (`rule-providers` + `rules`) onto a Mihomo runtime config
/// mapping, rewriting rule target `PROXY` to `primary_group`.
pub fn apply_global_rules_to_mapping(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
) -> Result<(), String> {
    let trimmed = global_rules_yaml.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("全局规则文件 global-rules.yaml 为空，请检查或在设置中恢复默认".to_string());
    }
    let root: Value = serde_yaml_ng::from_str(trimmed)
        .map_err(|e| format!("全局规则文件 global-rules.yaml 语法错误: {e}"))?;
    let Value::Mapping(rules_doc) = root else {
        return Err("全局规则文件 global-rules.yaml 根节点必须是 YAML 映射".to_string());
    };

    let raw_rules = rules_doc
        .get(Value::String("rules".into()))
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| {
            "全局规则文件 global-rules.yaml 缺少有效的 rules 列表，请检查或在设置中恢复默认"
                .to_string()
        })?;
    if raw_rules.is_empty() {
        return Err(
            "全局规则文件 global-rules.yaml 的 rules 列表为空，请检查或在设置中恢复默认"
                .to_string(),
        );
    }

    let rewritten_rules = compile_rules(raw_rules, primary_group)?;

    // Mihomo validates every sub-rule, including ones no longer reachable from rules.
    // Keep only the sub-rules belonging to the replacement document.
    let sub_key = Value::String("sub-rules".into());
    if let Some(sub) = rules_doc.get(&sub_key) {
        let mut compiled = Mapping::new();
        let groups = sub
            .as_mapping()
            .ok_or("全局规则文件 global-rules.yaml 的 sub-rules 必须是 YAML 映射")?;
        for (key, rules) in groups {
            let seq = rules
                .as_sequence()
                .ok_or("全局规则文件 global-rules.yaml 的子规则必须是列表")?;
            compiled.insert(key.clone(), Value::Sequence(compile_rules(seq, primary_group)?));
        }
        map.insert(sub_key, Value::Mapping(compiled));
    } else {
        map.remove(sub_key);
    }

    let rp_key = Value::String("rule-providers".into());
    if let Some(rp_val) = rules_doc.get(&rp_key) {
        if rp_val.is_mapping() {
            map.insert(rp_key, rp_val.clone());
        } else {
            return Err("全局规则文件 global-rules.yaml 的 rule-providers 必须是 YAML 映射".to_string());
        }
    } else {
        map.remove(&rp_key);
    }

    map.insert(Value::String("rules".into()), Value::Sequence(rewritten_rules));
    Ok(())
}

fn compile_rules(rules: &[Value], primary_group: &str) -> Result<Vec<Value>, String> {
    let mut compiled = Vec::with_capacity(rules.len() * 2);
    for (idx, item) in rules.iter().enumerate() {
        let rule = item.as_str().ok_or_else(|| {
            format!("全局规则文件 global-rules.yaml 第 {} 条规则不是有效字符串", idx + 1)
        })?;
        let Some((prefix, flags)) = proxy_action(rule) else {
            compiled.push(Value::String(rule.trim().to_owned()));
            continue;
        };
        compiled.push(Value::String(format!("{prefix},{primary_group}{flags}")));
        // Mihomo skips a matched adapter without UDP support and ultimately defaults to
        // DIRECT. Guard the same predicate before any subsequent CN/IP direct rule.
        // This also works across live node switches, even if the group is named PROXY.
        compiled.push(Value::String(format!("{prefix},REJECT{flags}")));
    }
    Ok(compiled)
}

/// Split from the right so nested logic and regex commas stay intact. A SUB-RULE
/// target names another rule list, not a proxy. Keep no-resolve on both decisions.
fn proxy_action(rule: &str) -> Option<(&str, &str)> {
    let rule = rule.trim();
    let (kind, _) = rule.split_once(',')?;
    if kind.trim().eq_ignore_ascii_case("SUB-RULE") {
        return None;
    }
    let (head, tail) = rule.rsplit_once(',')?;
    let (body, flags) = if tail.trim().eq_ignore_ascii_case("no-resolve") {
        (head, &rule[head.len()..])
    } else {
        (rule, "")
    };
    let (prefix, action) = body.rsplit_once(',')?;
    (action.trim() == "PROXY").then_some((prefix, flags))
}

pub fn rewrite_rule_target(rule: &str, primary_group: &str) -> String {
    match proxy_action(rule) {
        Some((prefix, flags)) => format!("{prefix},{primary_group}{flags}"),
        None => rule.trim().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_proxy_target_across_all_mihomo_rule_forms() {
        assert_eq!(rewrite_rule_target("MATCH,PROXY", "节点选择"), "MATCH,节点选择");
        assert_eq!(
            rewrite_rule_target("DOMAIN-SUFFIX,claude.ai,PROXY", "节点选择"),
            "DOMAIN-SUFFIX,claude.ai,节点选择"
        );
        assert_eq!(
            rewrite_rule_target("IP-CIDR,160.79.104.0/21,PROXY,no-resolve", "节点选择"),
            "IP-CIDR,160.79.104.0/21,节点选择,no-resolve"
        );
        assert_eq!(
            rewrite_rule_target("RULE-SET,telegram_ip,PROXY,no-resolve", "Orbsi"),
            "RULE-SET,telegram_ip,Orbsi,no-resolve"
        );
        assert_eq!(
            rewrite_rule_target(
                "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT",
                "节点选择"
            ),
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT"
        );
        assert_eq!(
            rewrite_rule_target("RULE-SET,cn_domain,DIRECT", "节点选择"),
            "RULE-SET,cn_domain,DIRECT"
        );
        assert_eq!(
            rewrite_rule_target(
                "DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\\.webpubsub\\.azure\\.com$,PROXY",
                "节点选择"
            ),
            "DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\\.webpubsub\\.azure\\.com$,节点选择"
        );
    }

    #[test]
    fn default_global_rules_yaml_parses_and_rewrites_cleanly() {
        let mut map = Mapping::new();
        apply_global_rules_to_mapping(&mut map, DEFAULT_GLOBAL_RULES_YAML, "节点选择")
            .expect("default global rules should parse cleanly");

        let rules = map
            .get(Value::String("rules".into()))
            .and_then(|v| v.as_sequence())
            .expect("rules sequence");
        assert!(rules.len() > 100);
        assert!(rules.iter().any(|v| v.as_str() == Some("DOMAIN-SUFFIX,claude.ai,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("IP-CIDR,160.79.104.0/21,节点选择,no-resolve")));
        assert!(rules.iter().any(|v| v.as_str() == Some("MATCH,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,ads,REJECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,cn_domain,DIRECT")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,240.0.0.0/4,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR6,ff00::/8,DIRECT,no-resolve")));
        assert!(!is_previous_unmodified_default(DEFAULT_GLOBAL_RULES_YAML));
        assert!(!is_previous_unmodified_default("rules:\n  - MATCH,PROXY\n"));

        let providers = map
            .get(Value::String("rule-providers".into()))
            .and_then(|v| v.as_mapping())
            .expect("rule-providers mapping");
        assert!(providers.contains_key(Value::String("anthropic".into())));
        assert!(providers.contains_key(Value::String("cn_domain".into())));
    }

    #[test]
    fn protects_each_proxy_route_before_a_later_direct_rule() {
        let mut map = Mapping::new();
        apply_global_rules_to_mapping(&mut map, DEFAULT_GLOBAL_RULES_YAML, "PROXY").unwrap();
        let compiled = map["rules"].as_sequence().unwrap();
        let mut protected = 0;
        for (i, rule) in compiled.iter().enumerate() {
            let rule = rule.as_str().unwrap();
            assert!(!rule.starts_with("DOMAIN-KEYWORD,"));
            if rule.ends_with(",PROXY") || rule.ends_with(",PROXY,no-resolve") {
                assert_eq!(
                    compiled[i + 1].as_str().unwrap(),
                    rule.replace(",PROXY", ",REJECT")
                );
                protected += 1;
            }
        }
        assert!(protected > 80);
        assert_eq!(compiled.last().unwrap().as_str(), Some("MATCH,REJECT"));
    }

    #[test]
    fn replaces_only_the_routing_document_and_preserves_custom_sub_rules() {
        let mut map: Mapping = serde_yaml_ng::from_str(
            "sub-rules: {old: ['RULE-SET,obsolete,DIRECT']}\nrule-providers: {obsolete: {}}",
        )
        .unwrap();
        let yaml = r#"
rules: ['SUB-RULE,(NETWORK,UDP),PROXY', 'MATCH,DIRECT']
sub-rules:
  PROXY: ['AND,((NETWORK,UDP),(DST-PORT,443)),PROXY', 'MATCH,Other']
"#;
        apply_global_rules_to_mapping(&mut map, yaml, "Primary").unwrap();
        assert!(!map.contains_key("rule-providers"));
        assert!(map["sub-rules"].get("old").is_none());
        assert_eq!(map["rules"][0], "SUB-RULE,(NETWORK,UDP),PROXY");
        assert_eq!(map["rules"][1], "MATCH,DIRECT");
        let sub = &map["sub-rules"]["PROXY"];
        assert_eq!(sub[0], "AND,((NETWORK,UDP),(DST-PORT,443)),Primary");
        assert_eq!(sub[1], "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
        assert_eq!(sub[2], "MATCH,Other");
    }

    #[test]
    fn invalid_global_rules_yaml_returns_clear_error() {
        let mut map = Mapping::new();
        let err = apply_global_rules_to_mapping(&mut map, "rules: [", "Orbsi")
            .expect_err("broken yaml must error");
        assert!(err.contains("global-rules.yaml"));
    }
}
