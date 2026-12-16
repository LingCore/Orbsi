use serde_yaml_ng::{Mapping, Value};
use std::sync::OnceLock;

use crate::config::UserRule;
use crate::core_binary::sha256_hex;

/// The shared widget endpoint stays on one stable outlet across browser tabs.
pub(crate) const CHALLENGE_HOST: &str = "challenges.cloudflare.com";

/// SHA-256 digests (LF-normalized) of previous unmodified Orbsi built-in `global-rules.yaml`
/// templates, so `ensure_global_rules_file()` can seamlessly upgrade unmodified default files
/// while strictly preserving any user customization.
const PREVIOUS_DEFAULT_SHA256S: &[&str] = &[
    // v0.1.0 initial template (before broadcast/multicast LAN discovery direct rules)
    "9af0537d00bef3d85137c4683baa7ed3ffe3a4f480d7f2f9e7597869d8ebe797",
    // v0.2.0, before the removal of broad AI keyword matches.
    "c652678d9261ba4d1bad8fdfe00cc4e9c4d22115fd2f4f2dc0a04c4c77acc852",
    // v0.2.4, before macOS Claude Helper / Claude Code CLI & Auth0/Stripe/WorkOS QUIC hardening.
    "5a3faf57558cad11bc437f606380626508cb03ff9737b9813ca0799e44278297",
    // v0.2.5-dev, before dedicated AI outlet (`AI` target) split from daily `PROXY`.
    "1988d3649c23ea34e9aed7f45999c41d1cb7ae48212da42ea3820fa46992c986",
    // v0.2.5–v0.2.6, before `no-resolve` on `RULE-SET,cn_ip,DIRECT`.
    "f5f963cec8dc8ec53408a31cbd7059f4b4a3c719268cb7723f1623940f707616",
    // v0.2.7–v0.2.9, before OpenAI/ChatGPT/Codex QUIC & Cloudflare NEL AI-outlet hardening.
    "334ef58e5ed98dbe5dc9ce15f1970c3bc50aca31b44e1b6c6340e6d23ddc889f",
];

/// Returns `true` if `existing` matches a previous unmodified built-in template (ignoring CRLF).
pub fn is_previous_unmodified_default(existing: &str) -> bool {
    let normalized = existing.replace("\r\n", "\n");
    let hex = sha256_hex(normalized.as_bytes());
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
# - 规则目标 `PROXY` 会在连接时自动映射到日常主节点组，`AI` 映射到「AI 专用出口」（未单独指定时自动
#   跟随 `PROXY` 主节点组），`DIRECT` 为直连，`REJECT` 为拦截。
# - 命中 `PROXY` 或 `AI` 的 UDP 流量在节点不支持 UDP 时会被拦截，避免回落到直连。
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

  # 2. 禁止 Claude / OpenAI / ChatGPT 及风控/认证/支付域名走 UDP/QUIC（强制走 TCP，杜绝 QUIC 漏 IP 或出口漂移）
  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,anthropic)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.app)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.dev)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claudeusercontent.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,siftscience.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sift.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,withpersona.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,challenges.cloudflare.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,a.nel.cloudflare.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.site)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt-team.site)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,openai.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaistatic.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaiusercontent.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,hcaptcha.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,arkoselabs.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,auth0.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,workos.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.network)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripecdn.com)),REJECT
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
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude Helper)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,claude)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,claude.exe)),REJECT

  # 3. Claude / Anthropic / Claude Code / MCP 主站与生态 -> AI（未设专线时自动走 PROXY）
  - DOMAIN-SUFFIX,anthropic.com,AI
  - DOMAIN-SUFFIX,anthropic.ai,AI
  - DOMAIN-SUFFIX,anthropic.team,AI
  - DOMAIN-SUFFIX,anthropicusercontent.com,AI
  - DOMAIN-SUFFIX,anthropic.auth0.com,AI
  - DOMAIN-SUFFIX,anthropic.com.cdn.cloudflare.net,AI
  - DOMAIN-SUFFIX,anthropic-com.ghost.io,AI
  - DOMAIN,servd-anthropic-website.b-cdn.net,AI
  - DOMAIN-SUFFIX,ant.dev,AI
  - DOMAIN-SUFFIX,antspace.dev,AI
  - DOMAIN-SUFFIX,claude.ai,AI
  - DOMAIN-SUFFIX,claude.com,AI
  - DOMAIN-SUFFIX,claude.app,AI
  - DOMAIN-SUFFIX,claude.dev,AI
  - DOMAIN-SUFFIX,claude.gg,AI
  - DOMAIN-SUFFIX,claude.new,AI
  - DOMAIN-SUFFIX,claude.site,AI
  - DOMAIN-SUFFIX,clau.de,AI
  - DOMAIN-SUFFIX,chatbotclaude.com,AI
  - DOMAIN-SUFFIX,claudeacademy.com,AI
  - DOMAIN-SUFFIX,claudeusercontent.com,AI
  - DOMAIN-SUFFIX,claudemcpclient.com,AI
  - DOMAIN-SUFFIX,claudemcpcontent.com,AI
  - DOMAIN-SUFFIX,claudepages.dev,AI
  - DOMAIN-SUFFIX,claudestudio.com,AI
  - DOMAIN-SUFFIX,modelcontextprotocol.io,AI
  - DOMAIN-SUFFIX,modelcontextprotocol.com,AI
  - DOMAIN-SUFFIX,modelcontextprotocol.org,AI

  # 4. Claude 反欺诈 / KYC / 人机验证 / 登录认证 / 支付风控 / 埋点（与主站同 IP，防止风控封号）
  - DOMAIN-SUFFIX,siftscience.com,AI
  - DOMAIN-SUFFIX,sift.com,AI
  - DOMAIN-SUFFIX,withpersona.com,AI
  - DOMAIN-SUFFIX,yoti.com,AI
  - DOMAIN-SUFFIX,hcaptcha.com,AI
  - DOMAIN-SUFFIX,recaptcha.net,AI
  - DOMAIN,challenges.cloudflare.com,AI
  - DOMAIN,a.nel.cloudflare.com,AI
  - DOMAIN-SUFFIX,auth0.com,AI
  - DOMAIN-SUFFIX,workos.com,AI
  - DOMAIN-SUFFIX,stripe.com,AI
  - DOMAIN-SUFFIX,stripe.network,AI
  - DOMAIN-SUFFIX,stripecdn.com,AI
  - DOMAIN-SUFFIX,assetsconfigcdn.org,AI
  - DOMAIN-SUFFIX,beyondwickedmapping.org,AI
  - DOMAIN-SUFFIX,prodregistryv2.org,AI
  - DOMAIN-SUFFIX,featuregates.org,AI
  - DOMAIN-SUFFIX,featureassets.org,AI
  - DOMAIN-SUFFIX,statsig.com,AI
  - DOMAIN-SUFFIX,statsigapi.net,AI
  - DOMAIN-SUFFIX,statsigcdn.com,AI
  - DOMAIN-SUFFIX,launchdarkly.com,AI
  - DOMAIN-SUFFIX,intercom.io,AI
  - DOMAIN-SUFFIX,intercomcdn.com,AI
  - DOMAIN-SUFFIX,intercom-chat.com,AI
  - DOMAIN-SUFFIX,intercom-sheets.com,AI
  - DOMAIN-SUFFIX,datadoghq.com,AI
  - DOMAIN-SUFFIX,datadoghq.eu,AI
  - DOMAIN-SUFFIX,browser-intake-datadoghq.com,AI
  - DOMAIN-SUFFIX,browser-intake-datadoghq.eu,AI
  - DOMAIN-SUFFIX,browser-intake-ap1-datadoghq.com,AI
  - DOMAIN-SUFFIX,browser-intake-ap2-datadoghq.com,AI
  - DOMAIN-SUFFIX,browser-intake-us3-datadoghq.com,AI
  - DOMAIN-SUFFIX,browser-intake-us5-datadoghq.com,AI
  - DOMAIN-SUFFIX,browser-intake-ddog-gov.com,AI
  - DOMAIN-SUFFIX,segment.com,AI
  - DOMAIN-SUFFIX,segment.io,AI
  - DOMAIN-SUFFIX,sentry.io,AI
  - DOMAIN,api.honeycomb.io,AI
  - DOMAIN,cdn.growthbook.io,AI
  - DOMAIN,cdn.usefathom.com,AI

  # 5. ChatGPT / OpenAI / Gemini / 主流 AI 服务 -> AI
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,openai.org,AI
  - DOMAIN-SUFFIX,openaimerge.com,AI
  - DOMAIN-SUFFIX,openai.auth0.com,AI
  - DOMAIN-SUFFIX,chatgpt.com,AI
  - DOMAIN-SUFFIX,chatgpt.site,AI
  - DOMAIN-SUFFIX,chatgpt-team.site,AI
  - DOMAIN-SUFFIX,chat.com,AI
  - DOMAIN-SUFFIX,sora.com,AI
  - DOMAIN-SUFFIX,oaistatic.com,AI
  - DOMAIN-SUFFIX,oaistatsig.com,AI
  - DOMAIN-SUFFIX,oaiusercontent.com,AI
  - DOMAIN-SUFFIX,chatgpt.livekit.cloud,AI
  - DOMAIN-SUFFIX,host.livekit.cloud,AI
  - DOMAIN-SUFFIX,turn.livekit.cloud,AI
  - DOMAIN-SUFFIX,openai.com.cdn.cloudflare.net,AI
  - DOMAIN-SUFFIX,openaiapi-site.azureedge.net,AI
  - DOMAIN-SUFFIX,openaiassets.blob.core.windows.net,AI
  - DOMAIN-SUFFIX,openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net,AI
  - DOMAIN-SUFFIX,openaicom.imgix.net,AI
  - DOMAIN-SUFFIX,openaicomproductionae4b.blob.core.windows.net,AI
  - DOMAIN-SUFFIX,production-openaicom-storage.azureedge.net,AI
  - DOMAIN-SUFFIX,arkoselabs.com,AI
  - DOMAIN-SUFFIX,gemini.google.com,AI
  - DOMAIN-SUFFIX,aistudio.google.com,AI
  - DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI
  - DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,notebooklm.google.com,AI
  - DOMAIN-SUFFIX,deepmind.google,AI
  - DOMAIN-SUFFIX,cursor.sh,AI
  - DOMAIN-SUFFIX,cursor.com,AI
  - DOMAIN-SUFFIX,perplexity.ai,AI
  - DOMAIN-SUFFIX,grok.com,AI
  - DOMAIN-SUFFIX,x.ai,AI

  # 6. AI 正则 / 进程 / 官方 IPv4 & IPv6 / 规则集兜底 -> AI
  - 'DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\.webpubsub\.azure\.com$,AI'
  - PROCESS-NAME,ChatGPT,AI
  - PROCESS-NAME,ChatGPT Helper,AI
  - PROCESS-NAME,ChatGPT.exe,AI
  - PROCESS-NAME,codex,AI
  - PROCESS-NAME,codex.exe,AI
  - PROCESS-NAME,Claude,AI
  - PROCESS-NAME,Claude Helper,AI
  - PROCESS-NAME,Claude.exe,AI
  - PROCESS-NAME,claude,AI
  - PROCESS-NAME,claude.exe,AI
  - IP-CIDR,24.199.123.28/32,AI,no-resolve
  - IP-CIDR,64.23.132.171/32,AI,no-resolve
  - IP-CIDR,199.47.142.0/23,AI,no-resolve
  - IP-CIDR,160.79.104.0/21,AI,no-resolve
  - IP-CIDR,153.61.224.0/22,AI,no-resolve
  - IP-CIDR6,2607:6bc0::/48,AI,no-resolve
  - RULE-SET,openai,AI
  - RULE-SET,anthropic,AI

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
  - RULE-SET,cn_ip,DIRECT,no-resolve
  - MATCH,PROXY
"#;

/// Applies a global rules YAML document (`rule-providers` + `rules`) onto a Mihomo runtime config
/// mapping, rewriting rule targets `PROXY` and `AI` to `primary_group`.
pub fn apply_global_rules_to_mapping(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
) -> Result<(), String> {
    apply_global_rules_with_ai_to_mapping(map, global_rules_yaml, primary_group, None)
}

fn cached_default_rules_doc() -> &'static Mapping {
    static DOC: OnceLock<Mapping> = OnceLock::new();
    DOC.get_or_init(|| {
        let root: Value = serde_yaml_ng::from_str(DEFAULT_GLOBAL_RULES_YAML.trim())
            .expect("built-in DEFAULT_GLOBAL_RULES_YAML must be valid YAML");
        match root {
            Value::Mapping(m) => m,
            _ => panic!("built-in DEFAULT_GLOBAL_RULES_YAML root must be a mapping"),
        }
    })
}

/// Applies a global rules YAML document (`rule-providers` + `rules`) onto a Mihomo runtime config
/// mapping, rewriting `PROXY` to `primary_group` and `AI` to `ai_group.unwrap_or(primary_group)`.
pub fn apply_global_rules_with_ai_to_mapping(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
    ai_group: Option<&str>,
) -> Result<(), String> {
    apply_global_rules_with_options(map, global_rules_yaml, primary_group, ai_group, true)
}

/// Same as [`apply_global_rules_with_ai_to_mapping`], with optional ad-blocking control (`block_ads`).
pub fn apply_global_rules_with_options(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
    ai_group: Option<&str>,
    block_ads: bool,
) -> Result<(), String> {
    let trimmed = global_rules_yaml.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("全局规则文件 global-rules.yaml 为空，请检查或在设置中恢复默认".to_string());
    }
    let owned_doc: Mapping;
    let rules_doc: &Mapping = if trimmed == DEFAULT_GLOBAL_RULES_YAML.trim() {
        cached_default_rules_doc()
    } else {
        let root: Value = serde_yaml_ng::from_str(trimmed)
            .map_err(|e| format!("全局规则文件 global-rules.yaml 语法错误: {e}"))?;
        let Value::Mapping(doc) = root else {
            return Err("全局规则文件 global-rules.yaml 根节点必须是 YAML 映射".to_string());
        };
        owned_doc = doc;
        &owned_doc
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

    let rp_key = Value::String("rule-providers".into());
    let mut providers = match rules_doc.get(&rp_key) {
        Some(Value::Mapping(m)) => m.clone(),
        Some(_) => {
            return Err(
                "全局规则文件 global-rules.yaml 的 rule-providers 必须是 YAML 映射".to_string(),
            );
        }
        None => Mapping::new(),
    };

    // Mihomo validates every sub-rule, including ones no longer reachable from rules.
    // Keep only the sub-rules belonging to the replacement document (plus compiler-generated ones).
    let sub_key = Value::String("sub-rules".into());
    let mut compiled_sub_rules = Mapping::new();
    let mut compiler = RuleCompiler {
        primary_group,
        ai_group,
        block_ads,
        providers: &mut providers,
        sub_rules: &mut compiled_sub_rules,
    };

    if let Some(sub) = rules_doc.get(&sub_key) {
        let groups = sub
            .as_mapping()
            .ok_or("全局规则文件 global-rules.yaml 的 sub-rules 必须是 YAML 映射")?;
        for (key, rules) in groups {
            let seq = rules
                .as_sequence()
                .ok_or("全局规则文件 global-rules.yaml 的子规则必须是列表")?;
            let compiled = compiler.compile_list(seq, false)?;
            compiler.sub_rules.insert(key.clone(), Value::Sequence(compiled));
        }
    }

    let rewritten_rules = compiler.compile_list(raw_rules, true)?;

    if !compiled_sub_rules.is_empty() {
        map.insert(sub_key, Value::Mapping(compiled_sub_rules));
    } else {
        map.remove(&sub_key);
    }

    if !providers.is_empty() {
        map.insert(rp_key, Value::Mapping(providers));
    } else {
        map.remove(&rp_key);
    }

    map.insert(Value::String("rules".into()), Value::Sequence(rewritten_rules));
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleOutlet {
    Proxy,
    Ai,
}

const MIN_INLINE_RUN: usize = 4;

const BUILTIN_DESKTOP_AI_PROCS: &[&str] = &[
    "ChatGPT",
    "ChatGPT Helper",
    "ChatGPT.exe",
    "codex",
    "codex.exe",
    "Claude",
    "Claude Helper",
    "Claude.exe",
    "claude",
    "claude.exe",
];

struct RuleCompiler<'a> {
    primary_group: &'a str,
    ai_group: Option<&'a str>,
    block_ads: bool,
    providers: &'a mut Mapping,
    sub_rules: &'a mut Mapping,
}

impl<'a> RuleCompiler<'a> {
    fn resolve_target(&self, raw_target: &str) -> (&'a str, Option<RuleOutlet>) {
        match raw_target.trim() {
            "PROXY" => (self.primary_group, Some(RuleOutlet::Proxy)),
            "AI" => (self.ai_group.unwrap_or(self.primary_group), Some(RuleOutlet::Ai)),
            _ => ("", None),
        }
    }

    fn alloc_unique_provider(&mut self, base: &str, behavior: &str, payload: Vec<String>) -> String {
        let name = next_unique_key(self.providers, base);
        let mut entry = Mapping::new();
        entry.insert(Value::String("type".into()), Value::String("inline".into()));
        entry.insert(
            Value::String("behavior".into()),
            Value::String(behavior.to_string()),
        );
        entry.insert(
            Value::String("payload".into()),
            Value::Sequence(payload.into_iter().map(Value::String).collect()),
        );
        self.providers
            .insert(Value::String(name.clone()), Value::Mapping(entry));
        name
    }

    fn compile_list(
        &mut self,
        rules: &[Value],
        allow_quic_subrule: bool,
    ) -> Result<Vec<Value>, String> {
        let mut raw_strs = Vec::with_capacity(rules.len());
        for (idx, item) in rules.iter().enumerate() {
            let rule = item.as_str().ok_or_else(|| {
                format!("全局规则文件 global-rules.yaml 第 {} 条规则不是有效字符串", idx + 1)
            })?;
            raw_strs.push(rule.trim());
        }

        let has_dedicated_ai = self.ai_group.is_some();
        let mut compiled = Vec::with_capacity(raw_strs.len());
        let mut i = 0;

        while i < raw_strs.len() {
            let rule = raw_strs[i];
            if !self.block_ads && rule.eq_ignore_ascii_case("RULE-SET,ads,REJECT") {
                i += 1;
                continue;
            }
            if should_skip_process_rule(rule, has_dedicated_ai) {
                i += 1;
                continue;
            }

            // 1. Collapse contiguous UDP/443 QUIC REJECT `AND` rules into a single SUB-RULE
            //    so TCP and non-443 UDP traffic skip all QUIC checks in O(1).
            if allow_quic_subrule && extract_quic_udp443_reject(rule).is_some() {
                let mut j = i;
                let mut inner_rules = Vec::new();
                while j < raw_strs.len() {
                    if let Some(inner) = extract_quic_udp443_reject(raw_strs[j]) {
                        inner_rules.push(Value::String(attach_reject_action(inner)));
                        j += 1;
                    } else {
                        break;
                    }
                }
                if inner_rules.len() >= MIN_INLINE_RUN {
                    let sub_compiled = self.compile_list(&inner_rules, false)?;
                    if !sub_compiled.is_empty() {
                        let sub_name = next_unique_key(self.sub_rules, "orbsi_quic");
                        self.sub_rules.insert(
                            Value::String(sub_name.clone()),
                            Value::Sequence(sub_compiled),
                        );
                        compiled.push(Value::String(format!(
                            "SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),{sub_name}"
                        )));
                    }
                    i = j;
                    continue;
                }
            }

            // 2. Collapse contiguous DOMAIN / DOMAIN-SUFFIX runs with the same target into an
            //    O(1) succinct domain radix trie (`type: inline`, `behavior: domain`).
            if let Some((first_entry, first_target)) = parse_domain_rule(rule) {
                let mut j = i + 1;
                let mut entries = vec![first_entry];
                while j < raw_strs.len() {
                    if let Some((entry, target)) = parse_domain_rule(raw_strs[j])
                        && target == first_target
                    {
                        entries.push(entry);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if entries.len() >= MIN_INLINE_RUN {
                    let base = if !allow_quic_subrule && first_target == "REJECT" {
                        "orbsi_quic_domains"
                    } else if first_target == "AI" {
                        "orbsi_ai_domains"
                    } else {
                        "orbsi_domains"
                    };
                    let prov_name = self.alloc_unique_provider(base, "domain", entries);
                    let (resolved, outlet) = self.resolve_target(first_target);
                    let target = if outlet.is_some() { resolved } else { first_target };
                    let prefix = format!("RULE-SET,{prov_name}");
                    compiled.push(Value::String(format!("{prefix},{target}")));
                    if outlet.is_some() {
                        compiled.push(Value::String(udp_fail_closed_guard(&prefix, "")));
                    }
                    i = j;
                    continue;
                }
            }

            // 3. Collapse contiguous IP-CIDR / IP-CIDR6 runs with the same target & flags into
            //    an O(1) inline `ipcidr` radix trie.
            if let Some((first_cidr, first_target, first_flags)) = parse_cidr_rule(rule) {
                let mut j = i + 1;
                let mut cidrs = vec![first_cidr.to_string()];
                while j < raw_strs.len() {
                    if let Some((cidr, target, flags)) = parse_cidr_rule(raw_strs[j])
                        && target == first_target
                        && flags == first_flags
                    {
                        cidrs.push(cidr.to_string());
                        j += 1;
                    } else {
                        break;
                    }
                }
                if cidrs.len() >= MIN_INLINE_RUN {
                    let base = if first_target == "DIRECT" {
                        "orbsi_private_cidr"
                    } else if first_target == "AI" {
                        "orbsi_ai_cidr"
                    } else {
                        "orbsi_cidr"
                    };
                    let prov_name = self.alloc_unique_provider(base, "ipcidr", cidrs);
                    let (resolved, outlet) = self.resolve_target(first_target);
                    let target = if outlet.is_some() { resolved } else { first_target };
                    let prefix = format!("RULE-SET,{prov_name}");
                    compiled.push(Value::String(format!("{prefix},{target}{first_flags}")));
                    if outlet.is_some() {
                        compiled.push(Value::String(udp_fail_closed_guard(&prefix, first_flags)));
                    }
                    i = j;
                    continue;
                }
            }

            // 4. Single rule compilation with optional DOMAIN-REGEX suffix pre-filter and
            //    UDP-only fail-closed guard (TCP skips the guard in O(1)).
            let Some((prefix, outlet, flags)) = outlet_action(rule) else {
                compiled.push(Value::String(rule.to_owned()));
                i += 1;
                continue;
            };
            let target = match outlet {
                RuleOutlet::Proxy => self.primary_group,
                RuleOutlet::Ai => self.ai_group.unwrap_or(self.primary_group),
            };
            let opt_prefix = prefilter_domain_regex(prefix);
            let eff_prefix = opt_prefix.as_deref().unwrap_or(prefix);
            compiled.push(Value::String(format!("{eff_prefix},{target}{flags}")));
            // Mihomo skips a matched adapter without UDP support and ultimately defaults to
            // DIRECT. Guard the same predicate for UDP before any subsequent CN/IP direct rule.
            // Guarding with (NETWORK,UDP) avoids duplicate RULE-SET / regex evaluation on TCP.
            compiled.push(Value::String(udp_fail_closed_guard(eff_prefix, flags)));
            i += 1;
        }
        Ok(compiled)
    }
}

fn next_unique_key(map: &Mapping, base: &str) -> String {
    if !map.contains_key(Value::String(base.to_string())) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if !map.contains_key(Value::String(candidate.clone())) {
            return candidate;
        }
        n += 1;
    }
}

fn strip_no_resolve_suffix(s: &str) -> Option<&str> {
    let (head, tail) = s.rsplit_once(',')?;
    if tail.trim().eq_ignore_ascii_case("no-resolve") {
        Some(head.trim_end())
    } else {
        None
    }
}

fn attach_reject_action(inner: &str) -> String {
    if let Some(head) = strip_no_resolve_suffix(inner) {
        format!("{head},REJECT,no-resolve")
    } else {
        format!("{inner},REJECT")
    }
}

fn extract_quic_udp443_reject(rule: &str) -> Option<&str> {
    let rest = rule.strip_prefix("AND,((NETWORK,UDP),(DST-PORT,443),(")?;
    let inner = rest.strip_suffix(")),REJECT")?;
    // Ensure balanced parens so we never mis-parse complex nested rules.
    let mut depth = 0i32;
    for b in inner.bytes() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0 && !inner.is_empty()).then_some(inner)
}

fn parse_domain_rule(rule: &str) -> Option<(String, &str)> {
    let (kind, rest) = rule.split_once(',')?;
    let (host, target) = rest.split_once(',')?;
    // Only collapse plain 3-field domain rules without extra flags or commas.
    if target.contains(',') {
        return None;
    }
    let host = host.trim();
    let target = target.trim();
    if host.is_empty() || target.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    if kind.trim().eq_ignore_ascii_case("DOMAIN-SUFFIX") {
        Some((format!("+.{host}"), target))
    } else if kind.trim().eq_ignore_ascii_case("DOMAIN") {
        Some((host.to_string(), target))
    } else {
        None
    }
}

fn parse_cidr_rule(rule: &str) -> Option<(&str, &str, &str)> {
    let (kind, rest) = rule.split_once(',')?;
    let k = kind.trim();
    if !k.eq_ignore_ascii_case("IP-CIDR") && !k.eq_ignore_ascii_case("IP-CIDR6") {
        return None;
    }
    let (body, flags) = if let Some((head, tail)) = rest.rsplit_once(',')
        && tail.trim().eq_ignore_ascii_case("no-resolve")
    {
        (head, &rest[head.len()..])
    } else {
        (rest, "")
    };
    let (cidr, target) = body.split_once(',')?;
    if target.contains(',') {
        return None;
    }
    let cidr = cidr.trim();
    let target = target.trim();
    if cidr.is_empty() || target.is_empty() {
        return None;
    }
    Some((cidr, target, flags))
}

/// If a `DOMAIN-REGEX` ends with a literal escaped domain suffix like `\.webpubsub\.azure\.com$`
/// (without top-level `|` alternation), guard it with a fast O(1) `DOMAIN-SUFFIX` pre-filter so
/// Mihomo never invokes the regex engine on unrelated hosts.
fn prefilter_domain_regex(prefix: &str) -> Option<String> {
    let (kind, pattern) = prefix.split_once(',')?;
    if !kind.trim().eq_ignore_ascii_case("DOMAIN-REGEX") {
        return None;
    }
    let pat = pattern.trim();
    if pat.contains('|') || pat.contains(',') {
        return None;
    }
    let core = pat.strip_suffix('$')?;
    // Walk backwards extracting `\.label` segments (ASCII hostname labels).
    let mut labels = Vec::new();
    let mut rem = core;
    loop {
        let Some(pos) = rem.rfind("\\.") else {
            break;
        };
        let label = &rem[pos + 2..];
        if !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            labels.push(label);
            rem = &rem[..pos];
        } else {
            break;
        }
    }
    if labels.len() < 2 {
        return None;
    }
    labels.reverse();
    let suffix = labels.join(".");
    Some(format!(
        "AND,((DOMAIN-SUFFIX,{suffix}),(DOMAIN-REGEX,{pat}))"
    ))
}

fn udp_fail_closed_guard(prefix: &str, flags: &str) -> String {
    if prefix.eq_ignore_ascii_case("MATCH")
        || prefix.contains("(NETWORK,UDP)")
        || prefix.eq_ignore_ascii_case("NETWORK,UDP")
    {
        return format!("{prefix},REJECT{flags}");
    }
    if let Some(inner) = prefix.strip_prefix("AND,(").and_then(|s| s.strip_suffix(')'))
        && flags.is_empty()
    {
        return format!("AND,((NETWORK,UDP),{inner}),REJECT");
    }
    format!("AND,((NETWORK,UDP),({prefix}{flags})),REJECT")
}

fn is_os_unreachable_process(proc_name: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        let b = proc_name.as_bytes();
        if b.len() > 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".exe") {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if matches!(
            proc_name,
            "ChatGPT" | "ChatGPT Helper" | "codex" | "Claude" | "Claude Helper" | "claude"
        ) {
            return true;
        }
    }
    #[cfg(target_os = "android")]
    {
        if BUILTIN_DESKTOP_AI_PROCS.contains(&proc_name) {
            return true;
        }
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "android")))]
    let _ = proc_name;
    false
}

fn should_skip_process_rule(rule: &str, has_dedicated_ai: bool) -> bool {
    let Some((kind, rest)) = rule.split_once(',') else {
        return false;
    };
    if !kind.trim().eq_ignore_ascii_case("PROCESS-NAME") {
        return false;
    }
    let Some((proc_name, target)) = rest.split_once(',') else {
        return false;
    };
    let proc_name = proc_name.trim();
    if is_os_unreachable_process(proc_name) {
        return true;
    }
    // In single-outlet mode (`AI == primary_group`), built-in AI desktop process rules force an
    // OS socket-table scan (~1.2 ms/conn) on every connection even though all explicit AI/telemetry
    // domains already route to `primary_group` and reject QUIC UDP/443. Keep them whenever a
    // dedicated AI outlet is active (where process rules isolate desktop AI apps onto `Orbsi-AI`).
    if !has_dedicated_ai
        && matches!(target.trim(), "AI" | "REJECT")
        && BUILTIN_DESKTOP_AI_PROCS.contains(&proc_name)
    {
        return true;
    }
    false
}

/// Prepends structured user override rules at index 0 of `map["rules"]` so they take top
/// precedence over both built-in `global-rules.yaml` and subscription rules, while keeping
/// `global-rules.yaml` unmodified for automatic template upgrades.
pub fn prepend_user_rules_to_mapping(
    map: &mut Mapping,
    user_rules: &[UserRule],
    primary_group: &str,
    ai_group: Option<&str>,
) {
    if user_rules.is_empty() {
        return;
    }
    let mut prefix_rules: Vec<Value> = Vec::with_capacity(user_rules.len() * 2);
    for rule in user_rules {
        let raw = rule.to_mihomo_rule();
        if let Some((prefix, outlet, flags)) = outlet_action(&raw) {
            let target = match outlet {
                RuleOutlet::Proxy => primary_group,
                RuleOutlet::Ai => ai_group.unwrap_or(primary_group),
            };
            prefix_rules.push(Value::String(format!("{prefix},{target}{flags}")));
            prefix_rules.push(Value::String(udp_fail_closed_guard(prefix, flags)));
        } else {
            prefix_rules.push(Value::String(raw));
        }
    }
    let key = Value::String("rules".into());
    if let Some(Value::Sequence(existing)) = map.get_mut(&key) {
        prefix_rules.append(existing);
        *existing = prefix_rules;
    } else {
        map.insert(key, Value::Sequence(prefix_rules));
    }
}

/// Split from the right so nested logic and regex commas stay intact. A SUB-RULE
/// target names another rule list, not a proxy. Keep no-resolve on both decisions.
fn outlet_action(rule: &str) -> Option<(&str, RuleOutlet, &str)> {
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
    match action.trim() {
        "PROXY" => Some((prefix, RuleOutlet::Proxy, flags)),
        "AI" => Some((prefix, RuleOutlet::Ai, flags)),
        _ => None,
    }
}

pub fn rewrite_rule_target(rule: &str, primary_group: &str) -> String {
    rewrite_rule_target_with_ai(rule, primary_group, None)
}

pub fn rewrite_rule_target_with_ai(
    rule: &str,
    primary_group: &str,
    ai_group: Option<&str>,
) -> String {
    match outlet_action(rule) {
        Some((prefix, RuleOutlet::Proxy, flags)) => format!("{prefix},{primary_group}{flags}"),
        Some((prefix, RuleOutlet::Ai, flags)) => {
            let target = ai_group.unwrap_or(primary_group);
            format!("{prefix},{target}{flags}")
        }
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
    }

    #[test]
    fn non_ascii_cjk_process_names_never_panic_on_macos() {
        // 6-byte ("微信"), 12-byte ("百度网盘"), 15-byte ("网易云音乐") all have len-4 mid-UTF8!
        assert!(!is_os_unreachable_process("微信"));
        assert!(!is_os_unreachable_process("钉钉"));
        assert!(!is_os_unreachable_process("百度网盘"));
        assert!(!is_os_unreachable_process("网易云音乐"));
        #[cfg(target_os = "macos")]
        assert!(is_os_unreachable_process("微信.exe"));

        let mut map = Mapping::new();
        let yaml = "rules:\n  - PROCESS-NAME,微信,DIRECT\n  - PROCESS-NAME,钉钉,AI\n  - MATCH,PROXY\n";
        apply_global_rules_with_options(&mut map, yaml, "PROXY", Some("Orbsi-AI"), true).unwrap();
        let rules = map.get("rules").and_then(Value::as_sequence).unwrap();
        assert!(rules.iter().any(|v| v.as_str() == Some("PROCESS-NAME,微信,DIRECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("PROCESS-NAME,钉钉,Orbsi-AI")));
    }

    #[test]
    fn rewrites_proxy_target_across_all_mihomo_rule_forms_continued() {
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

    fn inline_payload<'a>(map: &'a Mapping, provider: &str) -> Vec<&'a str> {
        map.get(Value::String("rule-providers".into()))
            .and_then(|v| v.get(provider))
            .and_then(|p| p.get("payload"))
            .and_then(|v| v.as_sequence())
            .expect("inline provider payload")
            .iter()
            .filter_map(|v| v.as_str())
            .collect()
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
        // Compact compiled rule list (inline domain/CIDR radix tries + QUIC SUB-RULE)
        assert!(rules.len() < 45, "compiled rules should stay compact: {}", rules.len());
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_domains,节点选择")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_cidr,节点选择,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_private_cidr,DIRECT,no-resolve")));
        assert!(rules.iter().any(|v| {
            v.as_str() == Some("SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),orbsi_quic")
        }));
        assert!(rules.iter().any(|v| v.as_str() == Some("MATCH,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,ads,REJECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,cn_domain,DIRECT")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,cn_ip,DIRECT,no-resolve")));

        let ai_doms = inline_payload(&map, "orbsi_ai_domains");
        assert!(ai_doms.contains(&"+.claude.ai"));
        assert!(ai_doms.contains(&"+.openai.com"));
        let ai_cidrs = inline_payload(&map, "orbsi_ai_cidr");
        assert!(ai_cidrs.contains(&"160.79.104.0/21"));
        let priv_cidrs = inline_payload(&map, "orbsi_private_cidr");
        assert!(priv_cidrs.contains(&"255.255.255.255/32"));
        assert!(priv_cidrs.contains(&"240.0.0.0/4"));
        assert!(priv_cidrs.contains(&"224.0.0.0/4"));
        assert!(priv_cidrs.contains(&"ff00::/8"));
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
                let next = compiled[i + 1].as_str().unwrap();
                assert!(
                    next.ends_with(",REJECT") || next.ends_with(",REJECT,no-resolve"),
                    "missing UDP fail-closed REJECT guard after {rule}: got {next}"
                );
                if rule != "MATCH,PROXY" {
                    assert!(
                        next.starts_with("AND,((NETWORK,UDP),"),
                        "TCP traffic should skip UDP guard in O(1): {next}"
                    );
                }
                protected += 1;
            }
        }
        assert!(protected >= 10);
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
    fn dedicated_ai_group_splits_ai_rules_with_udp_reject_guard() {
        let mut map = Mapping::new();
        apply_global_rules_with_ai_to_mapping(
            &mut map,
            DEFAULT_GLOBAL_RULES_YAML,
            "日常节点",
            Some("Orbsi-AI"),
        )
        .expect("dual-outlet global rules should parse cleanly");

        let compiled = map["rules"].as_sequence().unwrap();
        let ai_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("RULE-SET,orbsi_ai_domains,Orbsi-AI"))
            .expect("orbsi_ai_domains should route to Orbsi-AI");
        assert_eq!(
            compiled[ai_idx + 1].as_str(),
            Some("AND,((NETWORK,UDP),(RULE-SET,orbsi_ai_domains)),REJECT"),
            "AI rule must keep UDP fail-closed REJECT guard"
        );
        let ai_doms = inline_payload(&map, "orbsi_ai_domains");
        assert!(ai_doms.contains(&"+.claude.ai"));
        assert!(ai_doms.contains(&"+.stripe.com"));
        assert!(ai_doms.contains(&"a.nel.cloudflare.com"));
        assert!(ai_doms.contains(&"+.chatgpt.site"));
        assert!(ai_doms.contains(&"+.chatgpt-team.site"));
        assert!(ai_doms.contains(&"+.gemini.google.com"));

        #[cfg(not(target_os = "android"))]
        {
            let expected_codex = if cfg!(windows) {
                "PROCESS-NAME,codex.exe,Orbsi-AI"
            } else {
                "PROCESS-NAME,codex,Orbsi-AI"
            };
            assert!(compiled.iter().any(|v| v.as_str() == Some(expected_codex)));
        }

        let quic_doms = inline_payload(&map, "orbsi_quic_domains");
        assert!(quic_doms.contains(&"+.chatgpt.com"));
        assert!(quic_doms.contains(&"+.openai.com"));
        assert!(quic_doms.contains(&"a.nel.cloudflare.com"));
        let quic_sub = map["sub-rules"]["orbsi_quic"].as_sequence().unwrap();
        assert!(quic_sub
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_quic_domains,REJECT")));

        assert!(compiled
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,google,日常节点")));
        assert!(compiled
            .iter()
            .any(|v| v.as_str() == Some("MATCH,日常节点")));
    }

    #[test]
    fn invalid_global_rules_yaml_returns_clear_error() {
        let mut map = Mapping::new();
        let err = apply_global_rules_to_mapping(&mut map, "rules: [", "Orbsi")
            .expect_err("broken yaml must error");
        assert!(err.contains("global-rules.yaml"));
    }

    #[test]
    fn single_outlet_skips_builtin_ai_process_rules_and_honors_block_ads_and_user_rules() {
        let mut map = Mapping::new();
        apply_global_rules_with_options(
            &mut map,
            DEFAULT_GLOBAL_RULES_YAML,
            "Orbsi",
            None,
            false,
        )
        .expect("single-outlet rules with ads off should compile");

        let rules = map["rules"].as_sequence().unwrap();
        // No PROCESS-NAME should leak into single-outlet desktop rules or sub-rules
        assert!(
            !rules
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains("PROCESS-NAME"))),
            "single-outlet top rules must not include PROCESS-NAME"
        );
        if let Some(sub) = map.get("sub-rules").and_then(|v| v.as_mapping()) {
            for (_, seq) in sub {
                for item in seq.as_sequence().unwrap() {
                    assert!(
                        !item.as_str().is_some_and(|s| s.contains("PROCESS-NAME")),
                        "single-outlet sub-rules must not include PROCESS-NAME: {item:?}"
                    );
                }
            }
        }
        // block_ads = false omits RULE-SET,ads,REJECT
        assert!(
            !rules
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains("RULE-SET,ads,REJECT"))),
            "block_ads=false must omit ads reject rule"
        );

        // User rules prepend above global rules with UDP guard for PROXY/AI only
        let user_rules = vec![
            crate::config::UserRule::new(
                crate::config::UserRuleKind::DomainSuffix,
                "corp.local.test",
                crate::config::UserRuleAction::Direct,
            )
            .unwrap(),
            crate::config::UserRule::new(
                crate::config::UserRuleKind::Domain,
                "special.example.com",
                crate::config::UserRuleAction::Proxy,
            )
            .unwrap(),
            crate::config::UserRule::new(
                crate::config::UserRuleKind::DomainSuffix,
                "custom-ai.example.com",
                crate::config::UserRuleAction::Ai,
            )
            .unwrap(),
        ];
        prepend_user_rules_to_mapping(&mut map, &user_rules, "Orbsi", Some("Orbsi-AI"));
        let updated = map["rules"].as_sequence().unwrap();
        assert_eq!(updated[0].as_str(), Some("DOMAIN-SUFFIX,corp.local.test,DIRECT"));
        assert_eq!(updated[1].as_str(), Some("DOMAIN,special.example.com,Orbsi"));
        assert_eq!(
            updated[2].as_str(),
            Some("AND,((NETWORK,UDP),(DOMAIN,special.example.com)),REJECT")
        );
        assert_eq!(
            updated[3].as_str(),
            Some("DOMAIN-SUFFIX,custom-ai.example.com,Orbsi-AI")
        );
        assert_eq!(
            updated[4].as_str(),
            Some("AND,((NETWORK,UDP),(DOMAIN-SUFFIX,custom-ai.example.com)),REJECT")
        );
    }
}
