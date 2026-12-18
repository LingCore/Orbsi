use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;
use std::sync::OnceLock;

use crate::config::{UserRule, UserRuleAction, UserRuleKind};
use crate::core_binary::sha256_hex;

/// The shared widget endpoint stays on one stable outlet across browser tabs.
#[cfg(test)]
pub(crate) const CHALLENGE_HOST: &str = "challenges.cloudflare.com";

/// Built-in desktop AI process names (single source of truth shared with `mihomo.rs`).
pub(crate) const BUILTIN_DESKTOP_AI_PROCS: &[&str] = &[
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

/// Regional Google Vertex AI hosts (`*-aiplatform.googleapis.com` cannot use partial-label
/// wildcards in Mihomo `dns.nameserver-policy`, so we pair the general `DOMAIN-REGEX` routing
/// rule with explicit DNS policies for active Vertex AI regions).
pub(crate) const VERTEX_AI_REGIONAL_HOSTS: &[&str] = &[
    "global-aiplatform.googleapis.com",
    "us-central1-aiplatform.googleapis.com",
    "us-east1-aiplatform.googleapis.com",
    "us-east4-aiplatform.googleapis.com",
    "us-east5-aiplatform.googleapis.com",
    "us-south1-aiplatform.googleapis.com",
    "us-west1-aiplatform.googleapis.com",
    "us-west4-aiplatform.googleapis.com",
    "europe-west1-aiplatform.googleapis.com",
    "europe-west4-aiplatform.googleapis.com",
    "asia-northeast1-aiplatform.googleapis.com",
    "asia-southeast1-aiplatform.googleapis.com",
];

/// Local / LAN / corporate / mesh-VPN suffixes that must resolve via local/MagicDNS and route DIRECT.
pub(crate) const LAN_PRIVATE_DOMAINS: &[&str] = &[
    "lan",
    "local",
    "localhost",
    "test",
    "home.arpa",
    "corp",
    "internal",
    "intranet",
    "docker.internal",
    "ts.net",
];

/// OS connectivity check & hotel/airport captive-portal probe domains.
pub(crate) const CAPTIVE_PORTAL_DOMAINS: &[&str] = &[
    "captive.apple.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "connect.rom.miui.com",
    "connectivitycheck.platform.hicloud.com",
];

/// System clock / NTP time-sync domains (must stay DIRECT and skip Fake-IP).
pub(crate) const NTP_DIRECT_DOMAINS: &[&str] = &[
    "time.apple.com",
    "time.windows.com",
    "time.android.com",
    "pool.ntp.org",
    "time.cloudflare.com",
    "time.nist.gov",
];

/// Complete RFC private / loopback / CGNAT / multicast / broadcast CIDR set for DIRECT rules.
pub(crate) const LAN_DIRECT_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// SHA-256 digests (BOM-stripped, LF-normalized) of previous unmodified Orbsi built-in
/// `global-rules.yaml` templates, so `ensure_global_rules_file()` seamlessly upgrades unmodified
/// default files while strictly preserving any user customization.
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
    // v0.3.0–v0.3.2, before SSOT auto-QUIC compiler, expanded AI ecosystem & CN CDN direct rules.
    "634c3f1a136672ea16c741e82735c05cb52e934691053cc643998157ee3bcba5",
];

/// Returns `true` if `existing` matches a previous unmodified built-in template
/// (ignoring UTF-8 BOM and CRLF/LF differences).
pub fn is_previous_unmodified_default(existing: &str) -> bool {
    let stripped = existing.trim_start_matches('\u{feff}');
    let normalized = stripped.replace("\r\n", "\n");
    let hex = sha256_hex(normalized.as_bytes());
    PREVIOUS_DEFAULT_SHA256S.contains(&hex.as_str())
}

/// Metadata extracted directly from the compiled `rules:` / `sub-rules:` document so DNS
/// `nameserver-policy` and hot-reload connection cleanup stay 100% single-source-of-truth with
/// both built-in and user-customized `global-rules.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledAiMeta {
    /// Domain entries (`+.suffix` or exact host) routed to `AI`.
    pub domains: Vec<String>,
    /// `behavior: domain` rule-provider names routed to `AI` (e.g. `openai`, `anthropic`).
    pub domain_rule_sets: Vec<String>,
    /// True when compiled AI rules include a Vertex AI regional regex (`aiplatform.googleapis.com`).
    pub has_vertex_ai_regex: bool,
}

/// Orbsi built-in global routing rules template (materialized to `<data_dir>/global-rules.yaml`).
///
/// Single-source-of-truth design:
/// - `RuleCompiler` automatically derives O(1) `SUB-RULE` QUIC UDP/443 `REJECT` guards and
///   UDP fail-closed `REJECT` guards for every `AI` and `PROXY` rule, eliminating manual
///   QUIC duplication and drift while preserving direct QUIC for LAN & domestic traffic.
/// - `RuleCompiler` also extracts `CompiledAiMeta` directly from the compiled `AI` rules so
///   `dns.nameserver-policy` and hot-reload cleanup stay 100% synchronized even on customized files.
pub const DEFAULT_GLOBAL_RULES_YAML: &str = r#"# ==============================================================================
# Orbsi 内置全局分流规则（global-rules.yaml）
#
# 说明：
# - 规则目标 `PROXY` 会在连接时自动映射到日常主节点组，`AI` 映射到「AI 专用出口」（未单独指定时自动
#   跟随 `PROXY` 主节点组），`DIRECT` 为直连，`REJECT` 为拦截。
# - Orbsi 编译器会自动为所有命中 `PROXY` 与 `AI` 的规则生成 UDP/443（QUIC）拦截与 UDP fail-closed
#   防漏护栏，同时自动将所有 `AI` 目标域名与规则集同步至 AI DNS 策略（单一数据源，无需重复维护）。
# - 推荐优先在「连接与分流 → 自定义规则」添加个人覆盖规则（热生效且不影响内置规则自动升级）；
#   高级用户亦可直接编辑本文件并在「设置 → 全局分流规则」点击「重载规则」热生效。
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
  microsoft_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft@cn.mrs
    interval: 86400
  steam_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/steam@cn.mrs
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
  # 1. 本机、局域网、组网、Captive Portal / NCSI 与 NTP 时钟直连
  - RULE-SET,private_domain,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - IP-CIDR,0.0.0.0/8,DIRECT,no-resolve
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
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,localhost,DIRECT
  - DOMAIN-SUFFIX,home.arpa,DIRECT
  - DOMAIN-SUFFIX,corp,DIRECT
  - DOMAIN-SUFFIX,internal,DIRECT
  - DOMAIN-SUFFIX,intranet,DIRECT
  - DOMAIN-SUFFIX,docker.internal,DIRECT
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,captive.apple.com,DIRECT
  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT
  - DOMAIN-SUFFIX,msftncsi.com,DIRECT
  - DOMAIN,connectivitycheck.gstatic.com,DIRECT
  - DOMAIN,connectivitycheck.android.com,DIRECT
  - DOMAIN,clients3.google.com,DIRECT
  - DOMAIN,detectportal.firefox.com,DIRECT
  - DOMAIN,nmcheck.gnome.org,DIRECT
  - DOMAIN,connect.rom.miui.com,DIRECT
  - DOMAIN,connectivitycheck.platform.hicloud.com,DIRECT
  - DOMAIN-SUFFIX,time.apple.com,DIRECT
  - DOMAIN,time.windows.com,DIRECT
  - DOMAIN,time.android.com,DIRECT
  - DOMAIN-SUFFIX,pool.ntp.org,DIRECT
  - DOMAIN,time.cloudflare.com,DIRECT
  - DOMAIN,time.nist.gov,DIRECT

  # 2. AI 主站、API、风控、人机验证、登录认证与支付（编译期自动生成 QUIC UDP/443 拦截与 AI DNS）
  # 2a. Claude / Anthropic / MCP
  - DOMAIN-SUFFIX,anthropic.com,AI
  - DOMAIN-SUFFIX,anthropic.ai,AI
  - DOMAIN-SUFFIX,anthropic.team,AI
  - DOMAIN-SUFFIX,anthropicusercontent.com,AI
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
  - DOMAIN-SUFFIX,smithery.ai,AI
  # 2b. 反欺诈 / KYC / 人机验证 / 登录认证 / 支付风控 / Feature Gates（与 AI 主站同出口）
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
  - DOMAIN-SUFFIX,clerk.com,AI
  - DOMAIN-SUFFIX,clerk.accounts.dev,AI
  - DOMAIN-SUFFIX,stripe.com,AI
  - DOMAIN-SUFFIX,stripe.network,AI
  - DOMAIN-SUFFIX,stripecdn.com,AI
  - DOMAIN-SUFFIX,link.com,AI
  - DOMAIN-SUFFIX,assetsconfigcdn.org,AI
  - DOMAIN-SUFFIX,beyondwickedmapping.org,AI
  - DOMAIN-SUFFIX,prodregistryv2.org,AI
  - DOMAIN-SUFFIX,featuregates.org,AI
  - DOMAIN-SUFFIX,featureassets.org,AI
  - DOMAIN-SUFFIX,statsig.com,AI
  - DOMAIN-SUFFIX,statsigapi.net,AI
  - DOMAIN-SUFFIX,statsigcdn.com,AI
  - DOMAIN-SUFFIX,arkoselabs.com,AI
  # 2c. OpenAI / ChatGPT / Codex / Sora
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,openai.org,AI
  - DOMAIN-SUFFIX,openaimerge.com,AI
  - DOMAIN-SUFFIX,chatgpt.com,AI
  - DOMAIN-SUFFIX,chatgpt.site,AI
  - DOMAIN-SUFFIX,chatgpt-team.site,AI
  - DOMAIN-SUFFIX,chat.com,AI
  - DOMAIN-SUFFIX,sora.com,AI
  - DOMAIN-SUFFIX,oaistatic.com,AI
  - DOMAIN-SUFFIX,oaistatsig.com,AI
  - DOMAIN-SUFFIX,oaiusercontent.com,AI
  - DOMAIN-SUFFIX,livekit.cloud,AI
  - DOMAIN-SUFFIX,openai.com.cdn.cloudflare.net,AI
  - DOMAIN-SUFFIX,openaiapi-site.azureedge.net,AI
  - DOMAIN-SUFFIX,openaiassets.blob.core.windows.net,AI
  - DOMAIN-SUFFIX,openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net,AI
  - DOMAIN-SUFFIX,openaicom.imgix.net,AI
  - DOMAIN-SUFFIX,openaicomproductionae4b.blob.core.windows.net,AI
  - DOMAIN-SUFFIX,production-openaicom-storage.azureedge.net,AI
  # 2d. Google AI（Gemini / AI Studio / Flow / Vertex / Antigravity / NotebookLM / Labs）
  - DOMAIN-SUFFIX,gemini.google.com,AI
  - DOMAIN-SUFFIX,gemini.google,AI
  - DOMAIN-SUFFIX,aistudio.google.com,AI
  - DOMAIN-SUFFIX,makersuite.google.com,AI
  - DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI
  - DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,alkalicore-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,waa-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,signaler-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,aiplatform.googleapis.com,AI
  - DOMAIN-SUFFIX,aisandbox-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,robinfrontend-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,geller-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,proactivebackend-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com,AI
  - DOMAIN-SUFFIX,autopush-cloudcode-pa.sandbox.googleapis.com,AI
  - DOMAIN-SUFFIX,cloudaicompanion.googleapis.com,AI
  - DOMAIN-SUFFIX,codeassist.google.com,AI
  - DOMAIN-SUFFIX,aida.googleapis.com,AI
  - DOMAIN-SUFFIX,aida-pa.googleapis.com,AI
  - DOMAIN-SUFFIX,antigravity.google,AI
  - DOMAIN-SUFFIX,idx.google.com,AI
  - DOMAIN-SUFFIX,firebase.studio,AI
  - DOMAIN-SUFFIX,notebooklm.google.com,AI
  - DOMAIN-SUFFIX,deepmind.google,AI
  - DOMAIN-SUFFIX,deepmind.com,AI
  - DOMAIN-SUFFIX,labs.google,AI
  - DOMAIN-SUFFIX,labs.google.com,AI
  - DOMAIN-SUFFIX,ai.google.dev,AI
  - DOMAIN-SUFFIX,bard.google.com,AI
  - DOMAIN-SUFFIX,jules.google.com,AI
  - DOMAIN-SUFFIX,opal.withgoogle.com,AI
  - DOMAIN-SUFFIX,stitch.withgoogle.com,AI
  - DOMAIN-SUFFIX,g.ai,AI
  # 2e. 编程助手与主流 AI 平台（Cursor / Copilot / Windsurf / Perplexity / Grok 等）
  - DOMAIN-SUFFIX,cursor.sh,AI
  - DOMAIN-SUFFIX,cursor.com,AI
  - DOMAIN-SUFFIX,cursor-cdn.com,AI
  - DOMAIN-SUFFIX,cursorapi.com,AI
  - DOMAIN-SUFFIX,windsurf.com,AI
  - DOMAIN-SUFFIX,codeium.com,AI
  - DOMAIN-SUFFIX,codeiumdata.com,AI
  - DOMAIN-SUFFIX,exafunction.com,AI
  - DOMAIN-SUFFIX,githubcopilot.com,AI
  - DOMAIN-SUFFIX,copilot-proxy.githubusercontent.com,AI
  - DOMAIN-SUFFIX,origin-tracker.githubusercontent.com,AI
  - DOMAIN-SUFFIX,copilot-telemetry.githubusercontent.com,AI
  - DOMAIN-SUFFIX,copilot.microsoft.com,AI
  - DOMAIN-SUFFIX,sydney.bing.com,AI
  - DOMAIN-SUFFIX,edgeservices.bing.com,AI
  - DOMAIN-SUFFIX,meta.ai,AI
  - DOMAIN-SUFFIX,apple-relay.apple.com,AI
  - DOMAIN-SUFFIX,apple-relay.cloudflare.com,AI
  - DOMAIN-SUFFIX,apple-relay.fastly-edge.com,AI
  - DOMAIN-SUFFIX,gspe1-ssl.ls.apple.com,AI
  - DOMAIN-SUFFIX,augmentcode.com,AI
  - DOMAIN-SUFFIX,devin.ai,AI
  - DOMAIN-SUFFIX,cognition.ai,AI
  - DOMAIN-SUFFIX,cognition-labs.com,AI
  - DOMAIN-SUFFIX,v0.dev,AI
  - DOMAIN-SUFFIX,v0.app,AI
  - DOMAIN-SUFFIX,bolt.new,AI
  - DOMAIN-SUFFIX,lovable.dev,AI
  - DOMAIN-SUFFIX,lovable.app,AI
  - DOMAIN-SUFFIX,trae.ai,AI
  - DOMAIN-SUFFIX,factory.ai,AI
  - DOMAIN-SUFFIX,ampcode.com,AI
  - DOMAIN-SUFFIX,perplexity.ai,AI
  - DOMAIN-SUFFIX,pplx.ai,AI
  - DOMAIN-SUFFIX,grok.com,AI
  - DOMAIN-SUFFIX,x.ai,AI
  - DOMAIN-SUFFIX,openrouter.ai,AI
  - DOMAIN-SUFFIX,poe.com,AI
  - DOMAIN-SUFFIX,poecdn.net,AI
  - DOMAIN-SUFFIX,groq.com,AI
  - DOMAIN-SUFFIX,mistral.ai,AI
  - DOMAIN-SUFFIX,cohere.com,AI
  - DOMAIN-SUFFIX,cohere.ai,AI
  - DOMAIN-SUFFIX,together.ai,AI
  - DOMAIN-SUFFIX,together.xyz,AI
  - DOMAIN-SUFFIX,fireworks.ai,AI
  - DOMAIN-SUFFIX,replicate.com,AI
  - DOMAIN-SUFFIX,cerebras.ai,AI
  - DOMAIN-SUFFIX,deepinfra.com,AI
  - DOMAIN-SUFFIX,character.ai,AI
  - DOMAIN-SUFFIX,elevenlabs.io,AI
  - DOMAIN-SUFFIX,midjourney.com,AI
  - DOMAIN-SUFFIX,ideogram.ai,AI
  - DOMAIN-SUFFIX,lumalabs.ai,AI
  - DOMAIN-SUFFIX,suno.com,AI
  - DOMAIN-SUFFIX,suno.ai,AI
  - DOMAIN-SUFFIX,udio.com,AI
  - DOMAIN-SUFFIX,pika.art,AI
  - DOMAIN-SUFFIX,runwayml.com,AI
  - DOMAIN-SUFFIX,heygen.com,AI
  - DOMAIN-SUFFIX,bfl.ai,AI
  - DOMAIN-SUFFIX,blackforestlabs.ai,AI
  - DOMAIN-SUFFIX,lmarena.ai,AI

  # 3. AI 区域正则 / 桌面进程 / 官方 IPv4 & IPv6 / 规则集兜底 -> AI
  - 'DOMAIN-REGEX,^.+[-.]aiplatform\.googleapis\.com$,AI'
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

  # 4. 通用前端支持与遥测放行（置于去广告之前避免误伤 Web 应用，走日常 PROXY 不白耗 AI 专线流量；
  #    桌面 AI 应用进程已在第 3 节提前命中 AI 出口）
  - DOMAIN-SUFFIX,launchdarkly.com,PROXY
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

  # 5. 去广告（放在 AI 风控与前端关键域名之后，不误伤）
  - RULE-SET,ads,REJECT

  # 6. 苹果 Private Relay 拦截 + 苹果 / 微软 / Steam 国内 CDN 直连
  - DOMAIN,mask.icloud.com,REJECT
  - DOMAIN,mask-h2.icloud.com,REJECT
  - RULE-SET,icloud,DIRECT
  - RULE-SET,apple_cn,DIRECT
  - RULE-SET,microsoft_cn,DIRECT
  - RULE-SET,steam_cn,DIRECT

  # 7. 日常海外流量 -> PROXY（编译期自动前置 QUIC UDP/443 拦截，保留非 443 UDP 与国内直连 QUIC）
  - RULE-SET,google,PROXY
  - RULE-SET,telegram_domain,PROXY
  - RULE-SET,telegram_ip,PROXY,no-resolve
  - RULE-SET,gfw,PROXY
  - RULE-SET,geolocation_not_cn,PROXY

  # 8. 国内直连与海外兜底（未收录的国内银行/政企/SaaS .com 域名经代理 DNS 命中 cn_ip 直连，无泄露）
  - DOMAIN-SUFFIX,cn,DIRECT
  - RULE-SET,cn_domain,DIRECT
  - RULE-SET,cn_ip,DIRECT
  - MATCH,PROXY
"#;

/// Applies a global rules YAML document (`rule-providers` + `rules`) onto a Mihomo runtime config
/// mapping, rewriting rule targets `PROXY` and `AI` to `primary_group`.
pub fn apply_global_rules_to_mapping(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
) -> Result<CompiledAiMeta, String> {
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
) -> Result<CompiledAiMeta, String> {
    apply_global_rules_with_options(map, global_rules_yaml, primary_group, ai_group, true)
}

/// Same as [`apply_global_rules_with_ai_to_mapping`], with optional ad-blocking control (`block_ads`).
pub fn apply_global_rules_with_options(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
    ai_group: Option<&str>,
    block_ads: bool,
) -> Result<CompiledAiMeta, String> {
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
    let mut ai_meta = CompiledAiMeta::default();
    let mut compiler = RuleCompiler {
        primary_group,
        ai_group,
        block_ads,
        providers: &mut providers,
        sub_rules: &mut compiled_sub_rules,
        ai_meta: &mut ai_meta,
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
    Ok(ai_meta)
}

/// Synthesizes a Safe Global rule table (run under Mihomo `mode: rule`) so Global mode:
/// - keeps localhost / LAN / multicast / broadcast / captive portals / NTP `DIRECT` (critical
///   for local MCP servers, `mixed-port`, and Android where `auto-route` excludes do not run),
/// - honors custom `UserRule`s (Direct / Reject / Proxy) with QUIC 443 protection,
/// - rejects all non-LAN UDP/443 (QUIC) so browsers drop straight to HTTP/2 TCP without
///   QUIC-over-TUIC/Hysteria2 stalls,
/// - routes everything else through `primary_group` with UDP fail-closed `MATCH,REJECT`.
pub fn apply_safe_global_rules_to_mapping(
    map: &mut Mapping,
    primary_group: &str,
    user_rules: &[UserRule],
) {
    let mut providers = Mapping::new();
    let mut rules: Vec<Value> = Vec::new();

    // Private / LAN / Captive / NTP domain inline radix trie -> DIRECT
    let mut direct_domains: Vec<String> = Vec::with_capacity(
        LAN_PRIVATE_DOMAINS.len() + CAPTIVE_PORTAL_DOMAINS.len() + NTP_DIRECT_DOMAINS.len(),
    );
    for d in LAN_PRIVATE_DOMAINS {
        direct_domains.push(format!("+.{d}"));
    }
    for d in CAPTIVE_PORTAL_DOMAINS {
        direct_domains.push(format!("+.{d}"));
    }
    for d in NTP_DIRECT_DOMAINS {
        direct_domains.push(format!("+.{d}"));
    }
    let mut dom_entry = Mapping::new();
    dom_entry.insert("type".into(), "inline".into());
    dom_entry.insert("behavior".into(), "domain".into());
    dom_entry.insert(
        "payload".into(),
        Value::Sequence(direct_domains.into_iter().map(Value::String).collect()),
    );
    providers.insert("orbsi_global_direct_domains".into(), Value::Mapping(dom_entry));

    let mut cidr_entry = Mapping::new();
    cidr_entry.insert("type".into(), "inline".into());
    cidr_entry.insert("behavior".into(), "ipcidr".into());
    cidr_entry.insert(
        "payload".into(),
        Value::Sequence(
            LAN_DIRECT_CIDRS
                .iter()
                .map(|c| Value::String((*c).into()))
                .collect(),
        ),
    );
    providers.insert("orbsi_private_cidr".into(), Value::Mapping(cidr_entry));

    // Also mirror MetaCubeX offline private_domain & private_ip so full private sets bypass Global.
    for (name, behavior, rel) in [
        ("private_domain", "domain", "geosite/private.mrs"),
        ("private_ip", "ipcidr", "geoip/private.mrs"),
    ] {
        let mut entry = Mapping::new();
        entry.insert("type".into(), "http".into());
        entry.insert("behavior".into(), behavior.into());
        entry.insert("format".into(), "mrs".into());
        entry.insert(
            "url".into(),
            format!("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{rel}")
                .into(),
        );
        entry.insert("interval".into(), Value::Number(86400.into()));
        providers.insert(name.into(), Value::Mapping(entry));
    }

    rules.push(Value::String("RULE-SET,private_domain,DIRECT".into()));
    rules.push(Value::String("RULE-SET,orbsi_global_direct_domains,DIRECT".into()));
    rules.push(Value::String("RULE-SET,private_ip,DIRECT,no-resolve".into()));
    rules.push(Value::String("RULE-SET,orbsi_private_cidr,DIRECT,no-resolve".into()));

    // Global QUIC UDP/443 block + primary proxy + UDP fail-closed guard.
    rules.push(Value::String("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".into()));
    rules.push(Value::String(format!("MATCH,{primary_group}")));
    rules.push(Value::String("MATCH,REJECT".into()));

    map.insert(Value::String("rule-providers".into()), Value::Mapping(providers));
    map.remove(Value::String("sub-rules".into()));
    map.insert(Value::String("rules".into()), Value::Sequence(rules));

    // In Global mode, UserRules route Proxy/Ai onto `primary_group` (no AI split in Global) while
    // preserving user Direct/Reject overrides cleanly.
    prepend_user_rules_to_mapping(map, user_rules, primary_group, None);
}

/// Hardens subscription-bundled rules when `use_global_rules == false`:
/// 1. Removes dangling `RULE-SET,<removed>,...` references after stripping `type: file` providers
///    so Mihomo never fails startup with `rule-set [...] not found`.
/// 2. Injects O(1) QUIC UDP/443 REJECT guards and UDP fail-closed REJECT guards around proxied
///    rules so airport-rule mode never suffers QUIC-over-TUIC/Hysteria2 drops or silent UDP IP leaks.
pub fn harden_subscription_rules(map: &mut Mapping, stripped_providers: &HashSet<String>) {
    let mut sub_rules = match map.remove(Value::String("sub-rules".into())) {
        Some(Value::Mapping(m)) => m,
        _ => Mapping::new(),
    };

    if !stripped_providers.is_empty() {
        for v in sub_rules.values_mut() {
            if let Value::Sequence(seq) = v {
                prune_stripped_rule_sets(seq, stripped_providers);
            }
        }
        if let Some(Value::Sequence(rules)) = map.get_mut(Value::String("rules".into())) {
            prune_stripped_rule_sets(rules, stripped_providers);
        }
    }

    if let Some(Value::Sequence(rules)) = map.get_mut(Value::String("rules".into())) {
        let hardened = harden_subscription_rule_seq(rules, &mut sub_rules);
        *rules = hardened;
    }

    if !sub_rules.is_empty() {
        map.insert(Value::String("sub-rules".into()), Value::Mapping(sub_rules));
    }
}

fn rule_references_any_provider(rule: &str, removed: &HashSet<String>) -> bool {
    let trimmed = rule.trim();
    if let Some((head, rest)) = trimmed.split_once(',')
        && head.trim().eq_ignore_ascii_case("RULE-SET")
        && let Some((name, _)) = rest.split_once(',')
    {
        return removed.contains(name.trim());
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let rest = &trimmed[i + 1..];
            if rest.len() > 9
                && rest[..9].eq_ignore_ascii_case("RULE-SET,")
                && let Some(close_rel) = rest.find(')')
            {
                let inner = &rest[9..close_rel];
                let name = inner.split(',').next().unwrap_or("").trim();
                if removed.contains(name) {
                    return true;
                }
            }
        }
        let Some(ch) = trimmed[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
    }
    false
}

fn prune_stripped_rule_sets(seq: &mut Vec<Value>, removed: &HashSet<String>) {
    seq.retain(|item| {
        item.as_str()
            .is_none_or(|s| !rule_references_any_provider(s, removed))
    });
}

fn subscription_proxied_parts(rule: &str) -> Option<(&str, &str, &str)> {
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
    let target = action.trim();
    if target.is_empty()
        || target.eq_ignore_ascii_case("DIRECT")
        || target.eq_ignore_ascii_case("REJECT")
        || target.eq_ignore_ascii_case("REJECT-DROP")
        || target.eq_ignore_ascii_case("PASS")
        || target.eq_ignore_ascii_case("COMPATIBLE")
    {
        return None;
    }
    Some((prefix, target, flags))
}

fn harden_subscription_rule_seq(rules: &[Value], sub_rules: &mut Mapping) -> Vec<Value> {
    let mut out = Vec::with_capacity(rules.len() + 16);
    let mut i = 0;
    while i < rules.len() {
        let Some(s) = rules[i].as_str().map(str::trim) else {
            out.push(rules[i].clone());
            i += 1;
            continue;
        };

        // Already a bare `MATCH,<proxy>`? Guard QUIC UDP/443 right before it and UDP fail-closed after.
        if let Some((prefix, _target, flags)) = subscription_proxied_parts(s)
            && prefix.eq_ignore_ascii_case("MATCH")
        {
            out.push(Value::String("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".into()));
            out.push(Value::String(s.to_owned()));
            // Avoid duplicate trailing MATCH,REJECT if already present right after.
            let next_is_match_reject = rules
                .get(i + 1)
                .and_then(Value::as_str)
                .is_some_and(|n| n.trim().eq_ignore_ascii_case("MATCH,REJECT"));
            if !next_is_match_reject {
                out.push(Value::String(udp_fail_closed_guard(prefix, flags)));
            }
            i += 1;
            continue;
        }

        // Group contiguous non-MATCH proxied rules so we emit one O(1) QUIC SUB-RULE ahead of them.
        if subscription_proxied_parts(s).is_some() {
            let mut run_quic: Vec<Value> = Vec::new();
            let mut run_rules: Vec<Value> = Vec::new();
            while i < rules.len() {
                let Some(cur) = rules[i].as_str().map(str::trim) else {
                    break;
                };
                let Some((prefix, _target, flags)) = subscription_proxied_parts(cur) else {
                    break;
                };
                if prefix.eq_ignore_ascii_case("MATCH") {
                    break;
                }
                if !prefix_already_udp_scoped(prefix) {
                    run_quic.push(Value::String(format!("{prefix},REJECT{flags}")));
                }
                run_rules.push(Value::String(cur.to_owned()));
                let guard = udp_fail_closed_guard(prefix, flags);
                let next_already_guard = rules
                    .get(i + 1)
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(&guard));
                if !next_already_guard {
                    run_rules.push(Value::String(guard));
                }
                i += 1;
            }
            emit_quic_guard_for_predicates(&mut out, sub_rules, run_quic);
            out.extend(run_rules);
            continue;
        }

        out.push(Value::String(s.to_owned()));
        i += 1;
    }
    out
}

fn emit_quic_guard_for_predicates(
    out: &mut Vec<Value>,
    sub_rules: &mut Mapping,
    quic_inner: Vec<Value>,
) {
    if quic_inner.is_empty() {
        return;
    }
    if quic_inner.len() == 1
        && let Some(single) = quic_inner[0].as_str()
        && let Some(pred) = strip_reject_action(single)
    {
        out.push(Value::String(quic_udp443_reject_rule(&pred)));
        return;
    }
    let sub_name = next_unique_key(sub_rules, "orbsi_quic");
    sub_rules.insert(Value::String(sub_name.clone()), Value::Sequence(quic_inner));
    out.push(Value::String(format!(
        "SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),{sub_name}"
    )));
}

fn strip_reject_action(rule: &str) -> Option<String> {
    let trimmed = rule.trim();
    if let Some(head) = trimmed.strip_suffix(",REJECT,no-resolve") {
        Some(format!("{head},no-resolve"))
    } else {
        trimmed.strip_suffix(",REJECT").map(str::to_string)
    }
}

fn quic_udp443_reject_rule(pred_with_flags: &str) -> String {
    let trimmed = pred_with_flags.trim();
    if trimmed.eq_ignore_ascii_case("MATCH") {
        return "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string();
    }
    if let Some(inner) = trimmed
        .strip_prefix("AND,(")
        .or_else(|| trimmed.strip_prefix("and,("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return format!("AND,((NETWORK,UDP),(DST-PORT,443),{inner}),REJECT");
    }
    format!("AND,((NETWORK,UDP),(DST-PORT,443),({trimmed})),REJECT")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleOutlet {
    Proxy,
    Ai,
}

const MIN_INLINE_RUN: usize = 4;

struct RuleCompiler<'a> {
    primary_group: &'a str,
    ai_group: Option<&'a str>,
    block_ads: bool,
    providers: &'a mut Mapping,
    sub_rules: &'a mut Mapping,
    ai_meta: &'a mut CompiledAiMeta,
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

    fn provider_is_domain_behavior(&self, provider_name: &str) -> bool {
        self.providers
            .get(Value::String(provider_name.to_string()))
            .and_then(Value::as_mapping)
            .and_then(|pm| pm.get(Value::String("behavior".into())))
            .and_then(Value::as_str)
            .is_some_and(|b| b.eq_ignore_ascii_case("domain"))
    }

    fn record_ai_rule(&mut self, prefix: &str) {
        if let Some((kind, arg)) = prefix.split_once(',') {
            let k = kind.trim();
            let a = arg.trim();
            if k.eq_ignore_ascii_case("DOMAIN-SUFFIX") && !a.is_empty() {
                self.ai_meta.domains.push(format!("+.{a}"));
            } else if k.eq_ignore_ascii_case("DOMAIN") && !a.is_empty() {
                self.ai_meta.domains.push(a.to_string());
            } else if k.eq_ignore_ascii_case("RULE-SET")
                && !a.is_empty()
                && self.provider_is_domain_behavior(a)
                && !self.ai_meta.domain_rule_sets.iter().any(|r| r == a)
            {
                self.ai_meta.domain_rule_sets.push(a.to_string());
            } else if k.eq_ignore_ascii_case("DOMAIN-REGEX")
                && a.to_ascii_lowercase().contains("aiplatform")
            {
                self.ai_meta.has_vertex_ai_regex = true;
            }
        }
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
        let mut pending_quic: Vec<Value> = Vec::new();
        let mut pending_outlet: Vec<Value> = Vec::new();
        let mut i = 0;

        let flush_pending = |compiled: &mut Vec<Value>,
                             sub_rules: &mut Mapping,
                             pending_quic: &mut Vec<Value>,
                             pending_outlet: &mut Vec<Value>| {
            if !pending_quic.is_empty() {
                emit_quic_guard_for_predicates(
                    compiled,
                    sub_rules,
                    std::mem::take(pending_quic),
                );
            }
            if !pending_outlet.is_empty() {
                compiled.append(pending_outlet);
            }
        };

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

            // 1. Preserve & collapse explicit user-written UDP/443 QUIC REJECT `AND` runs.
            if allow_quic_subrule && extract_quic_udp443_reject(rule).is_some() {
                flush_pending(&mut compiled, self.sub_rules, &mut pending_quic, &mut pending_outlet);
                let mut j = i;
                let mut inner_rules = Vec::new();
                while j < raw_strs.len() {
                    if let Some(inner) = extract_quic_udp443_reject(raw_strs[j]) {
                        if !should_skip_process_rule(&attach_reject_action(inner), has_dedicated_ai)
                        {
                            inner_rules.push(Value::String(attach_reject_action(inner)));
                        }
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
                    let (resolved, outlet) = self.resolve_target(first_target);
                    if outlet == Some(RuleOutlet::Ai) {
                        self.ai_meta.domains.extend(entries.iter().cloned());
                    }
                    let base = if !allow_quic_subrule && first_target == "REJECT" {
                        "orbsi_quic_domains"
                    } else if first_target == "AI" {
                        "orbsi_ai_domains"
                    } else if first_target == "DIRECT" {
                        "orbsi_direct_domains"
                    } else {
                        "orbsi_domains"
                    };
                    let prov_name = self.alloc_unique_provider(base, "domain", entries);
                    let target = if outlet.is_some() { resolved } else { first_target };
                    let prefix = format!("RULE-SET,{prov_name}");
                    if outlet.is_some() {
                        if allow_quic_subrule {
                            pending_quic.push(Value::String(format!("{prefix},REJECT")));
                        }
                        pending_outlet.push(Value::String(format!("{prefix},{target}")));
                        pending_outlet.push(Value::String(udp_fail_closed_guard(&prefix, "")));
                    } else {
                        flush_pending(
                            &mut compiled,
                            self.sub_rules,
                            &mut pending_quic,
                            &mut pending_outlet,
                        );
                        compiled.push(Value::String(format!("{prefix},{target}")));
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
                    if outlet.is_some() {
                        if allow_quic_subrule {
                            pending_quic.push(Value::String(format!(
                                "{prefix},REJECT{first_flags}"
                            )));
                        }
                        pending_outlet.push(Value::String(format!("{prefix},{target}{first_flags}")));
                        pending_outlet.push(Value::String(udp_fail_closed_guard(
                            &prefix,
                            first_flags,
                        )));
                    } else {
                        flush_pending(
                            &mut compiled,
                            self.sub_rules,
                            &mut pending_quic,
                            &mut pending_outlet,
                        );
                        compiled.push(Value::String(format!("{prefix},{target}{first_flags}")));
                    }
                    i = j;
                    continue;
                }
            }

            // 4. Single rule compilation with optional DOMAIN-REGEX suffix pre-filter,
            //    auto-derived QUIC UDP/443 REJECT, and UDP fail-closed guard.
            let Some((prefix, outlet, flags)) = outlet_action(rule) else {
                flush_pending(&mut compiled, self.sub_rules, &mut pending_quic, &mut pending_outlet);
                compiled.push(Value::String(rule.to_owned()));
                i += 1;
                continue;
            };
            if outlet == RuleOutlet::Ai {
                self.record_ai_rule(prefix);
            }
            let target = match outlet {
                RuleOutlet::Proxy => self.primary_group,
                RuleOutlet::Ai => self.ai_group.unwrap_or(self.primary_group),
            };
            let opt_prefix = prefilter_domain_regex(prefix);
            let eff_prefix = opt_prefix.as_deref().unwrap_or(prefix);

            if eff_prefix.eq_ignore_ascii_case("MATCH") {
                flush_pending(&mut compiled, self.sub_rules, &mut pending_quic, &mut pending_outlet);
                if allow_quic_subrule {
                    compiled.push(Value::String("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".into()));
                }
                compiled.push(Value::String(format!("{eff_prefix},{target}{flags}")));
                compiled.push(Value::String(udp_fail_closed_guard(eff_prefix, flags)));
            } else {
                if allow_quic_subrule && !prefix_already_udp_scoped(eff_prefix) {
                    pending_quic.push(Value::String(format!("{eff_prefix},REJECT{flags}")));
                }
                pending_outlet.push(Value::String(format!("{eff_prefix},{target}{flags}")));
                pending_outlet.push(Value::String(udp_fail_closed_guard(eff_prefix, flags)));
            }
            i += 1;
        }
        flush_pending(&mut compiled, self.sub_rules, &mut pending_quic, &mut pending_outlet);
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
    while let Some(pos) = rem.rfind("\\.") {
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

/// True ONLY when `prefix` itself already guarantees `NETWORK == UDP` (never for `NOT` or `OR`).
fn prefix_already_udp_scoped(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if trimmed.eq_ignore_ascii_case("NETWORK,UDP") {
        return true;
    }
    if let Some(inner) = trimmed
        .strip_prefix("AND,(")
        .or_else(|| trimmed.strip_prefix("and,("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return inner.contains("(NETWORK,UDP)") || inner.contains("(network,udp)");
    }
    false
}

fn udp_fail_closed_guard(prefix: &str, flags: &str) -> String {
    if prefix.eq_ignore_ascii_case("MATCH") || prefix_already_udp_scoped(prefix) {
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
    // Also inspect single-nested QUIC rules like `AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT`.
    if let Some(inner) = extract_quic_udp443_reject(rule) {
        return should_skip_process_rule(&attach_reject_action(inner), has_dedicated_ai);
    }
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

fn is_leading_lan_direct_rule(rule: &str) -> bool {
    let s = rule.trim();
    let is_direct = s.ends_with(",DIRECT") || s.ends_with(",DIRECT,no-resolve");
    if !is_direct {
        return false;
    }
    s.starts_with("RULE-SET,private_domain,")
        || s.starts_with("RULE-SET,private_ip,")
        || s.starts_with("RULE-SET,orbsi_private_cidr,")
        || s.starts_with("RULE-SET,orbsi_direct_domains,")
        || s.starts_with("RULE-SET,orbsi_global_direct_domains,")
        || s.starts_with("IP-CIDR,127.")
        || s.starts_with("IP-CIDR,10.")
        || s.starts_with("IP-CIDR,100.64.")
        || s.starts_with("IP-CIDR,169.254.")
        || s.starts_with("IP-CIDR,172.16.")
        || s.starts_with("IP-CIDR,192.168.")
        || s.starts_with("IP-CIDR,0.0.0.0/8,")
        || s.starts_with("IP-CIDR,224.")
        || s.starts_with("IP-CIDR,240.")
        || s.starts_with("IP-CIDR,255.255.255.255/32,")
        || s.starts_with("IP-CIDR6,::1/128,")
        || s.starts_with("IP-CIDR6,fc00::/7,")
        || s.starts_with("IP-CIDR6,fe80::/10,")
        || s.starts_with("IP-CIDR6,ff00::/8,")
}

/// Inserts structured user override rules above managed rules so they take precedence over both
/// built-in `global-rules.yaml` and subscription rules:
/// - `Proxy`/`Ai` UserRules always get an immediate QUIC UDP/443 `REJECT` guard ahead of them AND
///   a UDP fail-closed `REJECT` guard behind them (so 1-click rules never bypass QUIC hardening).
/// - `ProcessName` rules targeting `Proxy`/`Ai` are placed right AFTER the leading LAN/private
///   `DIRECT` block so e.g. `PROCESS-NAME,Cursor,AI` never hijacks `localhost` / local MCP servers.
pub fn prepend_user_rules_to_mapping(
    map: &mut Mapping,
    user_rules: &[UserRule],
    primary_group: &str,
    ai_group: Option<&str>,
) {
    if user_rules.is_empty() {
        return;
    }
    let mut top_rules: Vec<Value> = Vec::with_capacity(user_rules.len() * 3);
    let mut post_lan_proc_rules: Vec<Value> = Vec::new();
    for rule in user_rules {
        if !rule.enabled {
            continue;
        }
        let raw = rule.to_mihomo_rule();
        let target_vec = if rule.kind == UserRuleKind::ProcessName
            && matches!(rule.action, UserRuleAction::Proxy | UserRuleAction::Ai)
        {
            &mut post_lan_proc_rules
        } else {
            &mut top_rules
        };
        if let Some((prefix, outlet, flags)) = outlet_action(&raw) {
            let target = match outlet {
                RuleOutlet::Proxy => primary_group,
                RuleOutlet::Ai => ai_group.unwrap_or(primary_group),
            };
            target_vec.push(Value::String(quic_udp443_reject_rule(&format!(
                "{prefix}{flags}"
            ))));
            target_vec.push(Value::String(format!("{prefix},{target}{flags}")));
            target_vec.push(Value::String(udp_fail_closed_guard(prefix, flags)));
        } else {
            target_vec.push(Value::String(raw));
        }
    }
    let key = Value::String("rules".into());
    if let Some(Value::Sequence(existing)) = map.get_mut(&key) {
        if post_lan_proc_rules.is_empty() {
            top_rules.append(existing);
            *existing = top_rules;
        } else {
            let lan_prefix_len = existing
                .iter()
                .take_while(|v| v.as_str().is_some_and(is_leading_lan_direct_rule))
                .count();
            let mut merged = Vec::with_capacity(
                top_rules.len() + existing.len() + post_lan_proc_rules.len(),
            );
            merged.extend(top_rules);
            merged.extend(existing.drain(..lan_prefix_len));
            merged.extend(post_lan_proc_rules);
            merged.append(existing);
            *existing = merged;
        }
    } else {
        top_rules.extend(post_lan_proc_rules);
        map.insert(key, Value::Sequence(top_rules));
    }
}

/// Result of simulating how Orbsi's active routing & DNS policy handles a given domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRouteSimulation {
    pub host: String,
    pub outlet: String,
    pub is_ai: bool,
    pub is_direct: bool,
    pub is_reject: bool,
    pub matched_rule: String,
    pub dns_policy: String,
    pub quic_blocked: bool,
}

fn sim_domain_matches(host: &str, rule_domain: &str, suffix_match: bool) -> bool {
    let h = host.trim_end_matches('.');
    let r = rule_domain.trim_end_matches('.');
    if h.eq_ignore_ascii_case(r) {
        return true;
    }
    suffix_match
        && h.len() > r.len()
        && h.as_bytes()[h.len() - r.len() - 1] == b'.'
        && h[h.len() - r.len()..].eq_ignore_ascii_case(r)
}

/// Offline, instant, SSOT-aligned route simulator for the Diagnostics "规则测试" tool.
/// Mirrors Orbsi's live rule precedence: Direct/Global mode -> enabled UserRules -> LAN/Captive/NTP
/// -> built-in `DEFAULT_GLOBAL_RULES_YAML` explicit rules & Vertex AI regex -> fallback rulesets.
pub fn simulate_domain_route(
    raw_input: &str,
    settings: &crate::config::AppSettings,
    has_ai_outlet: bool,
) -> Result<DomainRouteSimulation, String> {
    use crate::config::{ProxyMode, UserRuleAction, UserRuleKind};
    let trimmed = raw_input.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_start_matches("*.")
        .trim_start_matches("+.")
        .trim_matches('.');
    let host = stripped
        .rsplit_once(':')
        .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(stripped)
        .to_string();
    if host.is_empty()
        || host.contains(' ')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("请输入有效域名（例如 gemini.google.com 或 api.anthropic.com）".to_string());
    }

    let direct_dns = if settings.override_dns {
        "国内加密 DoH (DIRECT)"
    } else {
        "本地 DHCP / 国内 DNS (DIRECT)"
    };
    let proxy_dns = "代理 TCP DNS (日常主节点)";
    let ai_dns = if has_ai_outlet {
        "AI 专线 TCP DNS (Orbsi-AI)"
    } else {
        proxy_dns
    };

    if settings.mode == ProxyMode::Direct {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "全局直连模式".into(),
            dns_policy: direct_dns.into(),
            quic_blocked: false,
        });
    }

    if sim_domain_matches(&host, "ts.net", true) {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "内网组网 · ts.net".into(),
            dns_policy: "Tailscale MagicDNS (100.100.100.100#DIRECT)".into(),
            quic_blocked: false,
        });
    }
    if LAN_PRIVATE_DOMAINS
        .iter()
        .any(|d| sim_domain_matches(&host, d, true))
    {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "局域网 / 内网域名".into(),
            dns_policy: "本机局域网 DHCP DNS (Real-IP)".into(),
            quic_blocked: false,
        });
    }
    if CAPTIVE_PORTAL_DOMAINS
        .iter()
        .any(|d| sim_domain_matches(&host, d, true))
    {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "Captive Portal / 网络连通性探针".into(),
            dns_policy: "本机 DHCP DNS (Real-IP)".into(),
            quic_blocked: false,
        });
    }
    if NTP_DIRECT_DOMAINS
        .iter()
        .any(|d| sim_domain_matches(&host, d, true))
    {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "系统时间同步 (NTP)".into(),
            dns_policy: direct_dns.into(),
            quic_blocked: false,
        });
    }

    for r in &settings.user_rules {
        if !r.enabled {
            continue;
        }
        let matched = match r.kind {
            UserRuleKind::Domain => sim_domain_matches(&host, &r.value, false),
            UserRuleKind::DomainSuffix => sim_domain_matches(&host, &r.value, true),
            UserRuleKind::ProcessName | UserRuleKind::IpCidr => false,
        };
        if matched {
            let (outlet, is_ai, is_direct, is_reject, dns, quic) = match r.action {
                UserRuleAction::Direct => ("直连 (DIRECT)", false, true, false, direct_dns, false),
                UserRuleAction::Reject => ("拦截 (REJECT)", false, false, true, "已拦截", true),
                UserRuleAction::Proxy => ("日常代理 (PROXY)", false, false, false, proxy_dns, true),
                UserRuleAction::Ai => {
                    if settings.mode == ProxyMode::Rule && has_ai_outlet {
                        ("AI 专线 (Orbsi-AI)", true, false, false, ai_dns, true)
                    } else {
                        ("日常代理 (PROXY)", false, false, false, proxy_dns, true)
                    }
                }
            };
            return Ok(DomainRouteSimulation {
                host,
                outlet: outlet.into(),
                is_ai,
                is_direct,
                is_reject,
                matched_rule: format!("自定义规则 · {} ({})", r.kind.mihomo_prefix(), r.value),
                dns_policy: dns.into(),
                quic_blocked: quic,
            });
        }
    }

    if settings.mode == ProxyMode::Global {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "日常代理 (安全全局模式)".into(),
            is_ai: false,
            is_direct: false,
            is_reject: false,
            matched_rule: "Safe Global · MATCH".into(),
            dns_policy: proxy_dns.into(),
            quic_blocked: true,
        });
    }

    if !settings.use_global_rules {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "由机场订阅自带规则决定".into(),
            is_ai: false,
            is_direct: false,
            is_reject: false,
            matched_rule: "已关闭内置全局规则（使用订阅规则）".into(),
            dns_policy: if settings.override_dns {
                proxy_dns.into()
            } else {
                "订阅自带 DNS（已防漏加固）".into()
            },
            quic_blocked: true,
        });
    }

    let is_vertex_regional = host.ends_with("-aiplatform.googleapis.com")
        || host.ends_with(".aiplatform.googleapis.com")
        || host == "aiplatform.googleapis.com";
    if is_vertex_regional {
        return Ok(DomainRouteSimulation {
            host,
            outlet: if has_ai_outlet {
                "AI 专线 (Orbsi-AI)".into()
            } else {
                "日常代理 (PROXY)".into()
            },
            is_ai: has_ai_outlet,
            is_direct: false,
            is_reject: false,
            matched_rule: "内置 AI 规则 · Vertex AI 区域端点正则".into(),
            dns_policy: ai_dns.into(),
            quic_blocked: true,
        });
    }

    for line in DEFAULT_GLOBAL_RULES_YAML.lines() {
        let trimmed_line = line.trim();
        let Some(rule) = trimmed_line
            .strip_prefix("- ")
            .map(str::trim)
            .map(|s| s.trim_matches('\''))
            .map(|s| s.trim_matches('"'))
        else {
            continue;
        };
        let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0];
        let val = parts[1];
        let target = parts[2];
        let hit = if kind.eq_ignore_ascii_case("DOMAIN") {
            sim_domain_matches(&host, val, false)
        } else if kind.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
            sim_domain_matches(&host, val, true)
        } else {
            false
        };
        if !hit {
            continue;
        }
        if target == "REJECT" {
            return Ok(DomainRouteSimulation {
                host,
                outlet: "拦截 (REJECT)".into(),
                is_ai: false,
                is_direct: false,
                is_reject: true,
                matched_rule: format!("内置规则 · {kind} ({val})"),
                dns_policy: "已拦截".into(),
                quic_blocked: true,
            });
        }
        if target == "DIRECT" {
            return Ok(DomainRouteSimulation {
                host,
                outlet: "直连 (DIRECT)".into(),
                is_ai: false,
                is_direct: true,
                is_reject: false,
                matched_rule: format!("内置直连 · {kind} ({val})"),
                dns_policy: direct_dns.into(),
                quic_blocked: false,
            });
        }
        if target == "AI" {
            return Ok(DomainRouteSimulation {
                host,
                outlet: if has_ai_outlet {
                    "AI 专线 (Orbsi-AI)".into()
                } else {
                    "日常代理 (PROXY)".into()
                },
                is_ai: has_ai_outlet,
                is_direct: false,
                is_reject: false,
                matched_rule: format!("内置 AI 生态 · {kind} ({val})"),
                dns_policy: ai_dns.into(),
                quic_blocked: true,
            });
        }
        if target == "PROXY" {
            return Ok(DomainRouteSimulation {
                host,
                outlet: "日常代理 (PROXY)".into(),
                is_ai: false,
                is_direct: false,
                is_reject: false,
                matched_rule: format!("内置海外规则 · {kind} ({val})"),
                dns_policy: proxy_dns.into(),
                quic_blocked: true,
            });
        }
    }

    if host.ends_with(".cn") {
        return Ok(DomainRouteSimulation {
            host,
            outlet: "直连 (DIRECT)".into(),
            is_ai: false,
            is_direct: true,
            is_reject: false,
            matched_rule: "规则集 · cn_domain (.cn)".into(),
            dns_policy: direct_dns.into(),
            quic_blocked: false,
        });
    }

    Ok(DomainRouteSimulation {
        host,
        outlet: "日常代理（若命中 cn_domain / cn_ip 则直连）".into(),
        is_ai: false,
        is_direct: false,
        is_reject: false,
        matched_rule: "由 .mrs 规则集判定（cn/apple_cn/microsoft_cn 直连，其余兜底代理）".into(),
        dns_policy: proxy_dns.into(),
        quic_blocked: true,
    })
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
        let ai_meta = apply_global_rules_to_mapping(&mut map, DEFAULT_GLOBAL_RULES_YAML, "节点选择")
            .expect("default global rules should parse cleanly");

        let rules = map
            .get(Value::String("rules".into()))
            .and_then(|v| v.as_sequence())
            .expect("rules sequence");
        // Compact compiled rule list (inline domain/CIDR radix tries + auto-derived QUIC SUB-RULEs)
        assert!(rules.len() < 45, "compiled rules should stay compact: {}", rules.len());
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_domains,节点选择")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_cidr,节点选择,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_private_cidr,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_direct_domains,DIRECT")));
        assert!(rules.iter().any(|v| {
            v.as_str() == Some("SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),orbsi_quic")
        }));
        assert!(rules.iter().any(|v| v.as_str() == Some("MATCH,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,ads,REJECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,microsoft_cn,DIRECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,steam_cn,DIRECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,cn_domain,DIRECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,cn_ip,DIRECT")));

        let ai_doms = inline_payload(&map, "orbsi_ai_domains");
        assert!(ai_doms.contains(&"+.claude.ai"));
        assert!(ai_doms.contains(&"+.openai.com"));
        assert!(ai_doms.contains(&"+.githubcopilot.com"));
        assert!(ai_doms.contains(&"+.waa-pa.clients6.google.com"));
        assert!(ai_doms.contains(&"+.cloudcode-pa.googleapis.com"));
        assert!(ai_doms.contains(&"+.copilot.microsoft.com"));
        assert!(ai_doms.contains(&"+.clerk.com"));
        assert!(ai_doms.contains(&"+.link.com"));
        // CompiledAiMeta stays 100% SSOT with compiled inline AI domains & rule-sets
        assert_eq!(ai_meta.domains.len(), ai_doms.len());
        assert!(ai_meta.domain_rule_sets.iter().any(|r| r == "openai"));
        assert!(ai_meta.domain_rule_sets.iter().any(|r| r == "anthropic"));
        assert!(ai_meta.has_vertex_ai_regex);

        let ai_cidrs = inline_payload(&map, "orbsi_ai_cidr");
        assert!(ai_cidrs.contains(&"160.79.104.0/21"));
        let priv_cidrs = inline_payload(&map, "orbsi_private_cidr");
        assert!(priv_cidrs.contains(&"0.0.0.0/8"));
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
        assert!(providers.contains_key(Value::String("microsoft_cn".into())));
        assert!(providers.contains_key(Value::String("steam_cn".into())));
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
    fn dedicated_ai_group_auto_derives_quic_subrules_with_zero_ssot_drift() {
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
        // Auto-derived QUIC sub-rule sits right ahead of `orbsi_ai_domains` and reuses the EXACT
        // same `orbsi_ai_domains`, `orbsi_ai_cidr`, `openai`, `anthropic` providers (0% drift!).
        let quic_ai_idx = compiled
            .iter()
            .position(|v| {
                v.as_str() == Some("SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),orbsi_quic")
            })
            .expect("auto-derived AI QUIC sub-rule");
        assert!(quic_ai_idx < ai_idx);
        let quic_sub = map["sub-rules"]["orbsi_quic"].as_sequence().unwrap();
        assert!(quic_sub
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_domains,REJECT")));
        assert!(quic_sub
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,orbsi_ai_cidr,REJECT,no-resolve")));
        assert!(quic_sub
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,openai,REJECT")));
        assert!(quic_sub
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,anthropic,REJECT")));
        assert!(quic_sub.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.contains("aiplatform\\.googleapis\\.com") && s.ends_with(",REJECT"))
        }));

        #[cfg(not(target_os = "android"))]
        {
            let expected_codex = if cfg!(windows) {
                "PROCESS-NAME,codex.exe,Orbsi-AI"
            } else {
                "PROCESS-NAME,codex,Orbsi-AI"
            };
            assert!(compiled.iter().any(|v| v.as_str() == Some(expected_codex)));
        }

        // Daily overseas QUIC 443 rejection sits after Steam/Apple/Microsoft CN DIRECT and before google PROXY.
        let steam_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("RULE-SET,steam_cn,DIRECT"))
            .expect("steam_cn DIRECT rule");
        let daily_quic_idx = compiled
            .iter()
            .position(|v| {
                v.as_str() == Some("SUB-RULE,(AND,((NETWORK,UDP),(DST-PORT,443))),orbsi_quic_2")
            })
            .expect("daily overseas QUIC sub-rule");
        let google_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("RULE-SET,google,日常节点"))
            .expect("google daily proxy rule");
        assert!(steam_idx < daily_quic_idx && daily_quic_idx < google_idx);

        // Fallback QUIC 443 rejection sits strictly after CN DIRECT and right before MATCH,日常节点.
        let cn_ip_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("RULE-SET,cn_ip,DIRECT"))
            .expect("cn_ip DIRECT rule");
        let fallback_quic_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"))
            .expect("unlisted overseas QUIC fallback guard");
        let match_idx = compiled
            .iter()
            .position(|v| v.as_str() == Some("MATCH,日常节点"))
            .expect("MATCH daily proxy rule");
        assert!(cn_ip_idx < fallback_quic_idx && fallback_quic_idx < match_idx);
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

        // User rules: Direct/Proxy/Ai Domain rules prepend with QUIC 443 + UDP guards;
        // ProcessName Proxy/Ai rules sit AFTER leading LAN DIRECT so localhost/MCP stays DIRECT.
        let user_rules = vec![
            UserRule::new(UserRuleKind::DomainSuffix, "corp.local.test", UserRuleAction::Direct)
                .unwrap(),
            UserRule::new(UserRuleKind::Domain, "special.example.com", UserRuleAction::Proxy)
                .unwrap(),
            UserRule::new(UserRuleKind::DomainSuffix, "custom-ai.example.com", UserRuleAction::Ai)
                .unwrap(),
            UserRule::new(UserRuleKind::ProcessName, "Cursor", UserRuleAction::Ai).unwrap(),
        ];
        prepend_user_rules_to_mapping(&mut map, &user_rules, "Orbsi", Some("Orbsi-AI"));
        let updated = map["rules"].as_sequence().unwrap();
        assert_eq!(updated[0].as_str(), Some("DOMAIN-SUFFIX,corp.local.test,DIRECT"));
        assert_eq!(
            updated[1].as_str(),
            Some("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,special.example.com)),REJECT")
        );
        assert_eq!(updated[2].as_str(), Some("DOMAIN,special.example.com,Orbsi"));
        assert_eq!(
            updated[3].as_str(),
            Some("AND,((NETWORK,UDP),(DOMAIN,special.example.com)),REJECT")
        );
        assert_eq!(
            updated[4].as_str(),
            Some("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,custom-ai.example.com)),REJECT")
        );
        assert_eq!(
            updated[5].as_str(),
            Some("DOMAIN-SUFFIX,custom-ai.example.com,Orbsi-AI")
        );
        assert_eq!(
            updated[6].as_str(),
            Some("AND,((NETWORK,UDP),(DOMAIN-SUFFIX,custom-ai.example.com)),REJECT")
        );
        // Cursor ProcessName rule must come AFTER private_ip & orbsi_private_cidr DIRECT rules!
        let priv_cidr_idx = updated
            .iter()
            .position(|v| v.as_str() == Some("RULE-SET,orbsi_private_cidr,DIRECT,no-resolve"))
            .expect("private cidr direct");
        let cursor_quic_idx = updated
            .iter()
            .position(|v| {
                v.as_str() == Some("AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Cursor)),REJECT")
            })
            .expect("cursor quic guard");
        let cursor_idx = updated
            .iter()
            .position(|v| v.as_str() == Some("PROCESS-NAME,Cursor,Orbsi-AI"))
            .expect("cursor ai rule");
        assert!(priv_cidr_idx < cursor_quic_idx && cursor_quic_idx < cursor_idx);
    }

    #[test]
    fn udp_fail_closed_guard_does_not_misclassify_not_or_rules() {
        assert_eq!(
            udp_fail_closed_guard("NOT,((NETWORK,UDP))", ""),
            "AND,((NETWORK,UDP),(NOT,((NETWORK,UDP)))),REJECT"
        );
        assert_eq!(
            udp_fail_closed_guard("OR,((NETWORK,UDP),(DST-PORT,80))", ""),
            "AND,((NETWORK,UDP),(OR,((NETWORK,UDP),(DST-PORT,80)))),REJECT"
        );
        assert_eq!(
            udp_fail_closed_guard("AND,((NETWORK,UDP),(DST-PORT,443))", ""),
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
        );
    }

    #[test]
    fn bom_and_crlf_do_not_block_default_template_upgrade() {
        let with_bom_crlf = format!(
            "\u{feff}{}",
            "rules:\n  - MATCH,PROXY\n".replace('\n', "\r\n")
        );
        assert!(!is_previous_unmodified_default(&with_bom_crlf));
        // Verify stripping BOM produces identical digest to bare content
        assert_eq!(
            sha256_hex("\u{feff}hello\r\n".trim_start_matches('\u{feff}').replace("\r\n", "\n").as_bytes()),
            sha256_hex(b"hello\n")
        );
    }

    #[test]
    fn disabled_user_rule_is_skipped_and_legacy_json_defaults_enabled_true() {
        use crate::config::{UserRule, UserRuleAction, UserRuleKind};
        // Legacy JSON without `enabled` field must default to `enabled: true`
        let legacy: UserRule = serde_json::from_str(
            r#"{"kind":"domain_suffix","value":"example.com","action":"direct"}"#,
        )
        .expect("deserialize legacy UserRule");
        assert!(legacy.enabled);

        let mut paused =
            UserRule::new(UserRuleKind::DomainSuffix, "paused.test", UserRuleAction::Direct)
                .unwrap();
        paused.enabled = false;
        let active =
            UserRule::new(UserRuleKind::Domain, "active.test", UserRuleAction::Reject).unwrap();

        let mut map: Mapping = serde_yaml_ng::from_str("rules:\n  - MATCH,Orbsi\n").unwrap();
        prepend_user_rules_to_mapping(&mut map, &[paused, active], "Orbsi", Some("Orbsi-AI"));
        let rules = map["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].as_str(), Some("DOMAIN,active.test,REJECT"));
        assert_eq!(rules[1].as_str(), Some("MATCH,Orbsi"));
    }

    #[test]
    fn simulate_domain_route_covers_ai_tailscale_user_rules_global_and_direct_modes() {
        use crate::config::{AppSettings, ProxyMode, UserRule, UserRuleAction, UserRuleKind};

        let mut settings = AppSettings::default();
        // 1. Built-in AI domain with dedicated AI outlet
        let claude = simulate_domain_route("https://api.anthropic.com/v1/messages", &settings, true)
            .expect("claude sim");
        assert_eq!(claude.host, "api.anthropic.com");
        assert!(claude.is_ai && !claude.is_direct && !claude.is_reject);
        assert!(claude.quic_blocked);
        assert!(claude.dns_policy.contains("AI"));

        // 2. Vertex AI regional regex
        let vertex = simulate_domain_route("us-central1-aiplatform.googleapis.com", &settings, true)
            .expect("vertex sim");
        assert!(vertex.is_ai);
        assert!(vertex.quic_blocked);

        // 3. Same AI domain without dedicated AI outlet routes to daily proxy
        let claude_shared = simulate_domain_route("api.anthropic.com", &settings, false).unwrap();
        assert!(!claude_shared.is_ai && !claude_shared.is_direct);
        assert!(claude_shared.quic_blocked);

        // 4. Tailscale MagicDNS & Captive Portal & LAN stay DIRECT even in Global mode
        let ts = simulate_domain_route("nas.tail12345.ts.net", &settings, true).unwrap();
        assert!(ts.is_direct && !ts.quic_blocked);
        assert!(ts.dns_policy.contains("100.100.100.100"));

        let captive = simulate_domain_route("captive.apple.com", &settings, true).unwrap();
        assert!(captive.is_direct && !captive.quic_blocked);

        // 5. Enabled vs paused UserRule precedence
        let mut override_rule =
            UserRule::new(UserRuleKind::DomainSuffix, "anthropic.com", UserRuleAction::Direct)
                .unwrap();
        settings.user_rules = vec![override_rule.clone()];
        let overridden = simulate_domain_route("api.anthropic.com", &settings, true).unwrap();
        assert!(overridden.is_direct && !overridden.is_ai);

        override_rule.enabled = false;
        settings.user_rules = vec![override_rule];
        let resumed = simulate_domain_route("api.anthropic.com", &settings, true).unwrap();
        assert!(resumed.is_ai && !resumed.is_direct);

        // 6. Safe Global mode
        settings.user_rules.clear();
        settings.mode = ProxyMode::Global;
        let global_site = simulate_domain_route("example.org", &settings, true).unwrap();
        assert!(!global_site.is_direct && !global_site.is_ai && global_site.quic_blocked);
        let global_ts = simulate_domain_route("box.ts.net", &settings, true).unwrap();
        assert!(global_ts.is_direct);

        // 7. Direct mode & invalid input
        settings.mode = ProxyMode::Direct;
        let direct_site = simulate_domain_route("api.anthropic.com", &settings, true).unwrap();
        assert!(direct_site.is_direct && !direct_site.quic_blocked);
        assert!(simulate_domain_route("   ", &settings, true).is_err());
        assert!(simulate_domain_route("not a domain!", &settings, true).is_err());
    }
}
