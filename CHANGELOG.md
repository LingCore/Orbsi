# Orbsi v0.2.9 · 2026-12-14

Orbsi 0.2.9 改进了附件下载兼容性，减少重连、切换节点或切换模式后出现的连接中断。

## 更新内容

- 修复部分附件和媒体文件在跳转到下载服务器后连接被关闭的问题。下载继续使用原有分流策略，保留浏览器的证书校验。
- 改进重连后的域名识别。当浏览器缓存的虚拟地址失效或已分配给其他域名时，内核可根据新的握手信息重新识别目标。
- 日常线路与 AI 专线共用同一节点时，切换其中一条线路不再误断另一条线路的连接。
- 在规则模式和全局模式之间切换时，清理需要更换出口的旧验证连接，减少浏览器继续沿用旧线路的情况。

以上改进自动生效，无需重新导入订阅。应用不附带节点或订阅服务。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.9-x64-setup.exe` | 安装版，可覆盖升级 |
| Windows x64 | `Orbsi-0.2.9-x64-portable.zip` | 便携版，升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.9-android-arm64-v8a.apk` | 沿用正式版签名，可覆盖升级 |
| macOS Apple Silicon | `Orbsi-0.2.9-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证 |

下载后可使用 `SHA256SUMS.txt` 校验文件。

# Orbsi v0.2.8 · 2026-12-14

Orbsi 0.2.8 改进了节点测速。Windows 和 macOS 现在可以在代理异常时自动复查连接，并支持一键导出脱敏日志。

## 更新内容

- 节点测速超时后会换一个目标复测，减少单个测速服务不可用造成的误判。
- 桌面端在整批节点测速超时或代理请求反复超时时，会清理 DNS 缓存并复查当前节点。物理网络可用且复查仍超时，会尝试重新连接。
- Windows 启动时会核对虚拟网卡是否就绪。桌面端在系统唤醒后也会检查隧道状态。
- 桌面端可在测速异常提示、偏好设置或诊断页点击「导出日志 ZIP」。退出或重启后仍可导出近期记录。
- 复制的诊断摘要不再列出访问目标和内核日志原文。

## 连接排障

自动重连至少间隔五分钟。重连后若一直未测速成功，程序会暂停再次自动重连。需要手动恢复时，打开「偏好设置 → 连接与排障诊断 → 查看连接命中」，点击「重新连接」。

日志 ZIP 保存在系统下载文件夹，不会自动上传。压缩包只包含状态摘要和近期事件，不含订阅地址、节点名称、凭据或访问记录。反馈问题时可附上 ZIP 和故障发生的大致时间，请勿发送原始内核日志或配置文件。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.8-x64-setup.exe` | 安装版，可覆盖升级 |
| Windows x64 | `Orbsi-0.2.8-x64-portable.zip` | 便携版，升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.8-android-arm64-v8a.apk` | 沿用正式版签名，可覆盖安装 0.2.7 正式版 |
| macOS Apple Silicon | `Orbsi-0.2.8-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证 |

下载后可使用 `SHA256SUMS.txt` 校验文件。应用不附带节点或订阅服务。

# Orbsi v0.2.7 · 2026-12-13

Orbsi 0.2.7 全面升级内置 TUN DNS 与域名嗅探自愈机制，根治冷域名解析高延迟、Windows 多宿主路由器 DNS 抢答污染与浏览器缓存失效 Fake-IP 导致的下载/网页超时问题，并补齐排障诊断面板对瞬时中断与被拦截短连接的追踪能力。应用不附带节点或订阅服务。

## 主要变化

- **内置 TUN DNS 升级为毫秒级防污染 `fake-ip` + 离线国内真 IP 分流**：内置默认与覆写 DNS 由远程串行 `redir-host` 升级为 `fake-ip (198.18.0.1/16)`，并自动挂载离线内置的 `private_domain`、`cn_domain`、`icloud`、`apple_cn` 规则集及 Captive / APNs / NTP / STUN / 本地 SSO 白名单。海外冷域名解析耗时由数百毫秒降至毫秒级，彻底杜绝 Windows 多宿主 DNS 向局域网路由器并发抢答引发的 `*.githubusercontent.com` 等域名污染直连失败，同时国内站点与苹果服务继续获取真实国内 IP。
- **强制加固导入订阅的 `sniffer` 域名嗅探自愈**：不再因订阅自带 `sniffer.enable: true` 而跳过 `override-destination: true` 与 `parse-pure-ip: true` 加固，根治重连、休眠唤醒或从其他代理客户端切换后浏览器持旧 `198.18.x.x` Fake-IP 导致的连接卡死与下载超时。
- **导入订阅 DNS 净化与「AI 专线」全域名 DNS 隔离**：自动剔除 `proxy-server-nameserver` 中未挂代理的 `1.1.1.1` / `8.8.8.8` / `dns.google` / `cloudflare-dns.com` 等国内直连必超时的地址；自动修复 `dns.nameserver` 与 `nameserver-policy` 中失效的 `#策略组` 引用；启用独立 AI 出口时将 Claude / OpenAI / Gemini 及其附属 CDN、认证与风控域名 DNS 统一对齐至 AI 专线。
- **内置全局规则 `cn_ip` 免阻塞解析（`no-resolve`）**：`DEFAULT_GLOBAL_RULES_YAML` 中的 `RULE-SET,cn_ip,DIRECT` 升级为 `RULE-SET,cn_ip,DIRECT,no-resolve`（未手动修改过的旧版默认规则文件自动无感升级），消除未收录进 `gfw` / `geolocation-!cn` 的海外对象存储与长尾域名在命中兜底代理前的同步 DNS 阻塞。
- **排障诊断保留瞬时中断与被拦截的近期连接**：在「连接与排障诊断」中融合实时活动连接与会话近期路由记录（区分活动流量、`已结束` 与 `已拦截`），即使下载握手被节点服务端瞬时重置或请求被规则毫秒级拦截，也能直接检索命中规则与实际出口节点（复制诊断摘要继续严格脱敏）。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.7-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.7-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.7-android-arm64-v8a.apk` | 可覆盖安装 0.2.6 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.7-macOS-arm64-preview.zip` | 仅本地签名，未经 Apple 公证；首次开启 TUN 按提示安装 LaunchDaemon 服务 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.6 · 2026-12-13

Orbsi 0.2.6 全面重构桌面端高分屏界面缩放与布局密度，彻底修复 Windows 系统 DPI 叠加文本缩放导致的界面臃肿、拥挤与文字溢出问题，并新增 Windows 主窗口自由拖拽调窗能力。应用不附带节点或订阅服务。

## 主要变化

- **根治 Windows 高分屏双重字体缩放与文字溢出**：桌面端所有文本与输入框统一屏蔽系统 `TextScaleFactor` 与应用缩放的重复叠加（Android 端仍保留系统无障碍字号），修复 2560×1600 @ 150% 等高分屏下「自动」档与手动缩放档均出现文字顶框、按钮拥挤与比例失调的问题。
- **重构默认画布与五档界面缩放体系**：
  - 桌面端默认逻辑画布由 `376×544` 升级为更舒展的 **`424×592`**，「自动」档在 125% / 150% / 200% 等常规高分屏上保持 `1.00×` 原生 DPI 锐利对齐（仅未缩放 4K 屏自动抬升至 `1.25×`），并在小工作区屏幕下安全防出界；
  - 统一提供 **`自动 / 85% / 100% / 110% / 125%`** 五档缩放（支持设置页切换与 `F6` 循环），切换时以窗口视觉中心锚定并消除多次切换后的尺寸漂移，支持多屏/实时 DPI 变更自动重排。
- **Windows 主窗口支持自由拖拽缩放**：解除 Windows 主窗口固定尺寸限制，支持边缘/四角自由拖拽调整窗口大小，地球底纹、分流模式滑块、列表区域与「悬浮网速条」展开还原均自适应自定义尺寸。
- **全局视觉与高密度页面精修**：统一桌面端标题栏与底栏为对称 `40pt`、1px 细描边与 1.35× 中文行高；优化 Hero 头部与 `88×88` 地球仪留白、节点列表单行压缩至 `38pt`（同屏可展示更多节点）、订阅卡片重构为双行清晰布局，设置页与关于页同步调整间距与长名称显示宽度。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.6-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.6-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.6-android-arm64-v8a.apk` | 可覆盖安装 0.2.5 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.6-macOS-arm64-preview.zip` | 仅本地签名，未经 Apple 公证；首次开启 TUN 按提示安装 LaunchDaemon 服务 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.5 · 2026-12-12

Orbsi 0.2.5 新增原生「AI 专线出口」双订阅分流、已有订阅链接与自动更新间隔在线编辑，并全面升级 macOS 纯 TUN 架构（常驻 LaunchDaemon 权限服务、原生 `sing-tun` DNS 与休眠唤醒自愈）与 Claude / AI 防风控规则。应用不附带节点或订阅服务。

## 主要变化

- **原生「AI 专线出口」（支持双订阅自动分流）**：可在「订阅」页将任意订阅一键设为「AI 专线」，或在「节点」页顶部展开「AI 专线」独立选择 AI 订阅、节点与测速；连接时自动合并至同一 Mihomo 内核生成独立 `Orbsi-AI` 选择组，Claude / Anthropic / Claude Code / MCP / Stripe / Auth0 / WorkOS / Statsig / OpenAI / ChatGPT / Gemini / AI Studio / Cursor / Grok 等流量及对应 DNS 均自动走 AI 出口，日常海外流量走日常主节点，国内与局域网直连，且支持毫秒级在线热切换互不打断。
- **在线修改订阅链接与自动更新间隔**：桌面端与 Android 端「订阅 → 编辑」新增「订阅链接 (URL)」与「自动更新间隔（跟随订阅 / 6h / 12h / 24h / 关闭）」；修改链接或 User-Agent 后保存会原地拉取新配置并保留原自定义名称与 AI 专线绑定，拉取失败自动保留旧缓存。
- **macOS 纯 TUN 架构升级与桌面体验补齐**：
  - 以常驻特权 LaunchDaemon（`dev.lingcore.orbsi.helper`，Unix Socket + `getpeereid` / `LOCAL_PEERPID` 校验 + `kqueue` 崩溃秒级清理）取代每次连接弹窗授权与临时 `tunnel.c`，首次安装后开关、重连与开机自启零密码弹窗；
  - 切换为 Mihomo 原生 `sing-tun`（`auto-route: true`、`dns-mode: native` 经 `SCDynamicStoreAddTemporaryValue` 临时注册 DNS、`stack: mixed`），异常退出零 DNS 残留；
  - 补齐 macOS 休眠唤醒自愈、LaunchAgent 开机静默自启、系统代理冲突检测、设置页「TUN 权限服务」安装/卸载与悬浮网速条真实网卡速率读取。
- **Claude / AI 防风控与真实订阅 DNS 加固**：扩展 macOS/CLI 进程（`Claude Helper`、`claude`、`ChatGPT Helper`）及 Auth0 / WorkOS / Stripe / hCaptcha / ArkoseLabs 的 UDP/443 QUIC 拦截；自动加固含 `system` DNS、缺少 `direct-nameserver`、纯海外 `proxy-server-nameserver` 或缺失 macOS 系统域名的订阅 `fake-ip` 配置。
- **界面细节修复**：统一表单输入框与右侧操作按钮高度（30pt），对齐编辑订阅底部操作按钮，优化「AI 专线」栏展开/收起交互与单行省略显示。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.5-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.5-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.5-android-arm64-v8a.apk` | 可覆盖安装 0.2.4 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.5-macOS-arm64-preview.zip` | 仅本地签名，未经 Apple 公证；首次开启 TUN 按提示安装 LaunchDaemon 服务 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.4 · 2026-12-11

Orbsi 0.2.4 新增 Android 分应用代理、已有订阅在线编辑、节点收藏置顶以及实时连接命中与脱敏排障诊断。应用不附带节点或订阅服务。

## 主要变化

- Android 新增分应用代理（偏好设置 → 分应用代理）：支持「全部应用」「绕过所选」「仅代理所选」三种模式，按联网权限自动过滤无网络系统覆盖包，支持应用名/包名搜索与系统应用切换；连接中修改规则不会打断勾选并提供「立即重连」按钮，下拉快捷磁贴直连同步生效。
- 支持在线编辑已保存订阅：在「订阅」卡片中点击「编辑」即可修改订阅名称与单条订阅的自定义 User-Agent（含快捷预设），手动修改的名称在后续手动刷新与定时更新中会自动保留。
- 新增节点收藏与置顶：点击节点行右侧心形按钮即可收藏并自动置顶（兼容按延迟排序），有收藏节点时节点栏自动提供「收藏 / 仅收藏」快捷筛选。
- 新增连接与排障诊断面板（偏好设置 / 关于页可进入）：连接后实时展示活动连接的命中规则、协议与实际出口（支持按代理 / 直连 / 拦截筛选与搜索），并支持一键复制严格脱敏的诊断摘要（不含订阅地址、节点凭据或自定义 UA 原文）。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.4-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.4-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.4-android-arm64-v8a.apk` | 可覆盖安装 0.2.3 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.4-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证，真实 TUN 接管尚未完成验收 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.3 · 2026-12-10

Orbsi 0.2.3 新增订阅自定义 User-Agent 与 Android 下拉通知栏快捷磁贴，同时优化节点测速冷握手超时容忍度与 TUIC 分享链接参数兼容。应用不附带节点或订阅服务。

## 主要变化

- 支持自定义订阅 User-Agent（[#4](https://github.com/LingCore/Orbsi/issues/4)）：可在导入远程订阅时为单条订阅单独指定并记住 UA，也可在「偏好设置」中配置全局默认 UA（提供常用预设与手填），手动刷新、后台定时更新及未自带请求头的 `proxy-providers` 均会自动沿用。
- Android 新增系统下拉通知栏快捷磁贴（Quick Settings Tile，[#5](https://github.com/LingCore/Orbsi/issues/5)）：无需打开应用即可在控制中心一键连接或断开代理，Android 10+ 副标题实时显示当前节点名，长按磁贴可快速打开主界面，并同步替换常驻通知图标为 Orbsi 矢量图标。
- 优化测速超时容忍度：批量测速与单节点复核超时分别调整为 `4500ms` / `5000ms`，减少 `unified-delay` 模式下 TUIC v5、Hysteria2、VLESS Reality 等跨境节点冷握手时的误超时。
- 扩展 TUIC 分享链接（`tuic://`）解析兼容性，同时支持连字符与下划线参数写法（如 `udp-relay-mode` / `udp_relay_mode`、`congestion-control` / `congestion_control`、`allowInsecure`）。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.3-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.3-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.3-android-arm64-v8a.apk` | 可覆盖安装 0.2.2 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.3-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证，真实 TUN 接管尚未完成验收 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.2 · 2026-12-07

Orbsi 0.2.2 新增节点集合导入、订阅自动更新和 AnyTLS 链接支持，并修复全局模式重载配置时可能短暂直连的问题。应用不附带节点或订阅服务。

## 主要变化

- 支持 Clash / Mihomo 的 `proxy-providers`。可以从远程地址、本地文件或配置内的节点列表导入，支持常用的筛选、重命名和分组。Android 导入引用本地文件的配置时，请同时选中主配置和节点文件。
- 应用运行期间，远程订阅按服务商指定的间隔自动更新。未指定时默认每 24 小时一次，明确设为 0 时仅手动更新。更新失败会保留上次可用的配置，更新备用订阅也不会切换当前配置。
- 服务商提供相关数据时，订阅卡片会显示流量和到期日期。
- 支持粘贴 `anytls://` 链接，也能从明文和 Base64 订阅中导入 AnyTLS 节点。
- 全局模式在启动和重载时直接使用所选节点，消除切换前短暂直连的风险。订阅中定义的额外监听端口和控制接口不会随配置启用。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.2-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.2-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.2-android-arm64-v8a.apk` | 可覆盖安装 0.2.1 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.2-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证，真实 TUN 接管尚未完成验收 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.1 · 2026-12-07

Orbsi 0.2.1 修复了规则模式下部分 UDP 请求可能意外直连的问题。使用内置分流的用户建议更新。应用不附带节点或订阅服务。

## 主要变化

- 命中代理规则时，如果所选节点不支持 UDP，Orbsi 会拦截该 UDP 请求，避免回落到直连。支持 UDP 的节点仍可正常转发，明确指定直连的流量不受影响。
- 随应用提供 14 个离线规则集。首次连接、缓存缺失或损坏时可从本地加载，后续仍会在线更新。
- 修复部分订阅含有子规则或代理组名称含英文逗号时无法连接的问题。
- 收窄 AI 服务的域名匹配范围，减少普通国内网站误走代理的情况。

未修改过的默认规则会自动升级。自行编辑过的规则文件会保留，使用自定义规则的用户可按需核对分流设置。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.1-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.1-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.1-android-arm64-v8a.apk` | 可覆盖安装 0.2.0 正式版，调试版用户请先备份配置 |
| macOS Apple Silicon | `Orbsi-0.2.1-macOS-arm64-preview.zip` | 预览版，仅本地签名，未经 Apple 公证，真实 TUN 接管尚未完成验收 |

下载后可用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。

# Orbsi v0.2.0 · 2026-12-07

Orbsi 0.2.0 将界面迁移到 Native Shell，并首次提供 Android 正式版和 macOS 预览版。应用不附带节点或订阅服务。

## 选择下载文件

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x64 | `Orbsi-0.2.0-x64-setup.exe` | 安装版，可覆盖安装旧版 |
| Windows x64 | `Orbsi-0.2.0-x64-portable.zip` | 便携版，手动升级时保留原有 `data` 目录 |
| Android ARM64 | `Orbsi-0.2.0-android-arm64-v8a.apk` | 正式签名，首次连接需允许系统 VPN 权限 |
| macOS Apple Silicon | `Orbsi-0.2.0-macOS-arm64-preview.zip` | **预览版**，尚未完成真实 TUN 接管验收。仅本地签名，未经 Apple 公证，系统可能阻止打开 |

安装过 Android 调试版的用户请先备份订阅和配置。调试版与正式版签名不同，无法直接覆盖安装。Windows 安装版用户可在应用内检查更新。部分系统可能阻止 v0.1.2 便携版启动旧更新器。如遇此情况，请退出 Orbsi，解压新版，将原便携版的整个 `data` 目录复制到新版 `Orbsi` 目录后再启动。请在确认配置正常前保留原目录。

## 主要变化

- Windows 便携更新器显式使用当前用户权限，减少系统误判为安装程序的情况。
- 大订阅的启动加载、导入和切换改为后台解析。节点列表按可见区域渲染，修复 Android 反复切页后的资源滞留。
- 测速优先检查当前节点，分批显示结果，可随时取消并保留已完成的结果。对超时请求做有限复核。
- 重复点击当前节点不再清理连接。快速切换时保留最后一次选择，内核确认后再保存。
- 调整内核健康判断，避免零散的异常累积成断线。限制运行日志增长并对部分错误提示脱敏。
- macOS 使用原生窗口控制，Android 采用系统 VPN 服务。三端共用 Mihomo v1.19.34。

下载后可使用 `SHA256SUMS.txt` 校验文件。请勿在公开反馈中粘贴订阅地址、节点凭据或完整日志。
