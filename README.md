# Orbsi

> **Orbsi** — 适用于 Windows、macOS 和 Android 的纯 TUN 代理客户端。
> 基于 **Rust + Native Shell 0.8.1** 与 **Orbsi Rust 内核** 构建。Windows 使用 Win32、Direct2D 和 DirectWrite，macOS 使用 AppKit，Android 使用系统原生视图。三端共享订阅、节点、设置和分流策略，保留 Mihomo v1.19.34 供手动切换。

<p align="center">
  <img src="assets/orbsi-256.png" width="112" alt="Orbsi Logo" />
</p>

<p align="center">
  <a href="https://linux.do"><img src="https://img.shields.io/badge/LINUX%20DO-%E7%A4%BE%E5%8C%BA%20Community-1f1f1f" alt="LINUX DO 社区"></a>
</p>

## 客户端预览

<table>
  <tr>
    <th width="37%">Windows</th>
    <th width="37%">macOS</th>
    <th width="26%">Android</th>
  </tr>
  <tr>
    <td align="center" valign="top"><a href="assets/screenshots/windows.png"><img src="assets/screenshots/windows.png" alt="Orbsi Windows 浅色界面，显示规则模式和节点列表" width="100%"></a></td>
    <td align="center" valign="top"><a href="assets/screenshots/macos.png"><img src="assets/screenshots/macos.png" alt="Orbsi macOS 深色界面，显示原生标题栏和节点列表" width="100%"></a></td>
    <td align="center" valign="top"><a href="assets/screenshots/android.png"><img src="assets/screenshots/android.png" alt="Orbsi Android 浅色界面，显示节点列表和底部导航" width="100%"></a></td>
  </tr>
</table>

## 下载与更新

[下载最新正式版](https://github.com/LingCore/Orbsi/releases/latest) · [查看更新记录](CHANGELOG.md)

| 平台 | 版本 | 安装说明 |
| --- | --- | --- |
| Windows x64 | 正式版 | 安装版支持覆盖升级。便携版解压使用，升级时保留原有 `data` 目录。 |
| Android ARM64 | 正式版 | 安装 APK，首次启用时允许系统 VPN 权限。调试版签名不同，迁移前请备份配置。 |
| macOS Apple Silicon | 预览版 | 原生窗口 + LaunchDaemon 纯 TUN 服务，仅本地签名、未经 Apple 公证，首次打开按系统提示允许。 |

## 免责声明

> 本软件仅供学习交流、科研等非商业性质的用途，严禁将本软件用于商业目的。如有任何商业行为，均与本软件无关。  
> 本软件本身不提供任何网络代理节点或订阅服务，使用过程中请严格遵守所在国家及地区的法律法规。

## 核心特性

- **纯 TUN 虚拟网卡 · 零系统代理侵入**：Windows 采用 LocalSystem 服务（`orbsi-helper.exe`），macOS 采用常驻 LaunchDaemon（`dev.lingcore.orbsi.helper`），首次开启 TUN 仅触发一次管理员授权安装，后续开关、重连与开机自启零弹窗；严格校验调用方身份（Windows SID / macOS `getpeereid` + `LOCAL_PEERPID`）与数据目录边界；主程序退出或崩溃后由 Job Object / `kqueue` 自动销毁内核与虚拟网卡，macOS 采用 `SCDynamicStoreAddTemporaryValue` 临时注册 DNS，异常退出零残留。
- **内置全局分流、自定义规则与原生「AI 专线出口」**：用户只需导入订阅节点即可生效；首次启动自动生成 `global-rules.yaml`（基于 MetaCubeX `.mrs` 规则集），内置国内直连、海外代理、可热开关的去广告及 Claude / OpenAI / Gemini 防风控与防 QUIC 漏 IP 规则；支持结构化自定义规则（高于全局规则且不影响规则升级）、交互式「连接与分流」实时一键加规则、独立 AI 订阅/节点双出口分流及日常 / AI 出口 IP 按需核验。
- **智能故障切换与在线热重载**：开启自动故障切换后，当前节点异常时探测备用节点，结合近期延迟、反复慢响应和失败比例选优。桌面端会保护仍在传输的连接，网卡通知和唤醒不会直接清空代理连接；切换订阅、更新 AI 专线、调整规则 / 模式 / DNS 或开启可选本地混合代理端口（默认关闭）均优先在线热重载，不重建 TUN 虚拟网卡。
- **原生桌面界面与高分屏适配**：四标签直达导航与快捷系统托盘菜单（含节点 / AI 专线二级切换），节点列表按可见区域虚拟滚动，网速变化独立刷新，输入框支持系统输入法；Windows 与 macOS 均支持自由拖拽调整窗口大小，自动对齐系统 DPI 并提供 `85%–125%` 五档界面缩放，避免系统文本缩放叠加导致文字溢出。
- **昼夜双主题与悬浮网速条**：内置「瓷白 · 浅色」与「赤曜 · 暗色」双主题、交互式 3D 地球连接开关以及双形态悬浮网速条（紧凑单行 / 仪表卡，滚轮切换，自动回收工作集内存）。
- **订阅导入与测速管理**：支持远程 URL 订阅、本地 `.yaml` / `.yml`（桌面端支持拖拽导入）、剪贴板一键导入、`clash://` 与 `orbsi://` 协议链接及常见节点 URI（VLESS REALITY / WS / gRPC、VMess、Trojan、Hysteria2、TUIC v5、AnyTLS、Shadowsocks）；支持全局与单订阅自定义 User-Agent、已有订阅在线改名 / 修改链接 / 自动更新间隔、地区筛选、隐藏超时节点、节点收藏置顶、单节点即点测速与一键智能选优。

## 桌面端连接排障

当直连正常、代理请求失败时，在「节点」点一次「测速」。如果出现超时，可直接点击提示旁的「导出日志 ZIP」。也可以随时打开「偏好设置 → 连接与排障诊断 → 导出日志 ZIP」。断开连接、退出程序或重启电脑后仍可导出近期记录。

压缩包保存在系统下载文件夹，文件名为 `Orbsi-Diagnostics-时间戳.zip`。请只分享这个 ZIP，附上故障发生的大致时间和当时是否刚唤醒电脑或切换网络。程序不会自动上传。请勿发送数据目录、运行配置或原始内核日志。

- `summary.json` 记录导出时的系统平台、应用版本、连接模式、网卡和控制接口状态等。
- `events.jsonl` 按时间记录连接、唤醒、测速结果、错误分类计数和恢复尝试。时间为 Unix 毫秒。两份本地记录各最多 512 KiB，写满后轮换。导出内容不包含订阅地址、节点名称、凭据、访问目标或原始日志。

正常运行时只做本机状态检查。测速超时会在重试预算内换目标复测。已连接时整批测速全部超时，或近期反复出现代理拨号超时且未见成功代理记录时，程序会清理 DNS 缓存并复查当前节点。物理网络可用且复查仍超时，或隧道连续两次检查异常时，会尝试重连。自动重连间隔至少五分钟，上次重连后仍未测速成功时暂停再次尝试。需要手动恢复时，可打开「查看连接命中」并点击「重新连接」。

## 默认内核与手动回退

v0.5.0 开发版默认通过 [Orbsi Engine](crates/orbsi-engine/README.md) 转发，沿用原有订阅、节点和自定义规则。升级时保留原有的 Claude 保护开关。Rust 内核复用 Concord 的传输、DNS、路由和 TUN 实现。

遇到协议兼容问题，请先关闭敏感应用，断开 Orbsi 并结束测速，在「偏好设置」打开「手动切换到 Mihomo」，再连接。关闭此开关即可恢复 Rust。选择保存在本机，「关于」页显示内核和版本。内核缺失、校验失败或运行异常时不会自动切换到另一内核。

两个内核分别构建，应用与桌面权限助手在编译时固定对应的 SHA-256。请使用下方各平台的完整构建脚本。单独运行工作区的 Cargo 命令仅供开发检查，不能生成包含两个内核的完整发行包。Rust 内核额外需要 Rust 1.100.1、CMake、Ninja 和 LLVM，Windows x64 还需要 NASM 和 MSVC。构建命令及授权信息见[内核说明](crates/orbsi-engine/README.md)。

## 目录结构

```text
orbsi/
├── assets/               # 「日冕」日全食图标、托盘双态图标、Phosphor 矢量图标
├── core/                 # core-manifest.json（构建时校验 Mihomo v1.19.34 SHA-256）
├── crates/
│   ├── orbsi-engine/     # 默认 Rust 转发内核及本机控制接口
│   ├── orbsi-core/       # 订阅解析、全局分流规则、纯 TUN 运行配置生成、双内核生命周期与更新器
│   ├── orbsi-helper/     # Windows LocalSystem / macOS LaunchDaemon TUN 权限助手服务
│   ├── orbsi-updater/    # 安装版 / 便携版安全原子更新执行器
│   └── orbsi-ui/         # Native Shell 原生 Rust 界面、悬浮窗与系统托盘
├── installer/            # Inno Setup 6 安装包脚本
├── scripts/              # 一键测试与发布打包脚本 (package-release.ps1)
└── tools/gen-icons/      # 图标资源生成工具
```

## Windows 本地构建

环境要求：Windows 10 1809 及以上 x64、Visual Studio C++ Build Tools、Rust 1.98.0（参见 `rust-toolchain.toml`）。

```powershell
# 使用 Python 3、Git 和 Go 1.27.4 构建固定版本的内核
python scripts/build-mihomo.py windows core/mihomo.exe

# 运行工作区全部单元测试
cargo test --locked --workspace

# 编译发布版
cargo build --locked --release --workspace

# 生成安装版与便携版（需提前放置校验版 core/mihomo.exe，安装包需 Inno Setup 6）
.\scripts\package-release.ps1
```

## LINUX DO

Orbsi 积极参与并认可 [LINUX DO 社区](https://linux.do)。

Orbsi is proud to be part of the [LINUX DO community](https://linux.do).

## 开源协议与致谢

- **Orbsi 源代码**：采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 协议开源。
- **代理内核 [Mihomo](https://github.com/MetaCubeX/mihomo)**：GPL-3.0-only（由 Orbsi 作为独立子进程按 SHA-256 校验启动）。
- **GUI 框架 [Native Shell](https://github.com/longbridge/nsh)**：Apache-2.0。
- **矢量图标 [Phosphor Icons](https://phosphoricons.com/)**：[MIT License](assets/icons/phosphor/LICENSE)。
- **分流规则集 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)**（GPL-3.0）。随应用提供 [14 个原始 MRS 文件的离线快照](https://github.com/MetaCubeX/meta-rules-dat/tree/c553b50afc57bf5f5acac6d4ac5005bd01d8f506/geo)，只改变打包方式。Mihomo 优先使用有效缓存，缓存缺失或损坏时从快照加载，仍会定期在线更新。

## 订阅更新与节点导入

- Orbsi 运行时，已保存的远程订阅按服务商返回的 `Profile-Update-Interval` 自动更新，单位为小时。未提供有效间隔时默认每 24 小时一次，明确设为 0 时仅手动更新。更新失败会保留上次可用的配置，自动更新会在 15 分钟后重试。
- 支持在「偏好设置」中配置全局默认订阅 User-Agent，也支持在导入或编辑已有订阅时按单条订阅单独修改名称、订阅链接 (URL)、自动更新间隔与 User-Agent（修改链接或 UA 后保存会原地刷新配置，手动更新、定时更新与未显式指定请求头的节点集合均会自动沿用）。
- Android 端支持系统下拉快捷设置磁贴（Quick Settings Tile）与分应用代理（全部应用 / 绕过所选 / 仅代理所选）；三端均支持节点收藏置顶与实时连接规则命中 / 脱敏诊断摘要复制。
- 更新备用订阅不会切换当前配置。服务商通过 `Subscription-Userinfo` 提供流量或到期信息时，订阅卡片会显示相应数据。剩余流量扣除上传量和下载量，到期日期使用本地时间。
- 可直接粘贴 `anytls://` 节点链接，也支持订阅返回的明文或 Base64 编码节点列表。

## 节点集合（proxy-providers）

可从原有订阅链接或本地 YAML 导入节点集合，也可与顶层 `proxies` 混用。导入后，节点会合并到列表，重名时自动编号，可直接搜索、测速和切换。

| 类型 | 节点来源 | 更新方式 |
| --- | --- | --- |
| `http` | HTTP 或 HTTPS 地址，支持请求头、节点 YAML、节点 URI 列表和 Base64 | 当前配置按各来源的 `interval` 秒数刷新，未指定时每 24 小时更新，设为 0 时关闭定时刷新 |
| `file` | Windows、macOS 使用主配置所在目录内的相对路径，可含子目录 | 默认每 60 秒重读。Android 请同时选择主配置及引用的文件，按文件名匹配并保存副本，变更后重新导入 |
| `inline` | 配置内的 `payload` 节点列表 | 随主配置更新 |

支持策略组的 `use`、`include-all-providers`、`include-all`，以及常用的 `filter`、`exclude-filter`、`exclude-type`、名称前后缀和正则重命名。订阅和缓存有可能包含访问凭据，请妥善保管数据目录。

从订阅地址导入时，节点集合不能引用本机文件。单个来源下载失败时，优先保留它的可用节点。首次导入也可用 `payload` 作为备用。更新后的节点会先由内核校验，未通过时保留原配置。测速沿用 Orbsi 的手动测速流程。暂不执行来源中的 `override-expr` 脚本，也不会把指定了其他下载代理的请求改为直连。

## 分流与验证

全局模式在启动和重载时直接使用所选节点。订阅中的额外监听端口和控制接口不会随配置启用。

在规则模式下，内置规则命中 `PROXY` 时，若所选节点不支持 UDP，该 UDP 请求会被拦截，避免转为直连。明确标为 `DIRECT` 的局域网和国内流量仍可直连。未改动的旧版默认模板会自动升级，自定义文件会保留。关闭内置分流后，订阅自带规则由订阅方维护。

**Claude 美国出口保护**默认关闭。先退出 Claude，在 Orbsi 未连接时打开「偏好设置 → Claude 美国出口保护」，连接 Orbsi 后再启动 Claude。Android 会将原生 Claude 应用纳入 VPN，其他应用的分应用设置不变。被排除在 VPN 外的浏览器不受保护。

开启后，[Rust 内核](core/patches/concord-orbsi.patch)和 [Mihomo 兼容内核](core/patches/claude-guard.patch)按域名、嗅探结果和可获得的进程信息识别 Claude。每次新建 TCP 连接时，内核通过选定的实际代理向 Cloudflare 发起独立 HTTPS 地区核验。Cloudflare 会看到代理出口 IP，核验不发送 Claude 请求内容。直连、无法固定的代理链、非美国出口、核验失败和识别到的 Claude UDP 流量均被拦截。AI 专线选优也会核验候选节点。自动故障切换找不到美国出口时，其他应用仍可使用普通备用节点，Claude 仍须通过核验。日常节点选优不受地区限制。

保护范围仅限 Orbsi 接管且能识别的连接。退出、断开或系统撤销 VPN 后无法继续拦截。请使用固定出口节点，代理服务商按目标分流或轮换 IP 时，核验请求与目标连接可能使用不同出口。地区核验也无法保证目标服务采用相同的地区判断。

运行 `cargo test --locked -p orbsi-core --test routing -- --nocapture` 可验证离线启动、节点切换和实际收发。测试使用本地回环地址和合成节点，不修改系统路由。默认使用项目内的 macOS 或 Windows 内核，其他位置可设置环境变量 `ORBSI_TEST_MIHOMO`。

维护离线快照时，使用 `scripts/update-rule-bundle.py` 从固定提交下载并逐项解码校验，再用支持 7zip 的 bsdtar 打包。更新版本时同步修改脚本中的提交号和上方来源链接。

## macOS 和 Android 本地构建

macOS 和 Android 从源码构建内核需要 Python 3、Git 和 Go 1.27.4。macOS Apple Silicon 使用 `scripts/run-macos.sh` 启动应用。Android ARM64 使用 `scripts/run-android.sh` 构建并启动。运行前连接设备或启动模拟器，并配置 Android SDK 35、Build Tools 35、NDK r27c、JDK 17、Go 与 NSH 0.8.1。Android 构建会校验 Mihomo v1.19.34 源码，并为系统 VPN 提供的虚拟网卡应用项目内的补丁，保留独立内核的模式切换接口。首次开启 TUN 时按系统提示完成授权。


macOS 预览版使用 `scripts/run-macos.sh --release` 构建。Android 正式签名构建需要先在本地配置 `ORBSI_KEYSTORE`、`ORBSI_KEY_ALIAS` 和 `NSH_KEYSTORE_PASSWORD`，再运行 `scripts/run-android.sh --release`。请将签名材料保存在仓库之外。

三个平台的 Mihomo 兼容内核共用[连接池补丁](core/patches/transport-epoch.patch)和[内核构建脚本](scripts/build-mihomo.py)。网络切换后，新请求会绕开旧的 AnyTLS 空闲会话、gRPC 传输和 XHTTP 上下行复用池。旧传输仍有使用者时等最后一个使用者退出再关闭。AnyTLS 只在复用会话打开新流失败、尚未交付给调用方时重新拨号一次。macOS 可用 `python3 scripts/build-mihomo.py test` 运行连接池竞态测试。

兼容内核源码及许可证见 [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/v1.19.34)。Android 的修改见 [VPN 文件描述符补丁](core/patches/android-vpn-fd.patch) 和 [构建脚本](scripts/build-android-core.sh)。
