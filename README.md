# Orbsi

> **Orbsi** — 适用于 Windows、macOS 和 Android 的纯 TUN 代理客户端。
> 基于 **Rust + Native Shell 0.8.1** 与 **Mihomo v1.19.34** 构建。Windows 使用 Win32、Direct2D 和 DirectWrite，macOS 使用 AppKit，Android 使用系统原生视图。三端共享订阅、节点、设置和 Mihomo 配置生成逻辑。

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

[下载 Orbsi v0.2.1](https://github.com/LingCore/Orbsi/releases/tag/v0.2.1) · [查看更新记录](CHANGELOG.md)

| 平台 | 版本 | 安装说明 |
| --- | --- | --- |
| Windows x64 | 正式版 | 安装版支持覆盖升级。便携版解压使用，升级时保留原有 `data` 目录。 |
| Android ARM64 | 正式版 | 安装 APK，首次启用时允许系统 VPN 权限。调试版签名不同，迁移前请备份配置。 |
| macOS Apple Silicon | 预览版 | 原生窗口，真实 TUN 验收待完成。仅本地签名，未经 Apple 公证，系统可能阻止打开。 |

## 免责声明

> 本软件仅供学习交流、科研等非商业性质的用途，严禁将本软件用于商业目的。如有任何商业行为，均与本软件无关。  
> 本软件本身不提供任何网络代理节点或订阅服务，使用过程中请严格遵守所在国家及地区的法律法规。

## 核心特性

- **纯 TUN 虚拟网卡 · 零系统代理侵入**：Windows 采用独立 LocalSystem 权限助手服务（`orbsi-helper.exe`），首次开启 TUN 仅触发一次 UAC 安装，后续零弹窗；严格校验回环连接所属用户 SID 与数据目录边界；主程序退出或崩溃后由 Windows Job Object 自动销毁内核与虚拟网卡。
- **内置全局分流规则（开箱即用 · 支持外部编辑）**：用户只需导入订阅节点即可生效；首次启动会在数据目录自动生成 `global-rules.yaml`（基于 MetaCubeX `.mrs` 规则集），内置国内直连、海外代理、去广告及 Claude / OpenAI 等 AI 服务防风控与防 QUIC 漏 IP 规则，高级用户可用任意外部编辑器修改并支持设置内一键恢复默认。
- **原生 Windows 界面**：节点列表按可见区域创建行，网速变化独立刷新，输入框支持系统输入法。界面可跟随显示器 DPI 和 Windows 文本缩放。
- **昼夜双主题与悬浮网速条**：内置「瓷白 · 浅色」与「赤曜 · 暗色」双主题、交互式 3D 地球连接开关以及双形态悬浮网速条（紧凑单行 / 仪表卡，滚轮切换，自动回收工作集内存）。
- **全格式订阅导入与测速管理**：支持远程 URL 订阅、本地 `.yaml` / `.yml` 与常见节点 URI（VLESS REALITY / WS / gRPC、VMess、Trojan、Hysteria2、TUIC v5、Shadowsocks）；支持一键测速、延迟色阶标示、按延迟排序与快速筛选。

## 目录结构

```text
orbsi/
├── assets/               # 「日冕」日全食图标、托盘双态图标、Phosphor 矢量图标
├── core/                 # core-manifest.json（构建时校验 Mihomo v1.19.34 SHA-256）
├── crates/
│   ├── orbsi-core/       # 订阅解析、全局分流规则、纯 TUN 运行配置生成、Mihomo 生命周期与更新器
│   ├── orbsi-helper/     # Windows LocalSystem TUN 权限助手服务
│   ├── orbsi-updater/    # 安装版 / 便携版安全原子更新执行器
│   └── orbsi-ui/         # Native Shell 原生 Rust 界面、悬浮窗与系统托盘
├── installer/            # Inno Setup 6 安装包脚本
├── scripts/              # 一键测试与发布打包脚本 (package-release.ps1)
└── tools/gen-icons/      # 图标资源生成工具
```

## Windows 本地构建

环境要求：Windows 10 1809 及以上 x64、Visual Studio C++ Build Tools、Rust 1.98.0（参见 `rust-toolchain.toml`）。

```powershell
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

## 分流与验证

在规则模式下，内置规则命中 `PROXY` 时，若所选节点不支持 UDP，该 UDP 请求会被拦截，避免转为直连。明确标为 `DIRECT` 的局域网和国内流量仍可直连。未改动的旧版默认模板会自动升级，自定义文件会保留。关闭内置分流后，订阅自带规则由订阅方维护。

运行 `cargo test --locked -p orbsi-core --test routing -- --nocapture` 可验证离线启动、节点切换和实际收发。测试使用本地回环地址和合成节点，不修改系统路由。默认使用项目内的 macOS 或 Windows 内核，其他位置可设置环境变量 `ORBSI_TEST_MIHOMO`。

维护离线快照时，使用 `scripts/update-rule-bundle.py` 从固定提交下载并逐项解码校验，再用支持 7zip 的 bsdtar 打包。更新版本时同步修改脚本中的提交号和上方来源链接。

## macOS 和 Android 本地构建

macOS Apple Silicon 使用 `scripts/run-macos.sh` 启动应用。Android ARM64 使用 `scripts/run-android.sh` 构建并启动。运行前连接设备或启动模拟器，并配置 Android SDK 35、Build Tools 35、NDK r27c、JDK 17、Go 与 NSH 0.8.1。Android 构建会校验 Mihomo v1.19.34 源码，并为系统 VPN 提供的虚拟网卡应用项目内的补丁，保留独立内核的模式切换接口。首次开启 TUN 时按系统提示完成授权。


macOS 预览版使用 `scripts/run-macos.sh --release` 构建。Android 正式签名构建需要先在本地配置 `ORBSI_KEYSTORE`、`ORBSI_KEY_ALIAS` 和 `NSH_KEYSTORE_PASSWORD`，再运行 `scripts/run-android.sh --release`。请将签名材料保存在仓库之外。

内核源码及许可证见 [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/v1.19.34)。Android 的修改见 [VPN 文件描述符补丁](core/patches/android-vpn-fd.patch) 和 [构建脚本](scripts/build-android-core.sh)。
