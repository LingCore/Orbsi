# Orbsi

> **Orbsi** — 极简、轻量的 Windows 纯 TUN 代理桌面客户端。  
> 基于 **Rust + iced (`0.14`)** 与 **Mihomo (`v1.19.34`)** 构建，采用 Windows 原生 **微软雅黑 UI** 字体与 `tiny-skia` 矢量渲染，开箱即用、绝不修改 Windows 系统代理。

<p align="center">
  <img src="assets/orbsi-256.png" width="112" alt="Orbsi Logo" />
</p>

## 免责声明

> 本软件仅供学习交流、科研等非商业性质的用途，严禁将本软件用于商业目的。如有任何商业行为，均与本软件无关。  
> 本软件本身不提供任何网络代理节点或订阅服务，使用过程中请严格遵守所在国家及地区的法律法规。

## 核心特性

- **纯 TUN 虚拟网卡 · 零系统代理侵入**：采用独立 LocalSystem 权限助手服务（`orbsi-helper.exe`），首次开启 TUN 仅触发一次 UAC 安装，后续零弹窗；严格校验回环连接所属用户 SID 与数据目录边界；主程序退出或崩溃后由 Windows Job Object 自动销毁内核与虚拟网卡。
- **内置全局分流规则（开箱即用 · 支持外部编辑）**：用户只需导入订阅节点即可生效；首次启动会在数据目录自动生成 `global-rules.yaml`（基于 MetaCubeX `.mrs` 规则集），内置国内直连、海外代理、去广告及 Claude / OpenAI 等 AI 服务防风控与防 QUIC 漏 IP 规则，高级用户可用任意外部编辑器修改并支持设置内一键恢复默认。
- **极致轻量原生客户端**：主程序 `orbsi.exe` 仅约 **4 MB**，采用 `tiny-skia` 2D 矢量渲染与 Windows 系统原位 `mmap` 字体（零字库打包体积），静息 CPU 0%，支持硬件 VSync 动画与跨屏 HiDPI / 文本缩放自适应。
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
│   └── orbsi-ui/         # iced.rs (tiny-skia) 原生桌面界面与系统托盘
├── installer/            # Inno Setup 6 安装包脚本
├── scripts/              # 一键测试与发布打包脚本 (package-release.ps1)
└── tools/gen-icons/      # 图标资源生成工具
```

## 本地构建

环境要求：Windows 10/11 x64、Rust 1.93+（参见 `rust-toolchain.toml`）。

```powershell
# 运行工作区全部单元测试
cargo test --workspace

# 编译发布版
cargo build --release --workspace

# 生成安装版与便携版（需提前放置校验版 core/mihomo.exe，安装包需 Inno Setup 6）
.\scripts\package-release.ps1
```

## 开源协议与致谢

- **Orbsi 源代码**：采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 协议开源。
- **代理内核 [Mihomo](https://github.com/MetaCubeX/mihomo)**：GPL-3.0-only（由 Orbsi 作为独立子进程按 SHA-256 校验启动）。
- **GUI 框架 [iced](https://github.com/iced-rs/iced)**：MIT License。
- **矢量图标 [Phosphor Icons](https://phosphoricons.com/)**：[MIT License](assets/icons/phosphor/LICENSE)。
- **分流规则集 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)**：由 Mihomo 运行时按需拉取并缓存。
