# Orbsi

> **Orbsi** (`Orb` + `SI`) — 专为普通 SI 用户打造的极简、开源 Windows 纯 TUN 代理桌面客户端。  
> 基于 **Rust + iced.rs (`0.14`)** 与最新稳定版 **Mihomo (`v1.19.34`)** 构建，全局采用 **更纱黑体 UI 版（Sarasa UI SC）**，开箱即用、绝不修改 Windows 系统代理。

<p align="center">
  <img src="assets/orbsi-256.png" width="112" alt="Orbsi Logo" />
</p>

## 核心特性

- **极简紧凑 · 昼夜对称双主题 · 自适应分辨率/缩放**：精致 `7:10` 竖向基础画布 `376 × 528`（全局严格偶数字号 `12 / 14 / 16px`），自动读取显示器分辨率、Windows DPI 缩放与辅助功能「文本大小（`TextScaleFactor`）」并做半增益阻尼缩放与工作区限幅，支持设置内一键切换 `自动 / 90% / 100% / 125%` 与跨屏 DPI 拖动适配；内置两套对称主题：
  - **浅色主题（昼）· 瓷白钴蓝仪**：瓷白哑光 3D 地球 × 克莱因钴蓝实心大陆 + 36 格精密表圈刻度 + 钴蓝点阵世界地图。
  - **暗色主题（夜）· 赤曜红陆球**：曜黑 3D 地球 × 信号赤红实心大陆 + 36 格精密星盘刻度 + 赤红点阵世界地图。
- **极致轻量化运行（纯 `tiny-skia` + 零拷贝 `mmap` 字库）**：仅编译 `tiny-skia` 脏矩形 2D 渲染器与纯 PNG 解码器，不加载任何 DX12 / Vulkan / 独显驱动；两份更纱黑体字库通过 `fontdb::load_font_file` 从 `assets/fonts/` 按需只读 `mmap` 映射，可执行文件仅约 `5.8 MB`，主窗私有内存约 `11 MiB`（切换至悬浮网速条后自动回收工作集，私有内存仅约 `2.2 MiB`），冷启动约 `200 ms`，静置 CPU `0.00%`，并带 `DwmFlush` 60fps 硬件垂直同步与 2 步交互式聚光教程引导（标题栏 `?` 或 `F1` 随时重开）。
- **Tokline 同款双窗瞬切与极致紧凑悬浮网速条**：基于 `iced::daemon` 双独立原生窗口，点击标题栏画中画按钮（或按 `F7`）时先在后台按 **按钮对按钮** 对齐规则就位无任务栏置顶工具窗（`WS_EX_TOOLWINDOW | WS_EX_TOPMOST`），再以 `DWMWA_TRANSITIONS_FORCEDISABLED` 无淡出瞬切隐藏主窗并显示小窗（主/小窗绝不同屏，原地再点即可还原；拖动到任意位置或跨屏后展开即在当前位置对齐还原，托盘点击、重复启动或 `Alt+F4` 均安全展开主窗）；内置滚轮可切换的两套极简形态：
  - **紧凑单行（`162 × 31`，默认）**：发光状态点 + 双色紧凑上下行速率，常驻零多余按钮占位，鼠标悬停时右侧渐变浮现展开按钮。
  - **仪表卡（`112 × 42`，滚轮或 `F8` 切换）**：左侧状态点与三柱均衡条 + 右侧双行堆叠速率与底部半透明实时流量曲线，右上角悬停展开。
- **低分屏锐利排版（Sarasa UI SC）**：全局使用 **更纱黑体 UI 版**（Regular 400 / SemiBold 600，SIL OFL 1.1 免费商用，协议与字库位于 `assets/fonts/`），保留完整 TrueType Hinting 与 `crisp` 像素对齐，0–9 数字原生等宽无抖动。
- **纯 TUN 虚拟网卡，绝不写系统代理**：采用类 FlClash 架构的 LocalSystem 权限助手服务（`orbsi-helper.exe`），零空闲唤醒阻塞监听，首次开启 TUN 仅触发一次 UAC 安装，后续零弹窗；严格校验回环连接所属用户 SID 与展开后的用户数据目录边界；主程序退出或崩溃后由 Windows Job Object 与进程监听自动销毁内核与虚拟网卡；开启 `endpoint-independent-nat`、MTU `9000` 与 `any:53` DNS 劫持。
- **开箱安全默认值**：
  - **模式切换**：支持 `规则` / `全局` / `直连` 实时热切换，托盘菜单实时高亮当前模式。
  - **覆写 DNS 默认关闭**：默认完整保留导入配置文件自带 DNS；开启后注入 Fake-IP DoH 防污染覆写。
  - **IPv6 默认关闭**：默认仅走 IPv4 栈；可在设置中随时开启。
- **全格式配置导入与大列表交互**：支持远程 **URL 订阅链接**（自动识别 `profile-title` / `Content-Disposition` 标题与嵌套机场策略组）、**本地 `.yaml` / `.yml` 文件**以及 **节点 URI 直接粘贴**（完整支持 VLESS REALITY / WS / gRPC、VMess、Trojan、Hysteria2 obfs、TUIC v5、Shadowsocks SIP002/Legacy）；超过 8 个节点自动出现快速筛选栏，测速后支持按延迟一键排序。

## 目录结构

```text
orbsi/
├── assets/
│   ├── fonts/            # SarasaUiSC-Regular.ttf, SarasaUiSC-SemiBold.ttf, SarasaUiSC-LICENSE.txt
│   └── orbsi.*           # 「日冕」日全食图标：1024px SVG、DPI 分档 PNG、多尺寸 .ico 及双态 32px 系统托盘图标
├── core/                 # 官方校验版 Mihomo v1.19.34 内核与 core-manifest.json
├── crates/
│   ├── orbsi-core/       # 订阅与 URI 解析、纯 TUN 运行配置生成、Mihomo REST 控制与生命周期引擎
│   ├── orbsi-helper/     # Windows LocalSystem TUN 权限服务（SID 校验 + 阻塞监听 + Job Object 守护）
│   └── orbsi-ui/         # iced.rs (tiny-skia) 桌面界面、3D 地球、样式模块 styles.rs、Win10/11 帧与托盘
└── tools/gen-icons/      # 从矢量代码无损生成 SVG / ICO / 分档 PNG 的可复现构建工具
```

## 本地构建

```powershell
cargo test --workspace
cargo build --release --workspace
```

## License

- Orbsi source code: [MIT](LICENSE)
- Bundled font (`Sarasa UI SC`): [SIL Open Font License 1.1](assets/fonts/SarasaUiSC-LICENSE.txt)
- UI icons (`Phosphor Icons` fill / duotone / regular): [MIT](assets/icons/phosphor/LICENSE)
