# Orbsi Engine

自 v0.5.0 开发版起，Orbsi 默认使用这个独立进程。Windows 与 macOS 通过权限助手启动受校验的可执行文件，Android 从 VpnService 继承文件描述符 3。Mihomo 只在用户手动选择后启动。两条路径均不修改系统代理。

## 客户端接口

[service.rs](src/service.rs) 接受客户端生成的 `-d HOME -f CONFIG` 和无监听的 `-t` 节点检查。运行时在独立临时目录中加载经校验的配置，控制器仅绑定 IPv4 回环端口并要求 Bearer 认证。热重载只能提交配置正文，不能更换控制端点、首次开启设备或关闭已生效的地区保护。控制器复用 Concord 的连接表、规则提供器、延迟和事件流接口。安全检查和路由钩子见 [Concord 集成补丁](../../core/patches/concord-orbsi.patch)。

编译脚本将最终 Rust 二进制的摘要作为 `ORBSI_ENGINE_SHA256` 编入客户端及权限助手。运行时不接受外部指定的摘要或内核路径。Android 打包还包含 NDK C++ 运行库。源码工作区和内核工作区各自使用锁文件。

## 运行

在仓库根目录执行。主工程保留 Rust 1.98，内核使用独立工作区和锁文件，需要 Rust 1.100 或更高版本。已验证的环境为 Rust 1.100.1、Xcode 命令行工具、Python 3、CMake 3.31、Ninja 和 bsdtar。若系统缺少 CMake 和 Ninja，可以装入项目内的虚拟环境。

```sh
python3 -m venv target/engine-tools
target/engine-tools/bin/pip install 'cmake>=3.27,<4' ninja
python3 scripts/build-engine.py build --release
python3 scripts/build-engine.py test
python3 scripts/build-engine.py clippy
```

首次构建按提交号下载 Concord，校验压缩包后依次应用 [Orbsi 生命周期补丁](../../core/patches/concord-lifecycle.patch)、[UDP 换网补丁](../../core/patches/concord-udp-roam.patch)、[静默断流补丁](../../core/patches/concord-stalls.patch)和[快速恢复补丁](../../core/patches/concord-fast-recovery.patch)。只有当 `target/concord-src` 逐文件匹配原始归档或已知的中间阶段时才会自动升级。每次复用都与重新解包、打补丁后的源码逐文件比对。Cargo 以 `--locked` 运行。脚本默认用 rustup 的 stable 工具链，可用 `ORBSI_RUST_TOOLCHAIN` 指定已安装的版本。未启用可选的 Tailscale Go 桥，构建时可能出现相应提示。

```sh
engine=target/orbsi-engine/release/orbsi-engine
"$engine" check ./profile.yaml
"$engine" serve ./profile.yaml --port 17890
"$engine" serve ./profile.yaml --port 17890 --ai ./ai.yaml
```

`check` 只加载配置，不启动监听。输入为本地 YAML、URI 列表或 Base64 订阅内容，每份最多 16 MiB。默认使用 Orbsi 内置分流。选项 `--profile-rules` 使用订阅规则，独立命令行只加载内置和内联规则集，动态订阅提供器由客户端展开。

`serve` 显式开启仅绑定回环地址的 HTTP/SOCKS 混合端口，供本机程序联调。控制命令走标准输入，关闭输入或输入 `quit` 即退出。端口不对局域网开放，同机进程可使用它。命令行序号从 1 开始，Rust 接口的索引从 0 开始。

| 命令 | 行为 |
| --- | --- |
| `status` | 返回流量、连接数、出口序号、规则数和分类计数，不输出原始日志 |
| `select 2`、`select-ai 1` | 分别切换普通出口和 AI 出口 |
| `best`、`best-ai` | 主动联网测速，最多 12 个候选、6 个并发，全部失败保留原选择 |
| `network` | 通知网络变化，清理旧评分和 DNS 缓存。有活动连接时避免调用会全量断开的重置接口 |

## 源码取舍和边界

- 复用 [Concord 引擎](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/crates/engine/src/engine.rs) 的传输、路由、DNS 和用户态 TCP/IP 栈。独立命令行直接调用 Rust API，客户端通过受限的回环控制器调用相同实现。保留上游校验过的依赖分支，禁用脚本、MITM 和系统校时。
- Orbsi 的 [策略生成](../orbsi-core/src/parser/mod.rs) 负责订阅隔离、规则优先级、Fake-IP 和 AI 出口映射。内置 MRS 快照写入受控缓存，客户端允许经策略校验的 HTTP 提供器按需刷新。临时运行目录在正常退出时清理。诊断只暴露稳定类别和数值。
- 参考 [Concord 的尾延迟判断](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/crates/group/src/smart/latency.rs)，两个后端共用 [Orbsi 的近期评分](../orbsi-core/src/quality.rs)。自动选择仅考虑本轮探测成功的节点，AI 分组优先非受限地区。没有后台常驻探测。
- [宿主管理的 TUN](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/crates/engine/src/engine/tun.rs) 通过 Unix 上的 `Kernel::start_tun` 接受已打开的设备。路由安装、物理出口绑定和 VPN 套接字保护仍由宿主负责。当前命令行不会提权或安装全机路由。客户端进程在桌面平台由内核管理设备，Android 使用宿主提供的 VPN 描述符。
- 临时配置的节点选择由宿主保存。内核保留组校验、发布锁、探测与变更事件，切换时跳过临时目录里的选择写回。普通切换可继续复用健康的连接。
- 收到换网通知且存在活动流时，先刷新解析器，再让 AnyTLS、gRPC、XHTTP 停止借出旧连接。空闲连接直接释放，在用连接随最后一个使用者退出。随后同步拆除已建立的 UDP 映射，下一包触发重新关联，原 TCP 流不受这一步影响。仅在确认换网或需要重建链路时通知，普通节点选择不会拆除 UDP 会话。无活动流时沿用上游全量重置。
- 没有换网通知时，UDP 在实际发包时采样已双向通信的代理会话。持续有发无收才允许局部重建，同一关联冷却 15 秒。默认 gRPC 池在写入和探测都无应答时停止向可疑连接分配新流，原有流保留恢复宽限期，同一客户端冷却 10 秒。显式连接池限制和周期探测参数保持原行为。详见[实测与限制](../../scripts/qa/tun/FAST_RECOVERY.md)。该策略不负责迁移已失效的 TCP 流，其他协议和外层多路复用仍需分别验证。
- UDP 会话排空或运行时清理时唤醒扫描器，复查流表和会话表后退出。正常空闲计时和关闭宽限期不变。参见 [Android TUN 实测](../../scripts/qa/tun/LIFECYCLE.md)。
- `dhcp_as_system` 表示 Concord 把接口 DHCP 上游解析为系统 DNS，不能保证绑定到原接口。`rule_unreachable` 来自 Orbsi 在普通 MATCH 后保留的拒绝规则。Concord 的[路由实现](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/crates/tunnel/src/route.rs)在 UDP 候选不支持 UDP 时会继续查找，因此保留这条保护。两项差异仍需在系统 TUN 接入时复核。

## 验证与授权

[转发测试](tests/forward.rs) 用本机合成节点验证切换前后的连接、独立 AI 分流和拒绝路径。macOS 测试用一对 Unix 数据报套接字模拟 utun，发送真实 IPv4/UDP 和 DNS 数据，经过本地 SOCKS5 中继，再验证回包的虚拟源地址。测试不启用系统 TUN，不需要客户订阅。

Orbsi Engine 使用 GPL-3.0-only。Concord 源码固定在 [75f4014f](https://github.com/concord-net/concord/tree/75f4014f32e149732979cf167485820199263400)，上游声明 GPL-3.0-or-later。参见 [Concord 许可证](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/LICENSE) 和 [第三方声明](https://github.com/concord-net/concord/blob/75f4014f32e149732979cf167485820199263400/THIRD_PARTY_NOTICES.md)。对应文件随源码下载保留。
