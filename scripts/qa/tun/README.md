# Android TUN 隔离对照

只用于一次性 Android 15 ARM64 AOSP 虚拟机。使用空白 AVD、关闭快照，关闭来宾的 Wi-Fi 和移动数据。确认没有其他 VPN。不要对日常手机执行。该测试使用系统 VpnService 创建 TUN，按包名仅捕获测试程序，MTU 1280，路由范围只有 198.18.0.0/16 和 192.0.2.0/24。上游只监听虚拟机内的 IPv4 回环地址，不接收用户配置。

## 构建

macOS Apple Silicon，Rust stable 1.100.1、Go 1.27.4、JDK 17、Android SDK / Build Tools 35、NDK r27c。配置 ANDROID_HOME、ANDROID_NDK_HOME、JAVA_HOME，确保 go、adb、Rust、CMake 3.31、Ninja 与 bsdtar 可用。在仓库根目录执行。

```sh
rustup target add --toolchain stable aarch64-linux-android
python3 scripts/build-engine.py build --release --android --tun-qa
mkdir -p crates/orbsi-ui/.nsh/orbsi-android/library/jni/arm64-v8a
scripts/build-android-core.sh crates/orbsi-ui/.nsh/orbsi-android/library/jni/arm64-v8a/libmihomo.so
SUITE=base scripts/qa/tun/build.sh
```

构建脚本校验项目指定的 Mihomo Android 哈希。每次生成仅用于测试的临时 APK 签名。每轮测试完成后先取回结果，再卸载 QA 应用，重新构建下一套负载。SUITE 支持以下值。

- `base` 用两个本地 SOCKS5 出口，顺序为 R M M R M R R M。
- `anytls,grpc,xhttp` 使用临时 TLS 证书及 SHA-256 指纹校验，按协议分别运行 R M M R。gRPC 和 XHTTP 使用 VLESS，XHTTP 启用 stream-up 及复用。两端共同使用 Mihomo 作为回环服务端。AnyTLS 的两个出口各自使用独立服务端进程。
- `soak` 对两个客户端各进行一次 60 秒的 gRPC 连续流测试。
- `compare` 顺序运行 SOCKS5、AnyTLS、gRPC 和 XHTTP。
- `turnover` 专测四种协议的控制、故障恢复与退出。每个进程保持一条 TCP 流，先做一次 UDP 回显激活清理任务，再做换网、故障和切换测试，随即关闭。指定旧版时三个内核按六种排列各跑一次。双内核时各跑四次。
- `pools` 为三个加密协议的第一个出口增加来宾回环 TCP 转发器，只计数底层连接，保持 TLS 端到端。保留一条旧流，16 路并发结束后采样，再发换网通知，建立新流并关闭旧流。三个阶段各等 250 ms 采样，分别记录 before、held、released。accepted 记录建立新流时新增的底层连接数。kept 和 next_kept 分别校验新建流之后的旧流和旧流关闭之后的新流。随后用这条新流持续回显，连发 12 次换网通知，每次另建一条短流。cycle_accepts 为新增底层连接总数，cycle_held 和 cycle_released 分别在最后一条短流和长流关闭 250 ms 后采样。
- `recovery` 对四种协议先按固定序号丢弃 10% 的 UDP 回包，再模拟旧回程不可达、双出口故障、备用出口先恢复、原出口恢复和被测进程暂停。可传入旧版做三方比较。默认 R M 各一次。
- `rebind` 在旧 UDP 回程失效后，对同一目标用旧套接字和新源端口并行观察 5 秒，逐次交替发包。可指定 QA_PREVIOUS，每个内核在各协议上各跑一次。
- `endurance` 对 gRPC 连续运行，每个内核 6 分钟，原 TCP、UDP 套接字始终不变。每 250 ms 回显，每 2.5 秒发换网通知、切出口并核对新流和 DNS，每 15 秒记录 tick、进程 CPU 毫秒、RSS KiB 和 FD 数。默认依次运行两端。同包分开执行时在启动前用 `adb shell run-as dev.orbsi.tunqa` 在应用私有 files 目录创建空文件 `rust-only` 或 `mihomo-only`。
- `silent` 不发换网通知，先做短暂停顿再让旧 UDP 关联持续失效。`deadpool` 在 gRPC 的加密层外丢弃原连接的回程，允许新连接，两组可用 QA_PREVIOUS 做三方对照。
- `flap` 测 gRPC 反复抖动。在一条 UDP 关联上制造 1.6 秒与 2 秒的短暂中断，再让旧回程失效，恢复后测试 3 秒丢包。对 TLS 回程用延迟放行模拟三次 1.6 秒停顿和一次 2.8 秒停顿，再在 3.2 秒停顿期间分批发起 12 个请求。核对新建关联数、底层连接数及原流回显。
- `paired` 和 `paired3` 必须传 QA_PREVIOUS。按下文执行来宾脚本，六轮各跑 UDP 独立丢包、并行 TCP 丢包两个阶段。来宾对参考端返回的大包使用固定计数规则，每个方向固定延迟 30 ms。保留脚本输出并核对每个阶段，paired 每 72 次请求丢 6 个大包，paired3 每 100 次请求丢 3 个大包。
- `overnight` 必须配合下文的独立双机运行器。每边保持一个进程 8 小时，证书和测试端连接期限均为 10 小时。
- `weak` 和 `power` 使用下文的来宾脚本，分别模拟弱网和 Android Doze。两项及 endurance 只比较当前 Rust 与 Mihomo。

三方比较可在构建 QA 包时用 `QA_PREVIOUS` 指定自己预先编译的旧版 ARM64 `tun_qa` 可执行文件，支持绝对路径或仓库相对路径。除 turnover 和 rebind 外，三方比较运行顺序改为旧版、新版、Mihomo、Mihomo、新版、旧版，soak、rebind、silent、flap 和 deadpool 只取前三次。详见[复测记录](LIFECYCLE.md)。

## 执行和回收

将 ANDROID_SERIAL 显式指定为本轮专用模拟器。命令中任何前置检查失败都应停止。通过虚拟机内系统 VPN 授权对话框授权测试程序，也可以在一次性 AOSP 测试镜像中通过测试工具授权该包。保持屏幕解锁。

```sh
set -eu
test "$(adb -s "$ANDROID_SERIAL" shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb -s "$ANDROID_SERIAL" install -t target/tun-qa.apk
adb -s "$ANDROID_SERIAL" shell am start -W -n dev.orbsi.tunqa/.Launch
# 等待 files/exit 出现，值应为 0。期间可读取下面的聚合数据查看进度。
adb -s "$ANDROID_SERIAL" exec-out run-as dev.orbsi.tunqa cat files/metrics
adb -s "$ANDROID_SERIAL" exec-out run-as dev.orbsi.tunqa cat files/exit
adb -s "$ANDROID_SERIAL" uninstall dev.orbsi.tunqa
```

### 来宾故障注入

仅在名为 OrbsiTunIsolated 或 OrbsiTunControl 的一次性 AOSP 模拟器中运行。使用新安装的 QA 包，保持 Wi-Fi 和移动数据关闭。各套负载分别构建和安装。先在来宾用 `adb root` 切换测试镜像的 adbd，等待设备就绪。确保 ACTIVATE_VPN 已授权。用下面的命令代替上面的 am start，脚本负责启动并与程序同步。

```sh
# suite 与构建 QA 包时的 SUITE 相同，只能为 weak、paired、paired3 或 power
adb -s "$ANDROID_SERIAL" shell sh -s -- "$suite" < scripts/qa/tun/guest-faults.sh
```

脚本只接受来宾固定的故障步骤。弱网仅对来宾 lo 上两个参考服务端 TCP 端口使用 NetEm，单向 30 ± 8 ms 和 3% 随机丢包，中途改为 100% 丢包，恢复后删除临时队列。保留输出的累计包数和丢包数，可验证实际注入。若镜像关闭了深度空闲，脚本会临时打开并在退出时恢复。Doze 通过来宾熄屏、模拟拔电和强制深度空闲进入 IDLE，等待 8 秒后解除，再检查 ACTIVE。脚本退出后仍需确认 files/exit 和指标。若调试中断，直接销毁该一次性虚拟机。

### 一次性过夜任务

在 macOS 上配置 ANDROID_HOME 和 ANDROID_USER_HOME，用 `SUITE=overnight scripts/qa/tun/build.sh` 构建。运行器使用本地 Android 35 default ARM64 镜像，在全新的输出目录内创建两个临时 AVD，分别使用 5572、5574。端口占用、身份不符、已有 VPN 或来宾无线网络未关闭时停止。保持外接卷在线，账户保持登录。正在测试时用 caffeinate 临时防止系统空闲睡眠，不修改电源偏好。进程退出后自动释放。

```sh
apk="$PWD/target/tun-qa.apk"
digest=$(shasum -a 256 "$apk" | cut -d' ' -f1)
python3 scripts/qa/tun/overnight.py "$apk" "$digest" "$PWD/target/night-smoke" --smoke
python3 scripts/qa/tun/overnight.py "$apk" "$digest" "$PWD/target/night-full"
```

默认立即运行，可传带 UTC 偏移量的 `--at` ISO 日期时间。预演 65 秒。正式测试每秒检查原 TCP、UDP，每 30 秒切换和验证 DNS、新连接，每分钟采样一次。status.json 只在两端完成全部检查后写 passed。原始聚合计数与每分钟的 CPU、RSS、FD 数在 rust.jsonl 和 mihomo.jsonl。到期超过一小时才唤醒会记录 missed，停顿超过 5 秒会中止，避免用补跑掩盖休眠。

## 测量方法

- Java 把 TUN 描述符交给测试进程，父进程保留它，每次只启动一个被测内核。Rust 通过标准输入接收描述符，Mihomo 使用 fd 3。Rust 端通过应用私有目录中的 Unix 套接字接收控制命令。两个客户端均使用 Orbsi 策略构建器生成的同一份合成节点和订阅规则。禁用系统代理和 LAN 分享。测试节点只响应本地数据，绝不拨号到目标地址。
- ready_ms 从启动进程计至正确节点回传标识，包含探测轮询。dial 从 TCP 拨号开始，含首次应用层字节。echo 是持久流往返。dns 是独立 A 查询并核对 Fake-IP 网段。udp64 / udp1100 逐包核对内容。parallel 为 16 条并发连接，每条 16 次回显。大流量每方向 64 MiB，下载计到客户端收完，上传计到服务端回执。只核对字节数，没有做文件哈希。
- small_cpu_ms、transfer_cpu_ms 是被测子进程的 CPU 时间，按镜像 CLK_TCK=100 换算，粒度 10 ms，不包括施压端和服务端。rss_kib 取启动稳定后，load_rss_kib 取大流量完成后，不能代表峰值。文件描述符在进程内采样，末次采样包含尚未到期的 UDP 映射和复用池。
- network_ok 是收到换网命令回执，network_kept 是旧流回显。故障注入让当前出口拒收新连接，再由测试驱动显式切到第二出口，recovery_ms 从发出切换命令至新出口确认，不包括自动发现故障。select 测 24 次交替切换的控制回执。churn 另测 24 次，每次检查切换、新连接节点标识和原流回显。reject 检查目的规则拒绝且回环服务端没有收到连接。stop_ms 包含进程清理和等待退出。
- 原始结果只保存固定类别和数字，不采集配置、地址、凭据、流量内容或原始内核日志。独立 APK 没有生产 App 的 VPN 底层套接字保护和全局路由职责，不能作为正式版本安装。

见[快速恢复与防抖](FAST_RECOVERY.md)、[同条件丢包与静默恢复](STALLS.md)、[首次对照](RESULTS.md)、[生命周期复测](LIFECYCLE.md)和[断流恢复实测](RECOVERY.md)。

## v0.5.0 双内核回归

沿用上文的环境和临时 AVD。先运行 `scripts/run-android.sh --build-only`、`python3 scripts/build-engine.py build --release --android --tun-qa`，再运行以下命令。输出目录必须尚不存在。

```sh
SUITE=service scripts/qa/tun/build.sh
python3 scripts/qa/tun/overnight.py "$PWD/target/tun-qa.apk" "$(shasum -a 256 target/tun-qa.apk | cut -d' ' -f1)" "$PWD/target/service-qa" --service
```

同一虚拟机依次用两个客户端内核的实际启动参数、VPN 文件描述符和认证控制接口，检查断流、新旧连接、24 次切换、DNS、UDP 和拒绝规则。地区核验目标在模拟节点上被故意断开，测试要求切换前后都观察到核验请求且未向受保护目标发起连接。本测试不证明真实出口的地理位置。

[0.5.0 开发版实测记录](service-0.5.0.jsonl)来自 Android 15 ARM64 空白模拟器。两个内核各 24 次选择和 24 次切换后拨号均成功，断网、恢复、拒绝、UDP、DNS 和旧连接保持检查通过。两个模拟节点均未收到受保护目标的请求。测试程序通过控制接口显式切换节点，生产客户端的自动选优另做状态机和候选核验测试。单轮回环数据不能用于推断公网延迟。
