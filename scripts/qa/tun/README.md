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

三方比较可在构建 QA 包时用 `QA_PREVIOUS` 指定自己预先编译的旧版 ARM64 `tun_qa` 可执行文件，支持绝对路径或仓库相对路径。除 turnover 外，运行顺序改为旧版、新版、Mihomo、Mihomo、新版、旧版，持续流只取前三次。详见[复测记录](LIFECYCLE.md)。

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

## 测量方法

- Java 把 TUN 描述符交给测试进程，父进程保留它，每次只启动一个被测内核。Rust 通过标准输入接收描述符，Mihomo 使用 fd 3。Rust 端通过应用私有目录中的 Unix 套接字接收控制命令。两个客户端均使用 Orbsi 策略构建器生成的同一份合成节点和订阅规则。禁用系统代理和 LAN 分享。测试节点只响应本地数据，绝不拨号到目标地址。
- ready_ms 从启动进程计至正确节点回传标识，包含探测轮询。dial 从 TCP 拨号开始，含首次应用层字节。echo 是持久流往返。dns 是独立 A 查询并核对 Fake-IP 网段。udp64 / udp1100 逐包核对内容。parallel 为 16 条并发连接，每条 16 次回显。大流量每方向 64 MiB，下载计到客户端收完，上传计到服务端回执。只核对字节数，没有做文件哈希。
- small_cpu_ms、transfer_cpu_ms 是被测子进程的 CPU 时间，按镜像 CLK_TCK=100 换算，粒度 10 ms，不包括施压端和服务端。rss_kib 取启动稳定后，load_rss_kib 取大流量完成后，不能代表峰值。文件描述符在进程内采样，末次采样包含尚未到期的 UDP 映射和复用池。
- network_ok 是收到换网命令回执，network_kept 是旧流回显。故障注入让当前出口拒收新连接，再由测试驱动显式切到第二出口，recovery_ms 从发出切换命令至新出口确认，不包括自动发现故障。select 测 24 次交替切换的控制回执。churn 另测 24 次，每次检查切换、新连接节点标识和原流回显。reject 检查目的规则拒绝且回环服务端没有收到连接。stop_ms 包含进程清理和等待退出。
- 原始结果只保存固定类别和数字，不采集配置、地址、凭据、流量内容或原始内核日志。独立 APK 没有生产 App 的 VPN 底层套接字保护和全局路由职责，不能作为正式版本安装。

见[首次对照](RESULTS.md)和[生命周期复测](LIFECYCLE.md)。
