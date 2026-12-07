Orbsi 持续连接验收

测试程序单独运行，不会打进 Orbsi。把网络负载放在已授权的测试系统内。日常验收使用 Orbsi 导入的订阅。双内核对照只给隔离内核提供目标节点的临时配置，探测客户端不接收订阅地址或密钥。

Windows
在仓库根目录执行以下命令，生成的程序只在测试虚拟机内运行。
  go build -o stream.exe scripts/qa/stream/main.go scripts/qa/stream/pair.go
测试机中连接目标节点后，在与 Orbsi 分开的普通用户进程内运行。
  stream.exe run 1800 sample.csv

Android 15 ARM64
使用 Go、JDK 17 或更新版本与 Android SDK 35。项目脚本从 JAVA_HOME 和 ANDROID_HOME 取得环境。构建时生成一次性测试签名。
  scripts/qa/build-android-probe.sh probe.apk
  adb install -t --user <测试用户编号> probe.apk
在测试用户内连接 VPN 后启动独立前台服务。
  adb shell am start --user <测试用户编号> -n dev.orbsi.netprobe/.Launch --ez real true --ei seconds 1800
进程结束后查看测试应用私有目录的 files/exit、files/diagnosis 和 files/sample.csv。开发版模拟器可用 run-as --user 或管理员调试会话读取。不要用 shell UID 替代测试应用发起长连接，也不要关闭系统冻结机制。

判读
主连接每两秒向公开测速服务请求 32 KiB，复用同一条 TLS 连接。另一个站点每十二秒做一次独立 HTTPS 204 检查。每次请求的总期限为四秒，包括需要时的 TCP 连接和 TLS 握手。使用外部测试服务会消耗订阅流量。核对主连接源端口、Mihomo 连接链、目标节点和前后台状态，保留不含凭据的测量结果。
结果按通道及请求序号区分。bulk 为主连接，check 为每次新建的对照连接。主连接序号变化表示重建过连接，ok_close 表示服务端明确要求关闭。非零退出码或缺少完成记录时检查明细，不能只看最后一次成功。切换节点要另开一轮，避免把主动切换计作断流。

本地对照
仅在隔离环境运行 transfer_fixture.go 的 fixtures 与 server 命令。载入其合成配置并选择全局模式。Android 测试服务省略 --ez real true 时只运行本地回环对照，结果写在 files/result 和 files/diagnosis。脚本分别记录读写错误、操作耗时和超时标志。接收失败使用退出码 5，内容不符使用退出码 6。关联 Android 的 am_freeze 和 InetDiagMessage 时必须匹配同一个 UID。

同步对照（仅限隔离测试配置）
用相同的 IPv4 地址、证书域名与 HTTPS 204 目标。为了分离客户端与内核的影响，隔离配置需另设四个仅监听 127.0.0.1 的 SOCKS 入站。38681 指向当前节点，38682 指向另一台服务器上的同协议节点，38683 指向同一入口地址上的另一协议节点，38684 走 DIRECT。测试后退出隔离配置。不要把诊断入站写入日常订阅。
Windows 使用以下参数。开始时刻是本虚拟机的 Unix 毫秒时间。先估计两端时钟偏差，再换算同一个物理时刻。每轮间隔 10 秒。
  stream.exe pair <开始时刻> <轮数> sample.csv <目标IPv4>
Android 在上述测试服务启动命令中，将 --ez real true --ei seconds 1800 换成以下参数。
  --el pair_start <开始时刻> --ei rounds <轮数> --es target <目标IPv4>
tun、same、other、sibling、direct 五路均独立新建连接。起点依次错开 250 ms，每一路在两端同步发起。每次都要核对控制器实际链路。内核若按握手中的域名替换了原地址，只能认定域名相同，另做固定 IP 对照时要再次核对目标地址。
所有 _us 字段都是从本次请求开始计的累计微秒，-1 表示未到达。sent_us 为写入请求完成时刻，first_us 为收到首个已解密响应字节的时刻。若日志记录 headers_timeout，以 total_us 减 sent_us 估算实际等待时间，不应把总期限直接当作响应头耗时。已完成一轮但包含失败时退出码为 10，发生 HTTP 403 或 429 时停止后续轮次。

双内核同步对照
在没有开启其他 VPN 的测试系统中运行。使用同一份节点配置，为两个内核各建一个仅监听 127.0.0.1 的 SOCKS 入口，Mihomo 使用 38681，Xray 使用 38685。仅保留选定节点作为代理出口，核对入口地址、端口、认证、传输、指纹和 TLS 参数。关闭嗅探改写和多路复用。直连对照由探测客户端直接请求给定 IPv4，不经过两个内核。本模式隔离内核差异，不覆盖应用 TUN 或 Android VPN 生命周期。

Windows 在隔离工作目录启动上述两个内核，确认端口归属后执行
  stream.exe duel <本机起始Unix毫秒> 720 sample.csv <目标IPv4>
Android 使用与项目匹配的 ARM64 内核和经过校验的对照内核。将两份可执行文件命名为 libmihomo.so 和 libxray.so，放进仅含测试二进制的目录，构建独立测试应用
  QA_DUEL_DIR=<目录> scripts/qa/build-android-probe.sh probe.apk
安装到测试用户后，将临时配置以 m.yaml 和 x.json 文件名写入测试应用的私有 files 目录。按前文的同步启动方式额外传入 --ez duel true 并指定轮数。服务会启动两个独立子进程，结束时一起退出。核对 files/exit、files/sample.csv、files/mihomo.log 和 files/xray.log，退出码 -3 表示内核意外退出。测试结束删除隔离配置和原始日志，卸载测试应用。不要分发含对照内核的测试应用。

每 5 秒一轮，最多 720 轮。奇数轮向两个内核传递相同的域名，偶数轮传递相同的 IPv4。每轮三路以同一个时间点为准同时发起，HTTP Host、SNI、证书验证、GET 请求和 4 秒总期限一致。unix_us 是本机开始时刻，destination 是实际传入的地址类型。校时后按轮次与通路匹配，使用内核日志中的源端口、目标、时间和出站标签复核。比较同一轮的错误阶段和首字节延迟。域名请求无法从客户端确定节点端最终解析的 IP。两台客机可能共用外部线路，不能把单次不同步的超时直接判为内核缺陷。
