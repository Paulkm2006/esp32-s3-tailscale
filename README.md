# ESP32-S3 Tailscale IPv4 出口 / 子网路由器

为 **4 MB Flash + 2 MB Quad PSRAM、ESP-IDF v6.1** 编写的串口配置固件。应用层为 C，只启用 Wi-Fi STA、串口 REPL、Tailscale 协议及 lwIP 转发/NAPT。没有 Web UI、AP、文件系统或 OTA 分区。

**状态：实验性实现。已通过 ESP-IDF 6.1 编译、主机测试，以及本板启动、USB REPL、NVS 持久化、联网注册和 WireGuard ICMP 实测（UDP 直连及强制 DERP）。手机经出口的 DNS 和网页已确认恢复；后续性能修复版的手机体验、持续负载、吞吐及完整子网验收仍待验证。**

没有使用 Csontikka/esp32-tailscale-subnet-router 工程。第三方代码只取自独立的 [MicroLink](https://github.com/CamM2325/microlink) 协议组件（裁剪和修改后随源码提供）、其 WireGuard 实现及 cJSON；来源、版本和修改见 [THIRD_PARTY.md](THIRD_PARTY.md)。

本版功能与边界：

- 串口配置 Wi-Fi、auth key、hostname；配置和设备身份写入 NVS，重启后保留。
- `tailscale exit on/off` 实时改变本地转发策略并同步宣告；`route add/del/clear` 管理最多 8 条 IPv4 子网路由。
- WireGuard 加密；DISCO/STUN 尝试 UDP 直连；DERP 中继回退；提供强制 DERP 模式用于测试。
- 出口 PeerAPI `/dns-query` 服务，支持 GET/POST、HTTP 连接复用和 Wi-Fi 上游 DNS 转发。
- **实际出口仅支持 IPv4**（TCP、UDP、ICMP）。开启出口时宣告 `0.0.0.0/0` 与 `::/0`，IPv6 报文在固件内丢弃。两条宣告是官方客户端识别 exit node 的条件，参见官方 [ContainsExitRoutes](https://github.com/tailscale/tailscale/blob/main/net/tsaddr/tsaddr.go)。这不提供 IPv6 Internet；不适合需要 IPv6 连通性的场景。
- 使用上游 Wi-Fi 地址进行 SNAT，LAN 设备无需配置到 `100.64.0.0/10` 的回程路由。子网目标必须能经 Wi-Fi 上游网络到达。
- 默认 32 个 peer，MicroLink 和 WireGuard 共用同一容量配置；64 KiB 控制消息缓冲。ACL 最多 128 条规则，共享 256 项来源范围和 256 项目标/端口范围，不展开来源与目标的笛卡尔积。超出容量会拒绝整组 ACL；超过 peer 容量的节点不会加载，过大的控制消息会导致重连。没有实测吞吐数据。

## 构建与烧录

```bash
# 若当前 shell 尚未加载 IDF：
. "$HOME/.espressif/v6.1/esp-idf/export.sh"
idf.py set-target esp32s3
idf.py build
idf.py size
idf.py -p /dev/ttyACM0 flash monitor
```

串口路径按实际设备替换。当前默认使用 **原生 USB Serial/JTAG**，适合本板的 `/dev/ttyACM0`。如果改用外部 USB 转串口连接 UART0，请在 `idf.py menuconfig` → Component config → ESP System Settings 中将主 console channel 改为 Default: UART0（115200 baud），再编译。默认禁用副控制台，避免把只输出日志的接口误认为 REPL。

2 MB PSRAM 默认使用 **Quad SPI、80 MHz**。如果模块参数不同，请按模块规格修改 PSRAM 设置；不要对 2 MB Quad PSRAM 使用 Octal 模式。启动会打印检测到的 PSRAM 大小。

分区表使用 64 KiB NVS 和一个 `0x3E0000` 字节的 factory app，末端恰好是 4 MB。修改分区表后若设备已有其他固件的 NVS 布局，可能需要首次 `idf.py erase-flash`；该操作会删除板上所有配置和身份，请自行确认后执行。

`sdkconfig.defaults` 用于生成新的 `sdkconfig`；已有的 `sdkconfig` 优先。更改 defaults 后，请同时检查 menuconfig 中的实际取值。

## 首次串口配置

```text
wifi connect "你的 WiFi SSID" "你的 WiFi 密码"
tailscale authkey tskey-auth-替换为你的密钥
tailscale hostname esp32-exit
tailscale exit on
route add 192.168.1.0/24
tailscale up
tailscale status
```

SSID 或密码含空格时需加双引号。开放 Wi-Fi 可省略密码。连接 Wi-Fi 后先通过 SNTP 校时，再建立 Tailscale 连接；这是 HTTPS 控制公钥获取及 DERP 证书验证所需。默认时间服务器为 `time.cloudflare.com` 和 `pool.ntp.org`，网络需允许 NTP、HTTPS、控制平面的 TCP 80；直连还需 UDP。TCP 80 上传输的控制数据由 TS2021 Noise 加密，其服务器公钥从验证证书的 HTTPS 接口取得。

然后在 [Tailscale 管理控制台](https://login.tailscale.com/admin/machines)批准设备、exit node 和所宣告的子网路由，并检查 tailnet 策略是否允许相应流量。auth key 的预授权不等于路由已批准；参见官方[出口节点配置](https://tailscale.com/docs/features/exit-nodes/how-to/setup)。

子网路由和出口开关自动持久化。更换正在使用的 auth key 或 hostname 后需要 `reboot`。`tailscale down` 保存停用状态并立即重启；再次执行 `tailscale up` 可启用。

## 命令

| 命令 | 行为 |
| --- | --- |
| `help` | 显示串口命令 |
| `wifi connect "SSID" ["PASSWORD"]` | 保存配置并连接 Wi-Fi，掉线自动重连 |
| `wifi reconnect` | 使用已保存的凭据重新连接，无需再次输入密码 |
| `wifi disconnect` | 本次运行停止 Wi-Fi 和自动重连，保留已保存的配置 |
| `wifi list` | 扫描 2.4 GHz AP，列出 SSID、RSSI（dBm）、信道、认证方式和 BSSID |
| `wifi status` | 查看 SSID、RSSI 和 IPv4 |
| `tailscale authkey KEY` | 保存 auth key，已启动时重启生效 |
| `tailscale hostname NAME` | 保存 hostname，已启动时重启生效 |
| `tailscale up` | 保存自启动状态，Wi-Fi 和时间就绪后连接 |
| `tailscale down` | 保存停用状态并重启 |
| `tailscale exit on` / `off` | 开关 IPv4 出口及两条默认路由宣告 |
| `tailscale transport auto` | 尝试直连，保留 DERP 回退 |
| `tailscale transport derp` | 强制 WG 数据经 DERP，忽略直连 WG 数据 |
| `tailscale derp region ID` | 保存主 DERP 区域（1..65535）；Tailscale 已启动时执行 `reboot` 生效 |
| `tailscale derp list` | 查看已保留的 DERPMap 区域和节点，标记运行中指定的区域 |
| `tailscale status` | 查看 VPN 状态、IP、WireGuard/DERP 就绪状态、peer 数量、ACL 项数、路由和空闲内存 |
| `tailscale peers` | 查看已加载 peer 及路径；pending 不代表已建立隧道 |
| `ping IPv4 [次数]` | 执行真实 ICMP，默认 4 次，允许 1..10 次；100.64.0.0/10 目标绑定 WireGuard，其余目标使用 Wi-Fi |
| `route add IPv4/CIDR` | 保存、规范化并宣告路由，例如 `.17/24` → `.0/24` |
| `route del IPv4/CIDR` | 删除相应路由 |
| `route clear` | 清除子网路由；出口开关独立 |
| `route list` | 仅列出配置中的默认/子网路由宣告，标记 IPv6 阻断；不表示管理端已批准 |
| `reboot` | 重启 |

路由目前接受单播 IPv4 `/8` 至 `/32`，拒绝默认路由和保留地址；默认路由由出口开关管理。关闭出口不会关闭仍宣告的子网路由；开启出口时，访问同一子网也可通过默认路由完成。

`wifi list` 等待扫描完成后返回，不修改已保存的凭据。已连接时执行后台扫描；正在连接时会暂停这次连接，扫描结束后按原状态继续连接。主动 `wifi disconnect` 后也可以扫描，扫描结束仍保持断开。隐藏 SSID 显示为 `(hidden)`；ESP32-S3 只支持扫描 2.4 GHz AP。

`VPN state` 来自协议库：`-1` 未启动、`0` idle、`1` 等待网络、`2` 连接中、`3` 注册中、`4` 已连接、`5` 重连中、`6` 错误。`已连接` 仅表示控制平面连接状态，需结合 DERP 状态和实际流量验证。

`tailscale status` 还显示 `ACL status`、WireGuard 会话数量、UDP/DERP 收发计数，以及解密后 IPv4 报文的接受/丢弃计数。`ACL entries` 现在统计紧凑规则数，多个来源、目标及协议可保存在同一条规则中。`tailscale peers` 的 `WG up` 表示已有会话密钥，`direct` 表示已发现 UDP 路径，仍需实际 ICMP 或业务流量验证可达性。

例如 `ping 192.168.50.1 3` 检查上游网关，`ping 100.x.y.z 4` 检查远端 peer；命令等待这一组探测结束，打印序号、TTL、往返时间和丢包率。Tailscale 目标必须已加载，命令会尝试握手并最多等待 5 秒，再开始 ICMP；每次回应超时为 2 秒，普通 Wi-Fi 目标为 1 秒。该功能不支持域名或 IPv6。它不同于客户端默认的 `tailscale ping`（DISCO 探测）；客户端可用 `tailscale ping --icmp` 验证相同的 ICMP 数据路径，参见官方 [ping 命令实现](https://github.com/tailscale/tailscale/blob/main/cmd/tailscale/cli/ping.go)。

## 自定义 DERP 区域

服务器必须已由账号控制平面通过 `DERPMap` 下发。使用区域 ID 选择，例如自建区域 901：

```text
tailscale derp region 901
reboot
tailscale status
tailscale derp list
```

设置写入 NVS；重启会保留 Wi-Fi、身份、出口和路由。`status` 的 `DERP configured region` 显示保存值，`DERP endpoint` 显示实际连接的区域、域名及端口；有 `reboot pending` 时表示运行中的配置还未更新。验证时应看到实际端点为 901。初次未设置此选项时沿用区域 9，不进行自动延迟选区。

该选择用于注册、所有相关 MapRequest 的 `Hostinfo.NetInfo.PreferredDERP` 和实际 DERP 拨号，不接受服务器回显的旧 HomeDERP 覆盖。地图仍最多保留 32 个区域、每区 4 个节点，但指定区域优先保留，避免 901 排在官方区域之后被截掉。区域没有可用节点或连接失败时会明确报错并重试；不会悄悄切回官方区域。`list` 仅显示保留的地图，不代表列出的每个区域都已连接。

支持地图下发的 `HostName`、显式 `IPv4`/`IPv6` 地址和 `DERPPort`；显式地址用于拨号，原域名仍用于 TLS/SNI 和 HTTP Host。TLS 证书验证保持开启；不同于 HostName 的 `CertName` 以及 `sha256-raw:` 自签名指纹暂不支持，相应节点显示 `unsupported CertName`。字段语义参见官方 [DERPMap 定义](https://github.com/tailscale/tailscale/blob/main/tailcfg/derpmap.go)。

区域选择与传输模式独立：`tailscale transport auto` 保持直连优先，DERP 使用指定区域；测速时可临时切为 `tailscale transport derp`，用 `ping` 检查，再切回 auto。STUN/NTP/控制平面地址属于各自的服务，不受主 DERP 区域选择约束。

## 客户端验证

先从一台 Linux Tailscale 客户端测试（将 IP 替换为 `tailscale status` 显示的 ESP32 地址）：

```bash
tailscale ping 100.x.y.z
ping -c 3 100.x.y.z
sudo tailscale set --accept-routes=true
ping -c 3 192.168.1.1
sudo tailscale set --exit-node=100.x.y.z
curl -4 https://api.ipify.org
```

本版提供出口 **PeerAPI DNS**：在 WireGuard 地址的 TCP 52525 监听 HTTP `/dns-query`，宣告 `peerapi4` 和 `peerapi-dns-proxy` 服务。支持 RFC 8484 GET（base64url）与 POST，转发原始 DNS 报文给 Wi-Fi DHCP 下发的主 DNS，支持 A、AAAA、HTTPS 等记录；UDP 回应截断时重试 TCP。客户端无需关闭 Tailscale DNS 接管。升级后如客户端仍缓存旧服务，请取消再重新选择出口。

监听 socket 同时绑定 WG 地址和 WG 接口；只允许拥有出口权限的 peer，权限检查与官方 PeerAPI 一样以 ACL 对 `0.0.0.0:53/TCP` 的许可为依据。关闭出口或撤销 ACL 后拒绝查询。最多 4 个客户端，支持 HTTP keep-alive，空闲连接可让位于新连接，繁忙时让新连接等待 listen backlog。查询上限 1 KiB、回应 4 KiB、未完成/空闲连接时限 8 秒；上游 DNS 交换串行处理，每次读写超时 2 秒。只有上游提供的名字可解析，不实现本机 MagicDNS 名称服务或 split DNS。`tailscale status` 显示监听端口及查询/成功/上游错误/权限拒绝/等待槽位次数。

必须分别验证两条数据路径：

1. 在 ESP32 上执行 `tailscale transport derp`，确认 DERP connected，再测试 ping、网页及子网访问。
2. 执行 `tailscale transport auto`，从支持直连的网络测试，观察 `tailscale peers` 与客户端 `tailscale ping`。如果 NAT 或网络不允许打洞，保持 DERP 属于正常行为。
3. 保持客户端选择该出口，执行 `tailscale exit off`，确认新 IPv4 Internet 流量被阻止，控制台宣告随后撤销；仍宣告的子网可继续访问。
4. 删除子网路由并关闭出口，确认该子网不可再经 ESP32 访问。
5. 在 tailnet 策略中撤销访问权限，确认 ACL 更新后流量停止。
6. 重启、断开/恢复 Wi-Fi，确认身份与配置保留，控制连接和 DERP 能恢复。

上述完整流量验收**尚未完成**。2026-10-19 已在 `/dev/ttyACM0` 烧录本板并通过基础实机测试及联网启动回归，见下文。联网注册和 DERP 连接通过不代表出口转发已通过。

## 基础实机验证（2026-10-19）

板卡实测为 ESP32-S3 QFN56 v0.2，4 MB 内置 Flash、2 MB PSRAM，USB Serial/JTAG。烧录 bootloader、分区表和固件后，各段 Flash 哈希校验通过。

已通过：启动并打印 `PSRAM: 2097152 bytes`；USB REPL 的 `help`、`wifi status`、`tailscale status`；出口 on/off；测试路由 `192.0.2.0/24` 增删；auto/DERP 模式配置；软件重启后出口开关、路由和模式均保留。测试结束后恢复为出口关闭、无子网路由、auto 模式，并关闭测试程序的串口连接。观测期间未出现断言失败或 panic。

初版固件重启后状态报告：空闲内部 RAM 273503 bytes，最大内部空闲块 176128 bytes，空闲 PSRAM 2087616 bytes。Wi-Fi 未连接，auth key 未设置，自启动关闭。本次不包含 Wi-Fi 连接、身份注册、DERP/直连、ACL 更新或实际 NAT/出口转发验证。

## Wi-Fi 重连修复与实机回归（2026-10-19）

`wifi connect` 原先先断开再连接，断开事件的自动重连又可能同时调用 `esp_wifi_connect()`，出现 `sta is connecting, return error`。现由 `main/wifi_manager.c` 中的一个任务统一执行启动、停止及连接；事件回调只发布状态。切换配置会等待 STA_STOP，清除上一轮断开事件后再连接；失败重试间隔从 1 秒递增到最多 30 秒。

已将修复版烧录上板，并验证连续 5 次 `wifi reconnect`、主动 `wifi disconnect` 后停止重试，以及再次重连，未复现重复连接报错或 panic。原有凭据保留于板上 NVS，未写入源码或测试记录。

该轮测试返回 `WiFi disconnected (reason 201)`，对应 ESP-IDF 的 `WIFI_REASON_NO_AP_FOUND`，当时尚未获得 IP。后续更正配置后的联网结果见下文。可执行 `wifi reconnect` 使用已保存凭据重试。

## AP 扫描实机验证（2026-10-19）

`wifi list` 已编译、烧录并在本板执行，扫描到 5 个 2.4 GHz AP；输出包含 RSSI、信道、认证方式、BSSID 和 SSID。连续两次扫描、主动断开后扫描、重连过程中扫描均通过，未出现扫描/连接冲突或 panic。主动断开后的扫描没有重新启用自动连接。已连接状态下的后台扫描路径尚未实机验证。

扫描记录逐条从驱动读取并释放，结束及错误路径都会清理驱动 AP 列表，不额外分配整个 AP 数组。扫描结果中的控制字符会替换，隐藏名称显示为 `(hidden)`；保存的 Wi-Fi 凭据保持原样。

## Tailscale 启动崩溃修复与实机回归（2026-10-19）

`tailscale up` 原先在 `netif_add` 的地址通知中触发 `LoadProhibited`：WireGuard 私有对象占用了 `netif->state`，ESP-NETIF 回调却把它当作 `esp_netif_t`。现将私有对象移至独立的 lwIP client-data 槽，原始 WG 网卡的 `state` 始终保持 NULL。WireGuard 初始化改在 `netif_add` 的 init 回调内执行，避免网卡输出函数、MTU 和 client data 被 lwIP 重置。另修复 DISCO 发现直连路径后发起握手、以及定时回退 DERP 时漏持 TCP/IP core lock 的问题。

修复版已编译并烧录，本板连续通过烧录后自启动、软件重启后自启动，以及已运行时再次执行 `tailscale up`。两次均达到 `VPN state: 4`、`WireGuard: ready; DERP: connected`，VPN IPv4 在重启后保持一致，加载 30 条 ACL；观察到多个 peer 的 DISCO 直连路径，无 panic 或 lwIP 断言。第二次联网后空闲内部 RAM 约 208 KiB（212859 bytes），空闲 PSRAM 约 1.84 MiB。Wi-Fi 凭据、auth key、身份和原有出口关闭/auto 配置均保留。

该轮固件只有 8 个 peer 槽，超过容量的节点未加载；后续已扩至 32，结果见下文。该轮仅验证启动，未进行客户端 ping、子网或出口转发验收。

## Peer 容量、出口 ACL 与板端 ping 回归（2026-10-19）

此前只有 8 个 MicroLink peer 槽，后加载的客户端被排除，导致它们的 DISCO ping 和 CallMeMaybe 被判为 unknown peer。现默认扩至 32，并让 WireGuard 使用同一个配置，编译时检查两张表容量一致。本板已加载当前可见的全部 15 个 peer。

开启出口后，原先的 ACL 编译器将来源、目标及协议做笛卡尔积，超过 128 项后整组拒绝。现按规则保留来源集合、目标/端口集合及协议位图；本次实际出口策略压缩为 2 条规则，状态为 `ACL status: ready`。主机 ASan/UBSan 回归覆盖大型集合、规则及范围池溢出、跨规则隔离，以及本机 ICMP 回应的 ID/序号/来源匹配、单次消费和 ACL 重载失效。

另修复 Wi-Fi 构建中运行时 DERP 模式更新为空操作的问题。强制 DERP 时不再通过 UDP 回应 DISCO 或宣告直连端点，WireGuard UDP 输入也会被忽略，防止远端继续保留直连路径。

已烧录并验证：

- 板端 `ping` 命令可测试 Wi-Fi 网关和 tailnet peer，参数错误会拒绝；网关探测通过。
- UDP 直连下，3 个在线 peer 分别收到 2/2 次真实 ICMP 回应；最终固件再次探测其中一个 peer，3/3 收到，RTT 19–23 ms。
- 强制 DERP 模式下，最终 4/4 收到 ICMP 回应，RTT 581–797 ms。该组测试的 WG 计数增量为 RX UDP/DERP `0/13`、TX UDP/DERP `0/8`，确认未走 UDP WG 路径。此前 1 秒超时版本曾有切换后的首包超过超时；最终 WireGuard 探测超时为 2 秒。
- 最终状态保留 `exit on`、`transport auto` 和设备身份；`VPN state: 4`、15/32 peers、ACL ready。应用镜像 992096 bytes，空闲内部 RAM 212551 bytes、PSRAM 1907532 bytes，串口已释放。详细串口记录在本地构建目录 `build/ping-final-regression.log`。

这些结果验证了板端主动 ICMP、WireGuard 加解密和两条传输路径；**仍需客户端验证经本板的实际 NAPT 出口和子网流量**。客户端普通 `tailscale ping` 测试的是 DISCO，不能单独证明出口可用。`DISCO PONG unmatched` 可能来自直连和 DERP 对同一个探测的重复回应，应结合实际 ping 结果判断。

## 自建区域 901 实机回归（2026-10-19）

已在本板保存区域 901 并重启；实际连接为 `DERP endpoint: region 901, derp.sio.icu:443`，TLS 证书校验通过，多次重新烧录/启动后配置仍保留。指定区域优先保留的主机测试还覆盖：地图前面有 40 个其他区域、缺失目标区域时禁止替换成 9、STUN-only 节点、非默认端口、地址禁用值、无效字段和不支持的证书覆盖。

自建区域连接更快后，实机发现了普通 peer patch 导致反复完整重连，以及控制公钥 HTTPS 校验期间 IDLE1 看门狗告警的问题。修复后，普通状态/endpoint patch 不再清空 ACL，密钥/到期/未知变化仍获取完整状态；同步 TLS 握手临时共享 idle 优先级，完成后恢复，保留证书校验和看门狗。修复版的 60 秒观察中，控制状态和 ACL 均保持 ready，无看门狗或 panic。

最终镜像的回归结果：

- auto 模式主动 ICMP 3/3 回应，10–19 ms。
- 强制 901 模式 4/4 回应，154、160、204、250 ms；该组 WG RX UDP/DERP 增量为 `0/4`、TX UDP/DERP 为 `0/4`，确认测试走的是指定中继。前次官方区域 9 的相同 peer 测试为 581–797 ms；这是小样本 RTT 对比，不是吞吐测试。
- 恢复 auto 后再测 2/2 回应，10、19 ms；最终保留 `exit on`、`transport auto`、主 DERP 901，串口已释放。
- 最终镜像 996032 bytes；空闲内部 RAM 214243 bytes、PSRAM 1898232 bytes。主机测试通过。串口记录位于 `build/derp901-final-image-test.log`，较长观察记录位于 `build/derp901-final-regression.log`。

## route list 与出口 DNS 修复（2026-10-19）

`route list` 原来直接调用 `status()`，现只列出配置中的默认/子网路由宣告，并标记 IPv6 阻断。升级前固件缺少 PeerAPI DNS，官方客户端选择出口后可能没有可用的出口解析服务；现在监听、宣告并处理 `/dns-query`。手机 redmi-k70-pro（移动数据）重新选择出口后，板端记录 83 次查询、83 次成功回应；用户确认 DNS 和网页均恢复，随后报告速度较慢。

性能修复版增加 DNS HTTP 连接复用、繁忙连接排队，并将连接槽位繁忙与权限拒绝分开统计。DERP 改为跨 TLS 分段持续重组，完整帧合并写入，启用 TCP_NODELAY，增加 PSRAM 发送队列与 TCP 窗口，限制断线日志频率。主机 ASan/UBSan 覆盖分段、粘包、空帧、超长帧、HTTP keep-alive、DNS 回应匹配和权限检查；编译及烧录通过。首个性能修复镜像 1004736 bytes。

性能版已测：auto 下 RPI ICMP 2/2，12、14 ms；切为强制 901 后 6 次收到 5 次，其中 4 次为 108–154 ms、一次 1745 ms，切换后首包超时。此小样本有丢包和抖动，不能据此声称手机吞吐已提升。已恢复 auto + 901。手机实际速度和持续大流量稳定性仍需继续验证；记录位于 `build/exit-dns-performance-test.log`。诊断新增 TCP/UDP 校验和和端口/标志，已观察流量校验和错误计数为 0。

随后确认 auto 模式会在收到 DERP 请求后仍向旧 UDP 端点回包，导致 DNS TCP 握手迟滞。已改为按最新通过认证和防重放检查的数据包更新回包路径（包含 DERP）；保活包同样检查重放，next keypair 提升后重新查找当前槽位。另将每个 DISCO 包重复执行的 X25519 改为每个 peer/key 更新时预计算一次，并限制每批 peer 更新和收包量，修复启动时 IDLE1 看门狗问题。NaCl 普通/预计算接口密文一致性及篡改拒绝、WireGuard 计数和密钥提升均加入 ASan/UBSan 测试。

当前镜像为 1005120 bytes，已烧录，保持 auto + 901。主机经真实 Tailscale 隧道连续 10 次 DNS 查询全部成功并复用 TCP：9 次 118–132 ms，一次 901 ms；板端上游 DNS 为 10 ms。随后手机累计 63/63 次 DNS 成功、校验和错误 0，但出现上游失联：Wi-Fi 仍关联，RSSI -82 dBm，网关两次 ping 均丢失，控制连接报 EHOSTUNREACH，DERP 和控制平面相继离线。此时主机 8 个并发连接测试也超时，**并发与持续负载验收未通过**。手动 Wi-Fi 重连后网关 2/3 回应，305–307 ms，仍存在丢包；需要改善无线链路后继续区分网络和固件因素。没有将这版标记为稳定或通过吞吐测试。日志在 `build/exit-dns-final-test.log`、`build/exit-dns-final-host-test.log`、`build/exit-dns-concurrent-test.log` 和 `build/exit-wifi-recovery.log`。

## 实现和验证边界

- 转发路径：Wi-Fi UDP 或 DERP → WireGuard 解密及来源 `/32` 校验 → 本地路由/ACL 过滤 → TCP MSS 限制 → lwIP 输入队列 → IPv4 转发/NAPT → Wi-Fi。回包经 NAPT 还原后走 WG netif，使用相同加密与路径选择。
- 控制平面在注册、完整 map、streaming map 和 endpoint 更新中填入 `Hostinfo.RoutableIPs`；清空时也发送空数组。策略版本号确保命令队列繁忙时仍会重试同步。
- 当前维护一个指定区域的主 DERP 连接，尚未实现按每个 peer 的 HomeDERP 维持多个并行中继连接；跨不同主区域的冷启动场景仍需验证。
- DERP 数据收包用 4 KiB 有界缓冲跨 TLS 分段重组，半帧不会阻塞发包；完整 DERP 帧一次提交 TLS，启用 TCP_NODELAY。收发各处理有界批次并让出 CPU；发送队列 64 项，报文放在 PSRAM，状态显示队列占用和淘汰计数。lwIP TCP 收发窗口设为 16 KiB。队列满时仍可能丢包，性能需结合实际移动网络和中继 RTT 判断。
- ACL 只实现 IPv4 的来源 IP/CIDR/范围、目标 IP/CIDR/范围、协议和 TCP/UDP 端口。未知能力匹配不授予访问。规则缺失时默认拒绝；容量溢出时整组拒绝。当前协商 v80 的完整 `PacketFilter`，意外收到增量 `PacketFilters` 时拒绝转发。
- 对本机发出的 ICMP Echo Request，最多记录 16 条、5 秒有效的探测；仅接受来源、目标、ID 和序号匹配的单次 Echo Reply，ACL 重新加载时清除记录。该回应匹配不授权远端发起新流量，也不授权转发。
- 完整控制流使用有上限的帧重组，处理 HTTP/2 和 map 消息跨 Noise 帧的情况。数字 NodeID 撤销 peer；普通 endpoint/DERP 更新在原 peer 上应用，Online/LastSeen 等信息更新不再反复触发完整重连。密钥、到期或无法解释的 patch 仍先阻断流量并重新获取完整状态。
- 不接受从 tailnet 进入的 IP 分片，TCP SYN MSS 限制为 1240，WG MTU 为 1280。大型 UDP、特殊 ICMP 错误及 PMTU 场景仍需实测，不提供通用隧道的全部报文语义。
- PeerAPI 仅实现出口 `/dns-query`，协议与权限检查参照官方 [PeerAPI 实现](https://github.com/tailscale/tailscale/blob/main/ipn/ipnlocal/peerapi.go)。没有网络锁（Tailnet Lock）验证、TSMP ping、Tailscale SSH、Serve/Funnel、Taildrop、反向 LAN→tailnet 路由、IPv6 出口或其他完整官方客户端功能。诊断中的 `proto=99 payload-type=97` 是未处理的加密 DiscoKey 宣告，不代表 ICMP 失败；参见官方 [TSMP 定义](https://github.com/tailscale/tailscale/blob/main/net/packet/tsmp.go)。
- 身份和 auth key 在默认未加密的 NVS 中保存；串口输入回显，REPL 内存只保留一条历史，不写历史文件。`status` 不输出密钥。

运行本机测试：

```bash
./tools/test-host.sh
```

需要 C 编译器和 pthread。测试启用 AddressSanitizer/UBSan，覆盖路由开关、ACL 撤销/规则及范围池溢出、大型来源/目标集合、跨规则权限隔离、ICMP 回应匹配及重放、报文长度和分片、UDP 长度、MSS 校验和、控制帧任意分段与连续 map 消息，以及指定 DERP 地图解析、peer patch 校验、PeerAPI DNS GET/POST 分段与畸形输入、HTTP 连接复用、DNS 回应匹配和出口权限、DERP 帧跨任意分段及多帧合并。默认关闭 LeakSanitizer，因为当前工具沙箱不支持其进程检查；可在普通主机上使用 `ASAN_OPTIONS=detect_leaks=1 ./tools/test-host.sh`。

编译和这些测试不验证真实 Tailscale 服务兼容性、无线连接、TLS 运行时内存峰值、NAT 回包或吞吐。第三方密码学实现也没有经过本项目独立审计。
