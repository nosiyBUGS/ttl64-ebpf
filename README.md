# OnePlus PGZ110 TTL64 eBPF

把已 root 的 OnePlus PGZ110（MediaTek，`ccmni*` 蜂窝接口）在**热点 / USB 共享转发**时发出的 IPv4 TTL 和 IPv6 Hop Limit 统一改写为 **64** 的 Magisk eBPF 模块与完整源码。

> 适用场景：手机本身用蜂窝上网，同时开热点给另一台设备。某些运营商/厂商会通过检测数据包的跳数（TTL / Hop Limit）来识别并限制热点共享，例如“无限流量套餐无法共享热点”、热点流量限速或阻断。手机转发后 TTL 会从 64 减为 63，正好暴露共享行为；本模块把经手机 `ccmni*` 出口的 IPv4 TTL / IPv6 Hop Limit 统一改写回 64，使转发流量在运营商侧看起来与手机直连一致。

---

## 1. 问题背景

测试机为 OnePlus PGZ110，已 root + Magisk，蜂窝接口为 raw-IP 的 `ccmni0` / `ccmni1`。

- **这个模块解决什么问题**：某些厂商/运营商会通过跳数（TTL / Hop Limit）来识别并限制热点共享，比如无限流量套餐不允许共享热点，或者检测到热点转发后限速、阻断。手机直连发出的 IPv4 包通常是 TTL 64，而热点客户端流量经过手机转发后 TTL 会减 1 变成 63，运营商侧据此就能判断这是共享出来的流量。
- 热点客户端发出的 IPv4 包 TTL 为 64。
- 经过 Android 转发时内核会把 TTL 减 1，所以离开手机时变成 63。
- 目标是把**所有经过手机 `ccmni*` 出口的 IPv4 TTL / IPv6 Hop Limit 都改为 64**，并且 IPv4 头校验和保持正确，从而避免因为跳数变化被识别为热点共享流量。

### 为什么不用 iptables / tc pedit

在这台机器上：

- `iptables` 没有 TTL target；
- `tc` 是 `iproute2-ss171113`，没有 libelf，且 `pedit` 不可用；
- 因此改用 **eBPF tc egress classifier**，只依赖内核 BPF 和 `tc` 的 `object-pinned` 功能。

---

## 2. 方案概览

```
热点客户端 / USB 共享流量
        │
        ▼
   Android 转发 (TTL -1)
        │
        ▼
   ccmni* egress qdisc clsact
        │
        ▼
   tc filter pref 49160 bpf da object-pinned /sys/fs/bpf/ttl64
        │
        ├─ IPv4: offset 8 (TTL) = 64
        │        TTL 已是 64 → 直接放行；否则写 64 + bpf_l3_csum_replace() 修正校验和
        │
        └─ IPv6: offset 7 (Hop Limit) = 64
                 Hop Limit 已是 64 → 直接放行；否则写 64
        │
        ▼
   运营商出口看到 TTL / Hop Limit = 64
```

### eBPF 程序

`src/make_ttl64_bpf.py` 用纯 Python 生成一个最小 eBPF ELF（不需要 clang / libbpf）：

- 读取包首字节判断 IP 版本；
- IPv4：
  - 用 `bpf_skb_load_bytes(ctx, 8, ...)` 读取旧的 `TTL + protocol` 16 位字；
  - 如果 TTL 已经是 64，直接返回 `TC_ACT_OK`，不再写包、也不调用校验和 helper；
  - 否则用 `bpf_skb_store_bytes(ctx, 8, ...)` 把 TTL 写成 64；
  - 用 `bpf_l3_csum_replace(ctx, 10, old_word, new_word, 2)` 增量更新 IPv4 头校验和；
- IPv6：
  - 用 `bpf_skb_load_bytes(ctx, 7, ...)` 读取旧 Hop Limit；
  - 如果已经是 64，直接返回 `TC_ACT_OK`；
  - 否则用 `bpf_skb_store_bytes(ctx, 7, ...)` 把 Hop Limit 写成 64；
- 返回 `TC_ACT_OK`，不丢包。

当前程序 62 条指令，`src/ttl64.o` 为生成结果。

### Loader

`src/ttl64_loader.c` 是静态 aarch64 小程序：

1. `setrlimit(RLIMIT_MEMLOCK, RLIM_INFINITY)`  
   这台内核 5.10 上，如果不提升 memlock，`BPF_PROG_LOAD` / `BPF_MAP_CREATE` 会返回 `EPERM`。
2. 通过 `bpf()` 系统调用执行 `BPF_PROG_LOAD`，程序类型 `BPF_PROG_TYPE_SCHED_CLS`；
3. 执行 `BPF_OBJ_PIN`，pin 到 `/sys/fs/bpf/ttl64`。

### tc 挂载

```sh
tc qdisc add dev ccmni1 clsact
tc filter add dev ccmni1 egress pref 49160 bpf da object-pinned /sys/fs/bpf/ttl64
```

`pref 49160` 是自定义优先级，避免与厂商已有 filter 冲突。

### Magisk 模块

`module/` 是可直接放到 `/data/adb/modules/ttl64_ebpf/` 的模块：

- `module.prop`：模块信息；
- `service.sh`：开机后循环检查，每 2 秒巡检一次；记录启动/退出/filter 挂载日志，并防止重复实例；
- `action.sh`：Magisk 模块卡片“操作”按钮脚本，一键重启 TTL64 服务并输出当前 PID / filter 状态；
- `ttl64_loader`：静态 aarch64 loader；
- `uninstall.sh`：删除本模块的 egress filter、停止服务循环、unpin 程序。

`service.sh` 只对 `flags` 中 `IFF_UP`（bit 0）已置位的 `ccmni[0-9]*` 接口挂载，不会删除厂商原有的 ingress filter。这里不依赖 `operstate=up`，因为本机 `ccmni0` 在可用时仍报告 `operstate=unknown`（`flags=0x81`，含 `IFF_UP`），真正 down 的接口则是 `flags=0x80`。

`service.sh` 会忽略过期的 PID 文件；如果记录到的 PID 仍然是存活的 `ttl64_ebpf/service.sh` 进程，新实例会直接退出，避免重复循环。运行日志写入 `/data/local/tmp/ttl64_ebpf.log`，包含服务启动/退出、eBPF 程序加载、`clsact` 创建以及 `pref 49160` filter 挂载/重挂的结果。

### Windows 端配合：初始 TTL / Hop Limit 设为 65（可选）

如果热点 / USB 共享的另一端是 Windows 电脑，可以把电脑出站包的初始 TTL / Hop Limit 设为 65：电脑发出时是 65，经过手机转发一次减 1，到达 `ccmni*` egress 时正好是 64。此时 eBPF 程序会直接走 early-exit，不再执行 `store_bytes` / `bpf_l3_csum_replace`，从而减少手机端的数据面开销。

需要**管理员 PowerShell**：

```powershell
Set-NetIPv4Protocol -DefaultHopLimit 65
Set-NetIPv6Protocol -DefaultHopLimit 65
```

查看当前值：

```powershell
Get-NetIPv4Protocol | Select-Object DefaultHopLimit
Get-NetIPv6Protocol | Select-Object DefaultHopLimit
```

说明：

- 这两条命令修改的是这台 Windows 电脑所有出站 IPv4 / IPv6 包的初始跳数；Windows 默认值通常是 128。
- 只对这台电脑自己发出的流量有效；其他设备经手机热点转发时，仍由手机端 eBPF 把 63 改写为 64。
- 适用于电脑到手机之间只有一次转发（热点或 USB 共享）的场景；如果中间还有其他路由跳数，需要按实际跳数调整初始值。
- 回滚到 Windows 默认值：`Set-NetIPv4Protocol -DefaultHopLimit 128`、`Set-NetIPv6Protocol -DefaultHopLimit 128`。

---

## 3. 关键坑：为什么热点一开始还是 63

实测发现：

- `ccmni1` 从 down 变 up / 接口重建后，qdisc 会被重置回 `mq`；
- 之前挂上去的 `clsact` 和 `pref 49160` filter 会一起消失；
- 如果没有后台循环重新挂载，热点客户端流量又会以 TTL 63 出去。

所以 **只加载一次不够**，必须让 `service.sh` 常驻循环：

```sh
while true; do
    ensure_pinned
    for p in /sys/class/net/ccmni[0-9]*; do
        ensure_filter "${p##*/}"
    done
    sleep 2
done
```

`ensure_filter()` 会先检查接口是否存在且 `flags` 的 `IFF_UP` 位已置位（不使用 `operstate=up`，避免遗漏 `operstate=unknown` 的 `ccmni0`），再检查 `clsact` 和 `pref 49160`，缺什么补什么。

---

## 4. 验证结果

> 以下包含 62 条指令 early-exit 版本在手机上的实测结果。

在测试机上验证：

### 4.1 手机自身经 ccmni1 发包

```sh
ping -I ccmni1 -t 100 -c 1 223.5.5.5
```

同时用 `tcpdump -i ccmni1 -n -v` 抓包：

- 发出的包 TTL = 64（原始 `ping -t 100` 被改写）；
- IPv4 头校验和正确。

### 4.2 热点客户端转发流量

另一台手机连接热点后：

- 在 `ap0` 上看到客户端 `192.168.190.56` 的原始出站包 TTL = 64；
- 在 `ccmni1` 上抓到匹配该客户端流量的出站包共 117 个，TTL **全部为 64**；
- 同时观察到客户端与外部服务器的 TCP/TLS 数据往返，说明 NAT、转发、DNS 链路正常，不只是改了 TTL。

### 4.3 IPv6

IPv6 Hop Limit 改写路径已实现（offset 7 写 64），但测试时蜂窝接口没有可用的全局 IPv6 地址，**尚未在真实 IPv6 蜂窝流量上抓包验证**。

### 4.4 电脑初始 TTL 65 经热点转发

在 Windows 电脑执行 `Set-NetIPv4Protocol -DefaultHopLimit 65` 后，从电脑 `ping 223.5.5.5`，同时在手机 `ccmni1` 上抓包：

- 电脑出站包初始 TTL = 65；
- 经手机转发后，`ccmni1` egress 抓到的 ICMP echo request TTL = 64；
- 说明电脑端 65 + 手机端 early-exit 路径工作正常。

---

## 5. 安装

### 前置条件

- OnePlus PGZ110 或同类 MediaTek 机型；
- 已 root，Magisk 可用；
- 内核支持 eBPF、`BPF_PROG_TYPE_SCHED_CLS`、`tc clsact`；
- `/sys/fs/bpf` 已挂载；
- `tc` 支持 `object-pinned`（本机为 `iproute2-ss171113`）。

### 安装步骤

```sh
# 1. 推送到手机临时目录
adb push module /data/local/tmp/ttl64_ebpf

# 2. 复制到 Magisk 模块目录
adb shell su -c "cp -r /data/local/tmp/ttl64_ebpf /data/adb/modules/ttl64_ebpf"

# 3. 权限和 SELinux context
adb shell su -c "chmod 755 /data/adb/modules/ttl64_ebpf/service.sh /data/adb/modules/ttl64_ebpf/action.sh /data/adb/modules/ttl64_ebpf/uninstall.sh /data/adb/modules/ttl64_ebpf/ttl64_loader"
adb shell su -c "chcon -R u:object_r:system_file:s0 /data/adb/modules/ttl64_ebpf"

# 4. 重启手机，让 Magisk 执行 service.sh
adb reboot
```

如果不想立刻重启，也可以手动拉起一次。请使用 `setsid` 让服务脱离 ADB 会话；不要用普通 `nohup ... &`，否则 ADB 断开时可能被一起清理：

```sh
adb shell su -c "setsid sh /data/adb/modules/ttl64_ebpf/service.sh </dev/null >/dev/null 2>&1 &"
```

正常重启后由 Magisk 自动执行 `service.sh`，不需要手动启动；如果已有实例在运行，重复启动会被脚本拒绝。

### 手机端一键重启服务

没有电脑 / ADB / AI 排查时，可以直接在手机 Magisk App 里操作：

1. 打开 Magisk App；
2. 进入“模块”页面；
3. 在 **TTL64 eBPF Egress** 模块卡片上点“操作”按钮。

`action.sh` 会停止旧服务、用 `setsid` 重新拉起 `service.sh`，并在弹窗中显示新的 PID、当前已挂载 filter 的 `ccmni*` 接口以及最近几行日志。也可以手动执行同样的操作：

```sh
adb shell su -c "sh /data/adb/modules/ttl64_ebpf/action.sh"
```

### 安装后检查

```sh
adb shell su -c "tc qdisc show dev ccmni1"
adb shell su -c "tc filter show dev ccmni1 egress"
adb shell su -c "cat /data/local/tmp/ttl64_ebpf.pid"
adb shell su -c "cat /data/local/tmp/ttl64_ebpf.log"
```

期望看到：

```text
qdisc clsact ffff: parent ffff:fff1
filter protocol all pref 49160 bpf chain 0
filter protocol all pref 49160 bpf chain 0 handle 0x1 ttl64:[*fsobj] direct-action not_in_hw id ... tag ... jited
```

如果 `tc filter show dev ccmni1 egress` 为空，先查看日志和 PID：

```sh
adb shell su -c "cat /data/local/tmp/ttl64_ebpf.log"
adb shell su -c "cat /data/local/tmp/ttl64_ebpf.pid"
adb shell su -c "tc filter show dev ccmni1 egress"
```

确认服务进程不在后，再用上面的 `setsid` 命令拉起，或直接重启手机让 Magisk 接管。

### 关于旧的 ttl65 模块

如果手机上还装有旧的 TTL=65 方案，请确保它已禁用，避免互相覆盖：

```sh
adb shell su -c "touch /data/adb/modules/ttl65/disable"
```

---

## 6. 测试脚本

手机端：

```sh
adb push scripts/test_ccmni_ttl.sh /data/local/tmp/test_ccmni_ttl.sh
adb shell su -c "chmod 755 /data/local/tmp/test_ccmni_ttl.sh"
adb shell su -c "sh /data/local/tmp/test_ccmni_ttl.sh ccmni1 223.5.5.5"
```

脚本会抓 `ccmni1` 上 3 个包，同时用 `ping -I ccmni1 -t 100` 发包；观察抓到的出站包 TTL 是否为 64。

---

## 7. 编译

### 工具链

- **Zig 0.15.2**（交叉编译静态 aarch64 loader）
  - 压缩包：GitHub Release `v1.0.0` 附件 `zig-0.15.2.zip`（也可用 `tools/fetch-zig.ps1` 自动下载到 `tools/zig-0.15.2.zip`）
  - 来源：`https://ziglang.org/download/0.15.2/zig-x86_64-windows-0.15.2.zip`
  - SHA-256：`3a0ed1e8799a2f8ce2a6e6290a9ff22e6906f8227865911fb7ddedc3cc14cb0c`
  - 许可证：`tools/zig-0.15.2.LICENSE`
- **Python 3.12.10**（生成 eBPF ELF，无第三方依赖）
- 平台：Windows（PowerShell）；Linux/macOS 可用 `scripts/build.sh`

### 编译命令

```sh
# 1. 生成 eBPF ELF（62 条指令）
python src/make_ttl64_bpf.py src/ttl64.o

# 2. 交叉编译静态 aarch64 loader
zig cc -target aarch64-linux-musl -static -Os -s \
    -o module/ttl64_loader src/ttl64_loader.c
```

`src/ttl64_loader.c` 内嵌了与 `make_ttl64_bpf.py` 一致的 62 条指令；需要重新生成 C 数组时可执行：

```sh
python src/make_ttl64_bpf.py src/ttl64.o --c
```

### 一键构建

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts/build.ps1
```

```sh
# Linux / macOS，需要 zig 和 python3 在 PATH 中
sh scripts/build.sh
```

Windows 构建脚本会自动解压 `tools/zig-0.15.2.zip`（如果尚未解压）；压缩包不存在时会调用 `tools/fetch-zig.ps1` 自动下载并校验 SHA-256。

### 当前产物哈希

```text
src/ttl64.o                 A191DD4D0FEEC22511B65270A2567D26084E90FD1CB39B953C36C7A6F9B661BB
module/ttl64_loader         1E5EF2B72B490DC90B02991DAB442526F048B6A1EF429C2A57C9124EF22FAAB5
tools/zig-0.15.2.zip        3A0ED1E8799A2F8CE2A6E6290A9FF22E6906F8227865911FB7DDEDC3CC14CB0C
```

---

## 8. 回滚

```sh
# 方式一：禁用模块后重启
adb shell su -c "touch /data/adb/modules/ttl64_ebpf/disable"
adb reboot

# 方式二：执行卸载脚本后重启
adb shell su -c "sh /data/adb/modules/ttl64_ebpf/uninstall.sh"
adb reboot
```

也可以手动删除 filter：

```sh
adb shell su -c "tc filter del dev ccmni1 egress pref 49160"
```

注意：`uninstall.sh` 只删除本模块的 egress filter 和 `/sys/fs/bpf/ttl64`，**不会删除厂商的 clsact qdisc / ingress filter**。

---

## 9. 目录结构

```text
ttl64-ebpf/
├─ README.md
├─ module/
│  ├─ module.prop
│  ├─ action.sh
│  ├─ service.sh
│  ├─ uninstall.sh
│  └─ ttl64_loader
├─ src/
│  ├─ make_ttl64_bpf.py
│  ├─ ttl64_loader.c
│  └─ ttl64.o
├─ scripts/
│  ├─ build.ps1
│  ├─ build.sh
│  └─ test_ccmni_ttl.sh
├─ tools/
│  ├─ README.md
│  ├─ fetch-zig.ps1
│  └─ zig-0.15.2.LICENSE
└─ .gitignore
```

---

## 10. 已知限制

- 只挂载 `ccmni[0-9]*` 蜂窝接口；如果手机是通过 `wlan0` 或其他接口上行，需要自行扩展 `service.sh` 的接口匹配。
- 依赖 root、Magisk、eBPF 和 `tc clsact`；不是免 root 方案。
- `ccmni` 接口重建后 qdisc 会被重置，服务循环最多有约 2 秒的重新挂载窗口。
- IPv6 路径已实现但未在真实 IPv6 蜂窝流量上抓包验证。
- 核心只处理 Android 手机出口；Windows 端 65 设置是可选配合项，本仓库不会自动修改 Windows 配置。

---

## 11. 许可

本项目代码可自由用于学习、研究和个人设备修改。`zig-0.15.2.zip` 为 Zig 0.15.2 官方发行包，遵循其自带的 MIT 许可证（见 `tools/zig-0.15.2.LICENSE`）。
