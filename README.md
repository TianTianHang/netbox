# net-box — NixOS 轻量透明代理与多虚拟组网容器

`net-box` 是一个基于 **NixOS 原生容器（`containers.net-box`，systemd-nspawn）** 的透明代理与多虚拟组网集成模块：

- **零 Docker**：直接运行 NixOS 声明式 nspawn 容器（`privateNetwork = true`），与宿主机共享只读 `/nix/store`，无容器镜像构建、无 Docker daemon。
- **宿主机零侵入**：绝不修改宿主机默认路由、绝不改写 `/etc/resolv.conf`、绝不让 NetworkManager / `nmtui` 接管 `ve-net-box`；网络切换（Wi-Fi / 有线 / `nmtui`）后透明引流与组网无需重配。
- **严格的 Fail-open 生命周期**：宿主引流规则与容器数据面双重绑定 systemd 生命周期。`net-box off`、容器停止、容器内 `sing-box` 停止/崩溃都会在秒级自动卸载引流恢复直连，绝不让宿主断网。
- **FakeIP 透明接管 53**：`sing-box` 1.12+ 内核，FakeIP 段默认 `198.18.0.0/15`、TTL=1（关闭引流后宿主缓存秒级过期）；私有域名与组网网段自动分流到 VPN 接口，不分配 FakeIP。
- **多虚拟组网并存与热联动**：插件化支持 **Tailscale、WireGuard（内核或 wireguard-go 用户态）、EasyTier** 及任意自定义 `vpn.extra` 守护进程；通过 **Netlink** 实时感知接口/路由变化，`sing-box check` 校验后原子替换配置并 **SIGHUP 平滑热重载**（不重启 `sing-box` 进程）。
- **反向端口映射与内嵌 Web 控制台**：声明式（NixOS）+ 动态（HTTP API / Web UI）TCP/UDP 反向映射（把容器组网接口端口映射回宿主服务）；`netboxd` 使用 Go `embed` 内嵌零外部依赖的单页控制台，由 `buildGoModule` 统一打包。
- **密钥零落盘 `/nix/store`**：所有私钥、AuthKey、组网密钥与运行状态全部保存在宿主机 `/var/lib/net-box`（bind mount 进容器），绝不写入 Nix store 或 `netboxd.json`。

---

## 目录

- [1. 网络拓扑与防死循环策略](#1-网络拓扑与防死循环策略)
- [2. 内核与运行环境要求](#2-内核与运行环境要求)
- [3. 在现有 NixOS Flake 中引入](#3-在现有-nixos-flake-中引入)
- [4. 完整 NixOS 选项说明](#4-完整-nixos-选项说明)
- [5. 核心机制详解](#5-核心机制详解)
- [6. 多虚拟组网配置指南](#6-多虚拟组网配置指南)
- [7. 反向端口映射](#7-反向端口映射)
- [8. CLI 与 Web 控制台](#8-cli-与-web-控制台)
- [9. 验证与测试手册](#9-验证与测试手册)
- [10. 数据目录、排错与安全说明](#10-数据目录排错与安全说明)

---

## 1. 网络拓扑与防死循环策略

### 1.1 整体拓扑

```text
┌──────────────────────────── 宿主机 (NixOS) ────────────────────────────┐
│  宿主机应用                                                             │
│    │ 访问 example.com -> FakeIP 198.18.x.x 或任意公网 IP / DNS :53      │
│    ▼                                                                    │
│  table inet netbox (chain output: type route hook output)               │
│    · oifname { lo, ve-net-box } return        <- 回环/容器出口不标记      │
│    · daddr 10.233.1.1/10.233.1.2/255.255.255.255 return                 │
│    · extraProxiedCIDRs -> mark 803 (在 bypass 之前)                     │
│    · udp/tcp dport 53 -> mark 803 (interceptDNS=true，在 bypass 之前)   │
│    · bypassCIDRs -> return (RFC1918/环回/链路本地/组播/保留)            │
│    · daddr 198.18.0.0/15 -> mark 803                                    │
│    · 其余 TCP/UDP -> mark 803                                           │
│    ▼ meta mark = 803                                                    │
│  ip rule priority 803 fwmark 803 table 803                               │
│  table 803: default via 10.233.1.2 dev ve-net-box onlink                  │
│    ▼                                                                    │
│  ve-net-box (10.233.1.1) ══ veth 点对点 ══ eth0 (10.233.1.2)             │
│                                                                         │
│  prerouting: iifname ve-net-box meta mark set 0   <- 清除回程 mark 防环  │
│  postrouting: iifname ve-net-box oifname != ve-net-box != lo masquerade    │
└──────────────────────────────────────────┬──────────────────────────────┘
                                           │ nspawn privateNetwork
┌──────────────────────────────────────────▼────────── netbox 容器 ──────┐
│  table inet netbox-in (仅 PREROUTING iifname eth0，排除宿主/容器/环回IP) │
│    tproxy 模式: mark 804 + tproxy to 127.0.0.1:7895                      │
│    tun 模式:    mark 805（进 table 805 -> default dev nb-tun）           │
│  防漏保护: ip rule 优先查 table 804/805；紧随其后的 fwmark blackhole 规则│
│            确保热重载重建 TUN 瞬间也不会回落主路由表直连泄露              │
│    ▼                                                                    │
│  sing-box (tproxy-in :7895 / tun-in nb-tun / dns-in 127.0.0.1:53)        │
│    · DNS 劫持（port 53 -> hijack-dns）:                                  │
│        私有域名 (.ts.net 等) -> 私有 DNS（真实 IP，非 FakeIP）           │
│        其余 A/AAAA -> FakeIP (198.18.0.0/15, TTL=1)                      │
│    · 路由规则: 私有域名 suffix / 动态 direct CIDR -> outbound "direct"   │
│    · 其余流量 -> route.final（默认 direct，可用 outbounds.json 改为代理）│
│    ▼                                                                    │
│  容器内核主路由表 / Tailscale table 52 (auto_detect_interface=false)     │
│    ├─ tailscale0 / wg0 / et0 / 自定义 VPN 接口（隧道内直连）              │
│    └─ eth0 (10.233.1.2) -> 宿主 10.233.1.1 -> 宿主 NAT 出真实 WAN 网卡   │
│        ↑ 这些容器本地 OUTPUT 回程/上游包【永不】被宿主 table inet netbox │
│          重新标记（不命中宿主 output，且 prerouting 清除 mark），天然防环 │
│                                                                         │
│  netboxd (0.0.0.0:9090): Netlink 监听 + 配置渲染 + SIGHUP + VPN 适配器   │
│                         + 反向端口映射（容器 mesh IP:port -> 10.233.1.1:hostPort）
└─────────────────────────────────────────────────────────────────────────┘
```

### 1.2 五道防死循环防线（重点）

透明代理最常见的故障就是“代理出口流量又被透明规则抓回代理”形成回环。`net-box` 在结构上分五层杜绝回环，**不依赖硬编码网卡名或单一路由表**：

1. **宿主 `output` 链限定本地发起流量**：只匹配宿主机本地进程发出的包，并直接 `return` 掉 `oifname { "lo", "ve-net-box" }`、宿主/容器互联地址与广播地址。宿主机从 `ve-net-box` 收到的转发包走的是 `PREROUTING`/`FORWARD`，根本不进入 `output`。
2. **容器入口 `prerouting` 主动清零 mark**：`iifname "ve-net-box" meta mark set 0` 确保任何从容器回来的包（包括 tproxy 回复源地址为公网 IP 的包）都不会携带 fwmark `803` 再次命中 `ip rule 803` 策略路由。
3. **容器只拦截从 `eth0` 物理进入的包**：`netbox-in` 只钩在容器 `PREROUTING` 且 `iifname == "eth0"`，同时排除目的地址为 `hostAddress`、`localAddress`、`127.0.0.0/8`、组播和广播的包。因此：
   - 容器里运行的 `tailscaled`、`wireguard-go`、`easytier`、`netboxd` 自己发起的 TCP/UDP 连接走的是容器 `OUTPUT` 链（不经过 `eth0` 的 `PREROUTING`），直接经 `eth0` 出宿主 NAT，**永远不会被送进 sing-box 重转**。
   - 反向端口映射中 `netboxd` 去连接宿主 `10.233.1.1:<hostPort>` 也属于本地 OUTPUT，天然直达宿主，不进代理。
4. **容器出网由宿主 NAT 直接走主路由表**：宿主 `postrouting` 只对 `iifname "ve-net-box"` 且出接口非 `ve-net-box`、非 `lo` 的流量做 `masquerade`。`nmtui` 切换有线/Wi-Fi 后，无论出口是 `eth0`、`wlan0` 还是其他名字，NAT 和主路由都能自动跟随，**不碰宿主默认路由**。
5. **sing-box `auto_detect_interface = false` + 动态 `direct` 规则**：sing-box 绑定具体出口网卡往往会在切网时失效或把流量错误绑到 `eth0`。`net-box` 关闭 `auto_detect_interface`，让匹配到私有域名/组网 CIDR 的连接以 `direct` outbound 交给**容器内核路由表**选路：内核自然把 `10.144.144.0/24` 交给 `et0`、把 tailnet 路由交给 `tailscale0`（table 52）、把 WireGuard 网段交给 `wg0`；其余流量交给 `final` outbound。

> **为什么不能把宿主所有 `100.64.0.0/10` 流量绕过容器？**
> 默认 `bypassCIDRs` 刻意**不包含** `100.64.0.0/10`（Tailscale CGNAT 段）。这样宿主机访问 tailnet 内其他节点（如 `100.x.y.z`）时，流量会经透明引流进入容器，由 sing-box 的 `direct` 规则匹配 `100.64.0.0/10` 后经容器 `tailscale0` 发出。如果你希望宿主访问 tailnet 完全绕过容器，可以把 `100.64.0.0/10` 加进自己的 `bypassCIDRs`（但那样宿主机就需要能自行路由该网段）。

---

## 2. 内核与运行环境要求

### 2.1 系统要求

- **NixOS 25.11**（或带 `services.sing-box` 1.12+ 的近期 nixpkgs；模块内部测试基线为 sing-box **1.12.25**）。
- **systemd cgroup v2**：新版 NixOS `systemd` 仅支持 cgroup v2 统一层级。请确保没有在内核启动参数中强行传入 `systemd.unified_cgroup_hierarchy=0`。
- **root 权限**：执行 `nixos-rebuild switch`、`net-box on/off/reload` 等操作需要 root（或 `sudo`）。

### 2.2 内核配置对照表

| 功能 | 需要的内核选项 | 缺失时的解决方案 |
| --- | --- | --- |
| `transparentMode = "tproxy"`（默认） | `CONFIG_NF_TABLES`、`CONFIG_NFT_TPROXY`、`CONFIG_IP_MULTIPLE_TABLES` | `sudo modprobe nft_tproxy`（若为模块）；若内核未编译该选项（如部分精简云内核），改用 `transparentMode = "tun"` |
| `transparentMode = "tun"` | `CONFIG_TUN`、`CONFIG_IP_MULTIPLE_TABLES` | 加载 `tun` 模块（`boot.kernelModules = [ "tun" ]`） |
| 组网 TUN 设备（Tailscale / EasyTier / wireguard-go） | `CONFIG_TUN`（`/dev/net/tun`） | 模块已自动 bind mount `/dev/net/tun` 并开启 `enableTun = true` |
| WireGuard 内核模式（`useUserspace = false`） | `CONFIG_WIREGUARD` | 缺失时设置 `services.net-box.vpn.wireguard.useUserspace = true` 使用内置打包的 `wireguard-go` |

自查命令：

```bash
# 查看当前内核是否启用对应配置（部分发行版路径为 /boot/config-$(uname -r)）
zgrep -E 'CONFIG_NFT_TPROXY|CONFIG_TUN|CONFIG_WIREGUARD|CONFIG_IP_MULTIPLE_TABLES' /proc/config.gz 2>/dev/null \
  || grep -E 'CONFIG_NFT_TPROXY|CONFIG_TUN|CONFIG_WIREGUARD|CONFIG_IP_MULTIPLE_TABLES' /boot/config-$(uname -r)

# 若 nft_tproxy 是独立模块可手动尝试加载
sudo modprobe nft_tproxy
```

---

## 3. 在现有 NixOS Flake 中引入

### 3.1 与上游 DCIM NetBox 命名完全隔离（无冲突，可共存）

上游 NixOS 自带一个同名的 **DCIM/IPAM 资产管理软件 NetBox** 模块（`services/web-apps/netbox.nix`），它声明的是 `services.netbox`、默认数据目录 `/var/lib/netbox`、systemd 服务 `netbox.service` / `netbox-worker.service`，命令行工具为 `netbox-manage`。

本项目（轻量透明代理与组网容器）统一使用 **`net-box`（带连字符）** 作为系统级命名空间，**不占用 `services.netbox`，也不使用 `disabledModules` 禁用上游模块**：

| 资源 | 上游 DCIM NetBox（`services/web-apps/netbox.nix`） | 本项目（透明代理 + 组网容器） |
| --- | --- | --- |
| NixOS 选项命名空间 | `services.netbox.*` | **`services.net-box.*`** |
| 默认宿主持久化目录 | `/var/lib/netbox` | **`/var/lib/net-box`** |
| 配置/运行目录 | 配置在 Nix store，运行目录 `/run/netbox`（由 systemd 管理） | **容器内 `/etc/net-box`**（`netboxd.json` 等）、**`/run/net-box`** |
| NixOS 容器名 | 无（直接跑在宿主机） | **`net-box`**（`containers.net-box`，对应 `container@net-box.service`） |
| systemd 服务名 | `netbox.service`、`netbox-worker.service`、`postgresql.service` | **`net-box-redirect.service`、`net-box-watchdog.service/.timer`**，容器内 `netboxd.service`、`net-box-net.service` |
| 命令行工具 | `netbox-manage` | **`net-box`**（`net-box on / off / status / reload / ui`） |
| 默认监听端口 | 8001（DCIM HTTP） | 管理 9090、代理 7895、容器内 DNS 53（均可配，均不与 8001 重叠） |

因此：

- **无需写 `disabledModules`**，正常导入 `nixosModules.default`（或 `nixosModules.net-box`，两者等价；`nixosModules.netbox` 作为指向同一模块的兼容别名也保留）即可。
- **可以与上游 DCIM NetBox 同时安装、同时启用**：`services.netbox.enable = true` 与 `services.net-box.enable = true` 互不干扰（本仓库 `nix flake check` 中已内置“两者同时 `enable = true` 并通过全部 NixOS assertions”的共存构建检查）。
- 仓库名与 flake 输入名仍为 `netbox`（`github:TianTianHang/netbox`），守护进程二进制仍为 `netboxd`，这些均不会与上游 DCIM NetBox 冲突。

### 3.2 从旧版（`services.netbox` / `/var/lib/netbox`）迁移

如果你之前使用的是 0.4.0 及更早版本（选项为 `services.netbox`、默认 `dataDir` 为 `/var/lib/netbox`、命令为 `netbox`），按以下步骤迁移即可（**不要直接删除整个 `/var/lib/netbox`**，以免误删上游 DCIM NetBox 的数据）：

```bash
# 1. 先关闭旧版引流（若旧 CLI 还在）并停止旧容器
sudo netbox off --stop-container || true
sudo systemctl stop netbox-redirect.service netbox-watchdog.timer 2>/dev/null || true

# 2. 仅把本项目自己的子目录与状态文件搬到新目录（切勿移动 DCIM 的 media/reports/scripts 等文件）
sudo install -d -m 0700 /var/lib/net-box
for item in secrets wireguard tailscale sing-box reverse-forwards.json; do
  if [ -e "/var/lib/netbox/$item" ]; then
    sudo mv "/var/lib/netbox/$item" "/var/lib/net-box/$item"
  fi
done

# 3. 编辑你的 configuration.nix / flake：把 services.netbox = { ... } 改为 services.net-box = { ... }
#    （若自定义过 dataDir，确认新路径对应挂载一致；然后把配置里所有 `netbox` CLI 调用改为 `net-box`）

# 4. 重新构建切换，并清理旧 unit 残留状态
sudo nixos-rebuild switch --flake .#myhost
sudo systemctl reset-failed 'netbox-*' 2>/dev/null || true
sudo net-box status
```

> 新旧默认目录现在完全分开：升级后本模块默认读写 `/var/lib/net-box`，上游 DCIM 继续使用 `/var/lib/netbox`。

### 3.3 完整 Flake 示例

`flake.nix`：

```nix
{
  description = "my NixOS host with net-box container";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    netbox.url = "github:TianTianHang/netbox/main";
    # 可选：让本模块复用宿主机的 nixpkgs（推荐 nixpkgs 同为 nixos-25.11 分支时开启）
    # netbox.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, netbox }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        netbox.nixosModules.default
        {
          services.net-box = {
            enable = true;
            transparentMode = "tproxy"; # 内核缺 CONFIG_NFT_TPROXY 时改为 "tun"
            privateDomains = [ ".ts.net" ];
            privateDNSServers = [ "100.100.100.100" ];
            reverseForwards = [
              { protocol = "tcp"; listenPort = 2222; hostPort = 22; } # 从 tailnet 访问宿主 SSH
            ];
            vpn = {
              tailscale = {
                enable = true;
                authKeyFile = "/var/lib/net-box/secrets/tailscale-authkey";
              };
            };
          };

          # 完全可选：如果你还需要上游 DCIM/IPAM NetBox 资产管理服务，可直接同时开启，互不冲突：
          # services.netbox = {
          #   enable = true;
          #   secretKeyFile = "/run/secrets/dcim-netbox-secret";
          # };
        }
      ];
    };
  };
}
```

### 3.4 准备密钥文件并部署

所有密钥文件放在宿主机 `dataDir`（默认 `/var/lib/net-box`，自动 bind mount 到容器相同路径），权限设为 `0600`、属主 `root`：

```bash
sudo install -d -m 0700 /var/lib/net-box/secrets /var/lib/net-box/wireguard

# Tailscale 预授权密钥（也可使用 Headscale 签发的 key）
echo 'tskey-auth-xxxxxxxxxxxxxxxx' | sudo tee /var/lib/net-box/secrets/tailscale-authkey >/dev/null
sudo chmod 0600 /var/lib/net-box/secrets/tailscale-authkey

# EasyTier 网络密钥（若启用 EasyTier）
echo 'my-easytier-secret' | sudo tee /var/lib/net-box/secrets/easytier-secret >/dev/null
sudo chmod 0600 /var/lib/net-box/secrets/easytier-secret

# WireGuard 配置文件（若启用 WireGuard，见 6.2 节格式说明）
sudo install -m 0600 wg0.conf /var/lib/net-box/wireguard/wg0.conf

# 构建并切换
sudo nixos-rebuild switch --flake .#myhost

# 检查状态
sudo net-box status
sudo net-box ui   # 输出管理地址 http://10.233.1.2:9090（有图形桌面时自动尝试打开浏览器）
```

> **提示**：`/var/lib/net-box` 目录由 `systemd-tmpfiles` 自动创建（权限 `0700`）。首次 `nixos-rebuild switch` 前未创建目录也没关系；若服务在文件放好前已启动，放入文件后执行 `sudo net-box reload`（或 `sudo systemctl -M net-box restart netboxd`）即可触发重新加载与重配。

---

## 4. 完整 NixOS 选项说明

所有选项均位于 `services.net-box.*` 下。

### 4.1 基础与透明代理

| 选项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `enable` | `bool` | `false` | 启用 netbox 容器、宿主引流守护与 CLI |
| `hostAddress` | `str` | `"10.233.1.1"` | 宿主侧 `ve-net-box` 纯 IPv4 地址（不带 `/掩码`），必须与 `localAddress` 不同 |
| `localAddress` | `str` | `"10.233.1.2"` | 容器侧 `eth0` 纯 IPv4 地址；宿主通过它访问管理面和转发流量 |
| `dataDir` | `str` | `"/var/lib/net-box"` | 宿主持久化目录，bind mount 到容器内**完全相同的路径**（`mountPoint == dataDir`）；密钥与状态仅存于此 |
| `transparentMode` | `"tproxy"` \| `"tun"` | `"tproxy"` | 容器内部把引流包交给 sing-box 的方式；内核缺 `CONFIG_NFT_TPROXY` 时用 `"tun"` |
| `tunAddress` | `str` | `"172.31.255.1/30"` | `tun` 模式下 sing-box `nb-tun` 接口地址（不得与 `fakeIPRange` 重叠） |
| `proxyPort` | `port` | `7895` | 容器内 sing-box 接收透明代理流量的端口（tproxy/tun 均同时监听 TCP tproxy 端口供健康检查） |
| `dnsPort` | `port` | `53` | 容器内 sing-box `dns-in`（direct 类型）监听端口，供容器本地进程做真实 DNS 解析 |
| `managementPort` | `port` | `9090` | `netboxd` 管理 API 与 Web 控制台监听端口（监听在容器 `0.0.0.0`） |
| `autoStart` | `bool` | `true` | 开机是否自动启动 `container@net-box.service`（容器 active 后会通过 `wantedBy` 自动拉起 `net-box-redirect.service`） |
| `redirectTimeoutSec` | `int` (5–600) | `90` | `net-box-redirect` 等待容器内数据面就绪的最长秒数，超时保持 Fail-open 不装规则 |
| `watchdogIntervalSec` | `int` (1–60) | `3` | 宿主 Fail-open 看门狗检查周期（秒） |

### 4.2 DNS、FakeIP 与分流

| 选项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `fakeIPRange` | `str` | `"198.18.0.0/15"` | sing-box FakeIP IPv4 网段 |
| `interceptDNS` | `bool` | `true` | 劫持宿主机发出的 UDP/TCP 53（在 `bypassCIDRs` 之前匹配）送入 sing-box，使 FakeIP 生效而无需改 `/etc/resolv.conf` |
| `bypassCIDRs` | `listOf str` | `0.0.0.0/8`、`10.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4` | 宿主机不引流的网段（默认覆盖 RFC1918、环回、链路本地、组播 mDNS `224.0.0.0/4`、保留段；DHCP 广播 `255.255.255.255` 另被显式排除） |
| `extraProxiedCIDRs` | `listOf str` | `[]` | 强制送入容器代理的网段，即使落在 `bypassCIDRs` 内也优先生效（例如希望代理特定 `192.168.x.0/24` 子网路由时） |
| `privateDomains` | `listOf str` | `[".ts.net"]` | 私有域名后缀：走 `privateDNSServers` 解析真实 IP（绝不分配 FakeIP），并在路由规则中 `direct` 直连（交由 VPN 路由） |
| `privateDNSServers` | `listOf str` | `["100.100.100.100"]` | 私有域名对应的 DNS 服务器裸 IP（如 Tailscale MagicDNS `100.100.100.100`）；请使用裸 IP 避免自举死循环 |
| `upstreamDNS` | `listOf str` | `["223.5.5.5", "1.1.1.1"]` | sing-box 解析普通域名（非 FakeIP 场景/上游域名自举）用的 UDP DNS 裸 IP |
| `reverseForwards` | `listOf { protocol, listenPort, hostPort }` | `[]` | 声明式反向端口映射；`protocol` 为 `"tcp"` 或 `"udp"`，`listenPort` 在容器监听，`hostPort` 指向宿主服务端口 |

### 4.3 VPN 选项

| 选项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `vpn.tailscale.enable` | `bool` | `false` | 启用容器内 Tailscale 适配器 |
| `vpn.tailscale.loginServer` | `nullOr str` | `null` | 自定义控制平面地址（如 Headscale `https://hs.example.com`） |
| `vpn.tailscale.authKeyFile` | `nullOr str` | `null` | AuthKey 文件路径（必须在 `dataDir` 内）；为 `null` 且节点未登录时适配器报告 `degraded` 并周期重试，不会崩溃 |
| `vpn.tailscale.acceptRoutes` | `bool` | `true` | `tailscale up` 传递 `--accept-routes`，允许接收 tailnet 子网路由（进入 table 52） |
| `vpn.tailscale.extraArgs` | `listOf str` | `[]` | 追加给 `tailscale up` 的额外参数 |
| `vpn.wireguard.enable` | `bool` | `false` | 启用容器内 WireGuard 适配器 |
| `vpn.wireguard.configFile` | `str` | `"${dataDir}/wireguard/wg0.conf"` | WireGuard 配置文件路径（含私钥，放在 `dataDir`） |
| `vpn.wireguard.useUserspace` | `bool` | `false` | `true` 使用 `wireguard-go` 用户态 TUN（内核缺 `CONFIG_WIREGUARD` 时必开）；`false` 创建内核 `wireguard` 接口 |
| `vpn.wireguard.interfaceName` | `str` | `"wg0"` | WireGuard 接口名（建议保持 `wg*` 前缀以便默认前缀自动识别） |
| `vpn.easytier.enable` | `bool` | `false` | 启用容器内 EasyTier 适配器 |
| `vpn.easytier.servers` | `listOf str` | `[]` | EasyTier 对端/服务器地址列表，如 `["tcp://public.easytier.cn:11010"]`；空列表则作为独立节点启动（DHCP/静态 IP 仍生效） |
| `vpn.easytier.networkName` | `nullOr str` | `null` | 网络名称（非敏感标识） |
| `vpn.easytier.networkSecretFile` | `nullOr str` | `null` | 网络密钥文件路径（位于 `dataDir`），通过环境变量 `ET_NETWORK_SECRET` 传给子进程 |
| `vpn.easytier.ipv4` | `nullOr str` | `null` | 静态虚拟 IPv4 CIDR（如 `"10.144.144.10/24"`）；为 `null` 时使用 EasyTier DHCP |
| `vpn.easytier.devName` | `str` | `"et0"` | EasyTier TUN 设备名（必须以 `et` 开头且不能以 `eth` 开头，避免被误判为物理网卡） |
| `vpn.easytier.extraArgs` | `listOf str` | `[]` | 传给 `easytier-core` 的额外 CLI 参数 |
| `vpn.extra.<name>.enable` | `bool` | `true` | 是否启用该通用组网插件 |
| `vpn.extra.<name>.interfacePrefixes` | `listOf str` | `[]`（代码内回退为 `<name>`） | Netlink 监听的接口名前缀；注意 `et` 前缀已内置排除 `eth*`，自定义前缀避免与 `eth`、`lo`、`ve`、`nb-tun` 冲突 |
| `vpn.extra.<name>.staticCIDRs` | `listOf str` | `[]` | 无论接口是否存在都注入 `direct` 的静态 CIDR |
| `vpn.extra.<name>.privateDomains` | `listOf str` | `[]` | 该插件对应的私有域名后缀（复用全局 `privateDNSServers` 转发） |
| `vpn.extra.<name>.unit` | `attrs` | `{}` | 一个 NixOS `systemd.services` 片段（如 `{ serviceConfig = { ExecStart = "..."; Restart = "always"; }; }`），自动生成为容器内 `net-box-vpn-<name>.service` |

> 内置断言保护：`hostAddress != localAddress`，且 `proxyPort`、`dnsPort`、`managementPort` 三者必须两两不同，否则 `nixos-rebuild` 直接报错提示。

---

## 5. 核心机制详解

### 5.1 Fail-open 生命周期与看门狗

`net-box` 的 Fail-open 不是一句口号，而是四层同时生效的机制：

1. **宿主 `net-box-redirect.service` 绑定容器生命周期**
   - `BindsTo=container@net-box.service`、`PartOf=container@net-box.service`：容器一旦停止、崩溃或被 `systemctl stop`，systemd 立即停止 `net-box-redirect.service`。
   - `ExecStopPost` 执行幂等清理脚本：删除 `ip rule` priority 803、flush `table 803`、删除 `table inet netbox`。**只删自己创建的这三样东西**，绝不动主路由表和 `/etc/resolv.conf`。
   - `unitConfig.ConditionPathExists = "!/run/net-box/redirect-disabled"`：`net-box off` 写入该标志文件后，即使容器仍在运行，redirect 服务也不会被重新拉起。
2. **启动就绪闸门（Readiness Gate）**：`redirectStart` 在真正加载 `table inet netbox` 前，循环探测容器内 `netbox-in` 表、`proxyPort` TCP 监听、以及 table 804/805 策略路由（tun 模式还要求 `nb-tun` 存在且有默认路由）。未就绪就在最多 `redirectTimeoutSec` 内等待，超时直接清理退出，**绝不留下半套引流规则**。
3. **容器内 `sing-box` 崩溃/停止联动**：
   - 容器内 `net-box-net.service` 通过 `BindsTo=sing-box.service` + `ExecStopPost` 与 sing-box 绑定：sing-box 停止或崩溃时，`net-box-net` 立即被拆除并清理 `netbox-in`、优先级 804/805/806 的 ip rule 和 table 804/805 路由。
   - 同时 `sing-box.service` 配置了 `upholds = [ "net-box-net.service" ]` 与 `Restart = "on-failure"`：只要 sing-box 重启成功，`net-box-net` 也会被自动拉起恢复容器引流。
   - 若 sing-box 持续 down，宿主看门狗（每 `watchdogIntervalSec` 秒一次）检测到容器内 `netbox-in` 消失或策略路由缺失，会在 **一次额外 0.5s 复核后**立即卸载宿主引流，使宿主恢复直连。
   - 为什么要做 0.5s 复核？因为 sing-box 在 **SIGHUP 热重载** 时若配置变更涉及 TUN inbound，会销毁并重建 `nb-tun`，内核会删除绑定旧 ifindex 的 table 805 默认路由。这种亚秒级窗口由容器内 **InnerGuard** 直接 `ip route replace default dev nb-tun table 805` 在毫秒级补回；0.5s 复核避免看门狗把这种瞬时重建误判为故障而把整个宿主干进 Fail-open 抖动。而 `net-box off` 与“容器停止/非 active”分支**不做延迟、立即清理**。
4. **SIGHUP TUN 重建防漏（InnerGuard + blackhole 规则）**：
   - `netboxd` 每次触发 sing-box 热重载后会通知 InnerGuard 进入 5 秒高频窗口（每 100ms 检查一次，平时每 1s 一次）。
   - 发现 table 805/804 路由丢失但 `netbox-in` nft 表仍在时，直接执行幂等 `ip route replace`（tun）或 `local 0.0.0.0/0 dev lo`（tproxy）补回路由，**不重启 `net-box-net.service`、不触碰 `sing-box` 进程**。
   - 与此同时，`net-box-net` 在优先级 `innerTableNum + 1`（tun 为 806，tproxy 为 805）安装了一条 `fwmark <mark> blackhole` 规则。即使恰好在 TUN 重建的几十毫秒内查路由，被标记的包也只会命中 blackhole 被丢弃/返回不可达，**绝不会回落到 main 主路由表从容器 `eth0` 直连泄露真实 IP**。
   - InnerGuard 只在 `sing-box.service` 与 `net-box-net.service` **同时 active** 时才工作，因此绝不会干扰你主动执行的 Fail-open。

### 5.2 DNS 与 FakeIP 架构（为什么容器本地域名解析不会被 FakeIP 毒害）

如果容器里的 `tailscaled`、`wireguard` 等进程自己也解析到 `198.18.x.x` FakeIP，它们将无法正确连接对端（它们没有应用层域名映射能力）。因此 `net-box` 区分两类 DNS 入口：

| 来源 | 进入 sing-box 的 inbound | A/AAAA 应答 | 私有域名应答 |
| --- | --- | --- | --- |
| **宿主机应用**（经 `interceptDNS` 劫持 :53 或访问 FakeIP） | `tproxy-in`（或 `tun-in`），命中 `port: 53 -> hijack-dns` | **FakeIP**（`198.18.x.x`，`rewrite_ttl = 1`） | 真实 IP（`privateDNSServers`） |
| **容器内本地守护进程**（`/etc/resolv.conf` 指向 `127.0.0.1`） | `dns-in`（direct inbound，端口 `dnsPort`） | **真实上游 IP**（`upstreamDNS`） | 真实 IP（`privateDNSServers`） |

sing-box DNS 规则严格按以下顺序匹配：

1. `domain_suffix` 匹配各组私有域名（`privateDomains`、Tailscale MagicDNS 后缀、`vpn.extra` 私有域名）→ 对应 `private-dns-*` 服务器（非 FakeIP）；
2. `inbound: ["dns-in"]` → `bootstrap-dns-1`（真实上游，仅容器本地查询走这里）；
3. `query_type: ["A", "AAAA"]` → `fakeip`，`rewrite_ttl: 1`。

非 A/AAAA 查询（如 `HTTPS`/`SVCB`、`TXT` 等）不被 FakeIP 规则截获，交由 sing-box 按上游解析。

**`interceptDNS` 与 DNSSEC / 企业内网注意事项**：

- `interceptDNS = true`（默认）时，宿主机对任何非本地地址发起的 UDP/TCP 53 请求（包括发给 LAN 路由器 `192.168.1.1` 的查询）都会先被 fwmark 803 送进 sing-box 做 FakeIP 应答。**`/etc/resolv.conf` 完全不需要修改**，DHCP 分配什么 DNS 都不受影响。
- 如果你需要宿主机直接向特定 DNS 做严格 **本地 DNSSEC 验证**（依赖 AD/CD 位与原始 RRSIG，FakeIP 合成应答无法满足），或者企业内网策略要求直连特定 DNS 服务器：
  - 设置 `services.net-box.interceptDNS = false;` 关闭 53 端口劫持（此时纯 DNS 查询不再统一分配 FakeIP；FakeIP 段转发本身仍然工作）；或
  - 更推荐的做法是保留 `interceptDNS = true`，把需要直连的内网 DNS 服务器 IP 加入 `bypassCIDRs`？注意：默认配置下 `udp/tcp dport 53` 规则位于 `bypassCIDRs` **之前**，因此单纯把 DNS 服务器加入 `bypassCIDRs` 不会豁免它的 53 端口。需要豁免特定 DNS 时请关闭 `interceptDNS`，或改为让应用使用 DoH/DoT。

### 5.3 配置渲染、`sing-box check` 与平滑热重载

`netboxd` 的配置管线全部发生在运行时（`/var/lib/net-box/sing-box/config.json`），不写入 `/nix/store`：

1. **收集输入**：Netlink 快照 CIDR（接口自身子网地址 + 匹配前缀网卡路由表目的网段）+ 各 VPN 适配器 `Contribution`（CIDR、私有域名）。
2. **CIDR 清洗与压缩（`CompactCIDRs`）**：丢弃非法 IPv4 CIDR；**强制剔除 `0.0.0.0/0`（`/0` 全默认路由）**；**剔除任何与 `fakeIPRange` 重叠的 CIDR**；去掉已被更大网段包含的子网并排序，保证幂等稳定。
3. **私有域名去重/前缀收敛（`CompactPrivateDomains`）**：若已存在 `.example.com`，自动去掉被它覆盖的子后缀 `.sub.example.com`；同时生成路由 `domain_suffix -> direct` 规则。
4. **原子写入 + 校验**：渲染结果与上次成功哈希（SHA256）相同则直接跳过（**零无效重载**）。有变化时先在同目录写临时文件并运行 `sing-box check -c <tmp>`；校验失败立即删除临时文件，**保留正在运行的旧配置**并在 `/api/v1/status` 的 `sing_box.last_error` 中如实报告。校验通过后 `chown sing-box:sing-box`、`chmod 0600` 并 `os.Rename` 原子替换。
5. **平滑热重载**：确认 sing-box 代理监听端口已就绪后才发送 `SIGHUP`（避免 Go 进程启动早期默认 SIGHUP 终止行为）。`sing_box.reload_count` 记录热重载次数，`main_pid` 全程不变。
6. **失败重试**：若因 sing-box 尚未就绪等原因需要稍后重试（`NeedRetry`），`netboxd` 会在 1 秒后自动重新调度 reconcile。
7. **防抖循环**：Netlink 事件触发去抖（默认 600ms）后合并执行 reconcile，突发链路事件不会引发高频连续 SIGHUP；手动调用 `POST /api/v1/reconcile`（`net-box reload`）则立即执行。

### 5.4 自定义代理出口 `outbounds.json`

默认配置里只有内置的 `{"type":"direct","tag":"direct"}` 出口，`route.final` 也是 `"direct"`。如果你想让非组网流量经由自己的代理出站（如 Socks5、HTTP、Shadowsocks、VLESS 等 sing-box 支持的任意 outbound），可在宿主机写入：

```text
/var/lib/net-box/sing-box/outbounds.json
```

支持两种 JSON 格式（文件权限建议 `0640`，注意其中可能含代理密码等凭据）：

**格式 A：数组（只追加 outbound，`final` 仍为 `direct`）**

```json
[
  { "type": "socks", "tag": "my-socks", "server": "127.0.0.1", "server_port": 1080 }
]
```

**格式 B：对象（追加 outbound 并指定 `route.final` 默认出口）**

```json
{
  "outbounds": [
    {
      "type": "socks",
      "tag": "my-socks",
      "server": "10.233.1.1",
      "server_port": 1080,
      "version": "5"
    }
  ],
  "final": "my-socks"
}
```

规则约束（不满足会拒绝渲染并保留旧配置）：

- 每个 outbound 必须有非空 `tag`，且互不重复；`tag: "direct"` **为 netboxd 保留，严禁占用**。
- `final` 字段**可省略**，省略时保持 `"direct"`；若显式填写了 `final`，它**必须存在于最终 outbounds 列表中**（内置 `direct` 或你声明的 tag）。
- 私有域名与 `direct` CIDR 规则永远指向内置 `direct`，因此无论 `final` 改成什么，**组网内网流量与私有域名始终走 VPN 直连，不会被错误塞进公网代理**。
- 修改 `outbounds.json` 后执行 `sudo net-box reload` 立即生效（`netboxd` 自身也会在下次 reconcile 时读取）。
- 注意：若 `final` 指向的代理服务器地址是公网 IP，sing-box 从容器内连接该服务器走的是容器本地 `OUTPUT` → `eth0` → 宿主 NAT，不会再次进入透明代理，不会形成回环。

---

## 6. 多虚拟组网配置指南

### 6.1 为什么多套组网可以同时运行且不互相打架

- **网络命名空间隔离**：Tailscale、WireGuard、EasyTier 各自在容器内创建 `tailscale0`、`wg0`、`et0`，接口、路由表、`/etc/resolv.conf` 全部限制在容器 network namespace 内。**宿主机上看不到这些 TUN 网卡，也不会多出任何陌生路由**，因此不会与宿主机上你自己手动运行的 VPN 冲突。
- **sing-box 统一做“分流器”而非“路由劫持者”**：`net-box` 从不修改容器默认路由去指向某个 VPN（`tailscale` 关闭 netfilter 与 DNS 接管、WireGuard 跳过 `0.0.0.0/0` 路由安装、sing-box TUN `auto_route=false`）。各 VPN 网段通过 sing-box `route.rules` 的 `ip_cidr -> direct` 规则被精确识别，再交由内核把连接路由给对应的接口。
- **Netlink 精确过滤**：默认只探测接口名前缀为 `tailscale`、`wg`、`et`（且明确排除 `eth*`，保护容器上行 `eth0`）以及 `vpn.extra.*.interfacePrefixes` 指定的前缀。物理 `eth0`、`lo`、`nb-tun` 均不会被错误注入 `direct`。

### 6.2 Tailscale

```nix
services.net-box.vpn.tailscale = {
  enable = true;
  authKeyFile = "/var/lib/net-box/secrets/tailscale-authkey"; # 可选，强烈建议自动化场景配置
  loginServer = "https://headscale.example.com";            # 可选，使用官方控制服务器则留 null
  acceptRoutes = true;                                       # 接收 tailnet 子网路由
  extraArgs = [ "--hostname=netbox-gw" ];
};
```

行为细节：

- `tailscaled` 运行参数固定包含 `--tun=tailscale0 --statedir=/var/lib/net-box/tailscale --socket=/run/net-box/tailscaled.sock` 等，状态持久化在 `dataDir/tailscale`。
- 始终传递 `--accept-dns=false` 与 `--netfilter-mode=off`（`tailscale up` prefs）：不让 tailscaled 改写容器 DNS、不接管 netfilter，避免与 sing-box 冲突。由于只把需要的网段通过 sing-box `direct` 分流，**你不需要 tailscaled 的全局 Exit Node 默认路由接管容器**，`net-box` 也刻意不启用 Tailscale Exit Node。
- 密钥通过 `--auth-key=file:<路径>` 方式引用文件，**密钥明文绝不出现在 `tailscale up` 或任何进程的 `argv`（`/proc/<pid>/cmdline`）中**。
- `tailscale up` 内置 `--timeout=15s`（可通过 `extraArgs` 覆盖）：离线或控制面不可达时不会无限卡死，适配器报告 `degraded` 并定期重试，`tailscale0` TUN 依然存在。
- 若未配置 `authKeyFile`：首次启动节点处于 `NeedsLogin` 状态时报告 `degraded` 并给出提示，你可以手动完成交互登录（登录态持久化在 `dataDir/tailscale`，之后重启不再丢失）：

  ```bash
  sudo nixos-container run net-box -- /run/current-system/sw/bin/tailscale --socket=/run/net-box/tailscaled.sock login
  # Headscale 用户追加 --login-server=https://hs.example.com
  ```

- Tailscale 贡献默认包含 `100.64.0.0/10` 与 MagicDNS 后缀（默认 `.ts.net`，私有 DNS `100.100.100.100`，可与 `privateDomains`/`privateDNSServers` 合并去重）。

### 6.3 WireGuard

`wg0.conf` 示例（放在宿主 `/var/lib/net-box/wireguard/wg0.conf`，权限 `0600`）：

```ini
[Interface]
PrivateKey = <Base64-Private-Key>
Address = 10.99.0.2/24
MTU = 1380
# 注意：以下 wg-quick 风格字段会被适配器刻意忽略，防止副作用
DNS = 10.99.0.1
PostUp = echo should-not-run

[Peer]
PublicKey = <Base64-Peer-Public-Key>
Endpoint = 203.0.113.10:51820
AllowedIPs = 10.99.5.0/24
PersistentKeepalive = 25
```

安全与兼容设计：

- **忽略 `wg-quick` 副作用字段**：适配器自行解析 `wgconf`，只把 `Address`、`MTU`、各 Peer 的公钥/预共享密钥/Endpoint/AllowedIPs/PersistentKeepalive 等真正隧道参数通过 `wg setconf` 下发。**绝不执行 `PostUp`/`PreUp`/`PostDown` 脚本，绝不改写 `/etc/resolv.conf`（忽略 `DNS =`）**。
- **`wg setconf` 临时文件安全**：先写 `/run/net-box/wg-setconf-*.conf`（权限 `0600`），执行完 `wg setconf` **立即删除**。私钥不会作为命令行参数直接传给 `wg set`（避免出现在 `ps` 输出中）。
- **跳过 `0.0.0.0/0` / `::/0` AllowedIPs 的内核主路由安装**：即使配置文件写了 `AllowedIPs = 0.0.0.0/0`（常见商业 WG 配置），适配器也**不会**把容器默认路由改道进 `wg0`（否则会切断 Tailscale/EasyTier 及代理上游的自举连接并形成死循环），而是将该网段通过 sing-box 路由规则选择。非默认网段（如 `10.99.5.0/24`）正常加入容器主路由表并纳入 `direct` CIDR。
- **`useUserspace` 选择**：
  - 标准 NixOS 桌面/服务器内核：保持默认 `false` 使用内核 WireGuard（性能最好）。
  - 云主机精简内核（无 `CONFIG_WIREGUARD`）或容器受限环境：设 `useUserspace = true`，模块内置 `wireguard-go` 自动创建 TUN。
- 适配器周期检查配置文件变更（约 5s 级），修改 `wg0.conf` 后无需重启容器即可自动重配并触发路由重载。

### 6.4 EasyTier

```nix
services.net-box.vpn.easytier = {
  enable = true;
  servers = [ "tcp://public.easytier.cn:11010" ]; # 留空 [] 则独立组网运行
  networkName = "my-mesh";
  networkSecretFile = "/var/lib/net-box/secrets/easytier-secret";
  ipv4 = "10.144.144.10/24";                       # 留 null 则使用 EasyTier DHCP 分配
  devName = "et0";
};
```

- 密钥从 `networkSecretFile` 读取后通过**环境变量 `ET_NETWORK_SECRET`** 传给 `easytier-core` 子进程，**不写入命令行参数**。E2E 实测确认 EasyTier 会合并该环境变量到生效配置中。
- `netboxd` 捕获 EasyTier 子进程的 stdout/stderr 输出到 journal 前会经过 **`redactWriter` 脱敏**：日志中的密钥明文一律替换为 `<redacted>`。你不需要担心 `journalctl` 泄露网络密钥。

### 6.5 通用插件 `vpn.extra`（接入 ZeroTier、NetBird、其他隧道等）

以 ZeroTier 为例（假设你在 `dataDir` 或 `/nix/store` 准备好启动方式）：

```nix
services.net-box.vpn.extra.zt = {
  enable = true;
  interfacePrefixes = [ "zt" ];            # 匹配 zt0 等接口名
  staticCIDRs = [ "10.147.20.0/24" ];      # ZeroTier 内网网段
  privateDomains = [ ".zt.internal" ];     # 可选：私有域名走 direct + 私有 DNS
  unit = {
    serviceConfig = {
      Type = "simple";
      ExecStart = "${pkgs.zerotierone}/bin/zerotier-one -d";
      Restart = "always";
    };
  };
};
```

模块会在**容器内**生成 `net-box-vpn-zt.service`（默认 `after = [ "network.target" ]`、`wantedBy = [ "multi-user.target" ]`，你的 `unit` 字段优先级更高），同时 `netboxd` 将接口前缀加入 Netlink 监听集合，接口一旦出现（或静态 CIDR）即自动并入 sing-box `direct` 网段。`unit.serviceConfig` 若涉及二进制路径，可引用容器内 `pkgs`（通过内联模块参数），或将自定义脚本放在 `dataDir` 下执行。

---

## 7. 反向端口映射

### 7.1 解决什么问题

容器运行 Tailscale/WireGuard/EasyTier 后，其他组网成员访问的是**容器的虚拟 IP**（例如 `10.144.144.50` 或 `100.x.y.z`），而不是宿主机的内网 IP。反向端口映射让组网成员访问：

```text
<容器 mesh IP>:<listen_port>  ──(netboxd 转发)──>  宿主 10.233.1.1:<host_port>
```

典型用途：从 Tailscale 网络内任何设备直接 SSH 到宿主机（`listenPort = 2222, hostPort = 22`），或访问宿主机上的 Web 服务、RDP、媒体服务等。

### 7.2 三种管理方式

1. **NixOS 声明式（推荐长期使用）**：配置 `services.net-box.reverseForwards`。来源标记为 `nixos`，受保护，API/Web UI 无法删除（返回 HTTP 400）。
2. **Web 控制台**：打开 `http://<localAddress>:9090`，在“反向端口映射”表单选择协议、填监听端口和目标端口即可添加/删除（来源 `api`）。页面上会实时显示每条映射的活跃连接数和累计连接数。
3. **HTTP API / curl**：

```bash
BASE=http://10.233.1.2:9090

# 查看全部映射
curl -s "$BASE/api/v1/forwards"

# 新增 TCP 2222 -> 宿主 22
curl -s -X POST "$BASE/api/v1/forwards" \
  -H 'Content-Type: application/json' \
  -d '{"protocol":"tcp","listen_port":2222,"host_port":22}'

# 删除动态映射
curl -s -X DELETE "$BASE/api/v1/forwards?protocol=tcp&listen_port=2222"
```

### 7.3 持久化、限制与网络边界

- **持久化**：API 添加的映射原子写入 `/var/lib/net-box/reverse-forwards.json`（权限 `0600`）。`netboxd` 重启甚至 `SIGKILL` 后由 systemd 拉起，会自动重新加载并监听这些端口（E2E 实测恢复时间约 3–4 秒）。
- **端口与冲突限制**：
  - 协议仅支持 `tcp` / `udp`（大小写不敏感），端口必须在 `1..65535`。
  - **保留端口不可占用**：`proxyPort`（默认 7895）、`dnsPort`（默认 53）、`managementPort`（默认 9090），避免打断代理、DNS 和管理面本身。
  - **API 动态映射支持幂等更新（upsert）**：对同一个 `(protocol, listen_port)` 重复提交 `POST /api/v1/forwards`（且该端口不是 NixOS 声明式映射）会更新其 `host_port` 目标并返回 HTTP 200，方便在线改端口指向。
  - 端口落在保留端口、与 NixOS 声明式映射的 `(protocol, listen_port)` 冲突、或参数非法时返回 HTTP 400；删除声明式映射返回 HTTP 400；删除不存在的动态映射返回 HTTP 404。
- **宿主防火墙放行（最小暴露面）**：
  - 模块自动为声明式的 `hostPort` 在 `interfaces."ve-net-box".allowedTCPPorts/allowedUDPPorts` 放行；
  - 为兼容 API 新增的动态目标端口，模块额外添加了一条 `extraInputRules`：`iifname "ve-net-box" ip daddr <hostAddress> accept`。它**只允许从专用点对点 veth 网卡发往 `hostAddress`（`10.233.1.1`）的连接**，宿主机的 LAN/WAN IP（如 `192.168.1.x`）上的端口**绝不会因此暴露给局域网或公网**。
- **`net-box off` 期间反向映射继续工作**：`net-box off` 只卸载宿主透明引流，不停止容器、VPN 隧道和 `netboxd` 转发器。你依然可以从组网内网管理这台处于直连状态的宿主机。

---

## 8. CLI 与 Web 控制台

### 8.1 宿主机 `net-box` 命令

| 命令 | 作用 |
| --- | --- |
| `sudo net-box on [--no-container-start]` | 删除 `/run/net-box/redirect-disabled` 标志，默认确保容器已启动（`--no-container-start` 跳过启动容器），停止并重新启动 `net-box-redirect.service` 加载引流；数据面未就绪时明确报错并保持 Fail-open |
| `sudo net-box off [--stop-container]` | 原子写入禁用标志，立即停止 `net-box-redirect` 并同步执行清理（table 803 / rule 803 / nft table）。默认保留容器和 VPN 会话继续运行；加 `--stop-container` 同时停止容器 |
| `net-box status` | 显示当前模式（`ON` / `OFF` / `FAIL-OPEN`）、容器/redirect/watchdog unit 状态、`/healthz`、`inner plane` 就绪探测、table 803 的 rule/route、`table inet netbox` 实际规则与计数器，末尾附带 `netboxd` 摘要（sing-box 重载次数、直连 CIDR、私有域名、各 VPN 状态与反向映射统计） |
| `sudo net-box reload` | 调用 `POST http://<localAddress>:<managementPort>/api/v1/reconcile`，立即重新扫描 Netlink/VPN 贡献、重渲染 `config.json`、`sing-box check` 并热重载；失败返回非零退出码 |
| `net-box ui` | 打印管理控制台 URL（`http://<localAddress>:9090`）；若存在 `DISPLAY`/`WAYLAND_DISPLAY` 且安装了 `xdg-open`，自动在后台打开浏览器 |

> **重启持久性说明**：`/run/net-box/redirect-disabled` 位于 tmpfs（`/run`），因此执行 `net-box off` 后**重启宿主机**会清除该标志，并按 `autoStart` 恢复自动引流。若希望每次开机都保持关闭，可设置 `services.net-box.autoStart = false` 或 `services.net-box.enable = false`。

### 8.2 内嵌 Web 控制台

浏览器访问 `net-box ui` 输出的地址（默认 `http://10.233.1.2:9090`）。控制台为**单个 HTML 文件**通过 `go:embed` 内嵌进 `netboxd` 二进制，不引用任何外部 CDN、字体或 JS/CSS 框架，离线内网可直接打开，并自适应系统深色模式。

功能面板：

- **运行总览**：sing-box 运行状态与 PID、`proxyPort`、应用次数与 SIGHUP 热重载次数、最近应用是否成功、配置 SHA256 短哈希（点击复制完整哈希，兼容 HTTP 非安全上下文）、配置文件路径、`netboxd` 运行时长与 `dataDir`、直连网段与私有域名数量。若 `sing_box.last_error` 非空或上次应用失败，顶部显示醒目告警横幅。
- **手动操作**：“立即同步并重载”按钮触发 `/api/v1/reconcile` 并弹出结果提示；“刷新状态”立即拉取；默认每 3 秒自动刷新（可勾选关闭，浏览器标签页隐藏时自动暂停轮询以节省资源）。API 暂时不可达时显示断线横幅并自动重连，保留上一次成功渲染的数据。
- **组网适配器状态卡片**：展示每个适配器的状态徽章（`运行中`、`启动中`、`降级/待认证`、`已停止`、`未启用`）、PID、接口名、CIDR 与详情（如 Tailscale 离线待认证原因、WireGuard 握手配置摘要等）。
- **反向端口映射管理**：表格展示协议、监听端口、宿主目标端口、来源（`声明式` / `API 动态`）、活跃连接、累计连接、运行状态与错误详情；动态映射可一键删除，声明式映射显示“NixOS 托管”保护标识；底部表单支持在线新增/更新 TCP/UDP 映射（同一动态监听端口重复提交会更新目标端口），并即时弹出后端返回的错误原因（保留端口、声明式端口冲突等，输入框内容自动保留）。
- **分流与 Netlink 接口**：展示当前生效的 `direct_cidrs`、私有域名列表、Netlink 汇总 CIDR，以及被探测到的组网接口表（接口名、ifindex、前缀、UP/DOWN、地址/网段、所属路由表）。

---

## 9. 验证与测试手册

以下命令均在**宿主机**上执行。假设默认 `localAddress = "10.233.1.2"`。

### 9.1 构建与静态验证

在仓库目录：

```bash
# 运行 Nix flake 全部检查：
#  - nftables 规则语法校验（nft -c / LKL 校验）
#  - go test -race ./...（Nix 沙箱内带竞态检测，含真实 sing-box check）
#  - 模块求值断言、netboxd.json jq 字段断言、unit 断言、4 组 toplevel 构建
nix flake check

# 单独构建 netboxd 二进制
nix build .#netboxd
./result/bin/netboxd -version
```

### 9.2 验证宿主机零侵入（切网前基线对比）

启用 `services.net-box` 前后分别保存网络快照对比：

```bash
mkdir -p /tmp/netbox-baseline
ip route show > /tmp/netbox-baseline/route.main
ip -4 rule show > /tmp/netbox-baseline/iprule
cat /etc/resolv.conf > /tmp/netbox-baseline/resolv.conf
nmcli device status > /tmp/netbox-baseline/nmcli

# 启用 netbox 后对比（注意启用后 ip rule 会多出 priority 803，主路由表和 resolv.conf 必须完全一致）
diff -u /tmp/netbox-baseline/route.main <(ip route show)
diff -u /tmp/netbox-baseline/resolv.conf <(cat /etc/resolv.conf)

# ve-net-box 必须为 UNMANAGED（未被 NetworkManager 接管）
nmcli device status | grep -E 've-net-box|DEVICE'
```

### 9.3 验证透明引流与 FakeIP

1. **状态总览**：

   ```bash
   sudo net-box status
   ```

   预期看到：`mode: ON`、`inner plane: ready`、`ip rule` 含 `803: from all fwmark 0x323 lookup 803`、`table inet netbox` 存在并带计数器。

2. **FakeIP 生效验证（即使 `/etc/resolv.conf` 指向路由器也生效）**：

   ```bash
   # 把查询发给你局域网的 DNS（例如 192.168.1.1 或系统当前 DNS），观察是否返回 198.18/198.19 段且 TTL=1
   LAN_DNS=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)
   echo "LAN DNS is $LAN_DNS"
   # 若系统有 dig/nslookup（没有可用 nix shell nixpkgs#bind.dnsutils 或下面的 python 一行流）：
   dig @"$LAN_DNS" www.example.com +noall +answer
   # 不带 dig 时用 Python 构造原始 UDP DNS 包验证 TTL=1：
   python3 - "$LAN_DNS" <<'PY'
   import socket, struct, sys
   srv = sys.argv[1]
   qname = b"".join(bytes([len(p)])+p for p in b"www.example.com".split(b".")) + b"\x00"
   q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
   s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (srv, 53))
   data, src = s.recvfrom(4096)
   an = struct.unpack("!H", data[6:8])[0]
   ip = socket.inet_ntoa(data[-4:]) if an else None
   print("reply from", src, "answers", an, "last A:", ip, "expected FakeIP 198.18.x.x/198.19.x.x")
   PY
   ```

3. **透明 TCP 代理连通性**：访问任意公网 HTTP/HTTPS 站点，同时观察 `table inet netbox` 计数增长：

   ```bash
   curl -fsS -o /dev/null -w 'http_code=%{http_code} remote_ip=%{remote_ip}\n' https://www.cloudflare.com/
   sudo nft list table inet netbox | grep counter
   ```

4. **局域网/DHCP/组播不受影响**：访问网关与内网服务，确认命中 `bypassCIDRs` 不进入代理：

   ```bash
   ip route get 192.168.1.1        # 必须仍走原局域网网卡，而非 ve-net-box
   ip route get 169.254.169.254    # link-local 不被劫持
   ```

### 9.4 验证与多组网共存不冲突（以 Tailscale / WireGuard / EasyTier 为例）

1. **容器内外接口隔离**：宿主上没有 `tailscale0`/`wg0`/`et0`（除非你宿主自己也独立跑了对应 VPN）；容器内全部存在：

   ```bash
   ip link show tailscale0 2>&1 || echo "OK: 宿主无 tailscale0"
   sudo nixos-container run net-box -- ip -br addr
   ```

2. **动态 Netlink 注入验证**：在容器内手工添加一张 `wg-test` dummy 网卡并配子网（或用真实组网节点上线）：

   ```bash
   sudo nixos-container run net-box -- ip link add wg-e2etest type dummy
   sudo nixos-container run net-box -- ip addr add 10.222.33.1/24 dev wg-e2etest
   sudo nixos-container run net-box -- ip link set wg-e2etest up

   # 1~3 秒内 netboxd 自动感知并热重载，无需重启 sing-box：
   curl -s http://10.233.1.2:9090/api/v1/status | grep -o '10\.222\.33\.0/24' | head -1
   sudo nixos-container run net-box -- systemctl show -p MainPID --value sing-box.service  # PID 不变

   # 清理测试网卡后自动从 direct CIDR 移除
   sudo nixos-container run net-box -- ip link del wg-e2etest
   ```

3. **私有域名解析到真实 IP 而非 FakeIP**（以 MagicDNS 为例，需 tailscaled 已登录在线且私有 DNS `100.100.100.100` 可达）：

   ```bash
   # 把 203.0.113.80 换成任意公网 DNS IP——53 查询都会被劫持进 sing-box 后按 .ts.net 分流到私有 DNS
   dig @203.0.113.80 my-node.tailxxxx.ts.net +short
   # 预期返回真实 100.x.y.z 地址（而不是 198.18.x.x）

   # 从宿主机访问该 tailnet 节点，流量经透明引流进容器后由 sing-box direct 交给 tailscale0
   ping -c 3 <上面的100.x地址>
   ```

4. **检查真实加密 WireGuard 隧道握手（用户态或内核态通用）**：

   ```bash
   sudo nixos-container run net-box -- wg show
   # 确认 latest handshake 非 0、transfer 有字节收发
   ```

5. **测试 `nmtui` 切换网络不中断**：
   - 在有图形/终端桌面下执行 `sudo nmtui`（或直接 `nmcli connection down/up` 切换有线/Wi-Fi 连接）；
   - 切换完成后再次运行 `sudo net-box status`：宿主主路由表默认路由已被 NetworkManager 正常切换，而 `net-box` 的 table 803 与 `table inet netbox` 依然 `active`，FakeIP 查询与 `curl https://...` 代理访问继续正常。这得益于：
     - 宿主 NAT `postrouting` 使用 `oifname != "ve-net-box" oifname != "lo"` 通配匹配所有真实出口，不硬编码 `eth0`/`wlan0`；
     - 宿主引流只匹配本机 `output` fwmark，与底层默认路由的网关 IP、出接口名完全解耦。

### 9.5 Fail-open 故障注入测试（强烈推荐切换前实测）

> 每次执行下面测试后可用 `curl` 访问公网 IP（避免域名解析干扰判断）来验证直连是否恢复。

```bash
# 场景 A：手动关闭引流（最快路径，原子 flag + 同步清理）
time sudo net-box off
sudo nft list table inet netbox      # 预期报不存在
ip -4 rule show | grep 803 || echo "OK: 803 rule 已移除"
ip route show table 803              # 预期为空
# 宿主直连验证（绕过代理环境变量）：
curl --noproxy '*' --resolve www.cloudflare.com:443:1.1.1.1 -fsS -o /dev/null -w '%{http_code}\n' https://www.cloudflare.com/
# 注意此时容器、VPN 隧道、反向端口映射仍在继续工作：
systemctl is-active container@net-box.service

# 恢复 ON
sudo net-box on

# 场景 B：停止整个容器 -> BindsTo 立即触发宿主 redirect 停止与清理
sudo systemctl stop container@net-box.service
sleep 1
sudo nft list table inet netbox 2>&1 || echo "OK: 容器停止后宿主 nft 表已自动卸载"
sudo net-box on   # 重新拉起容器并等待数据面就绪后恢复引流

# 场景 C：容器内 sing-box 被杀死 -> net-box-net 被 BindsTo 拆除 -> 宿主看门狗自动 Fail-open
# 1) 强制杀掉 sing-box（systemd 会在约 2s 后按 Restart=on-failure 自动拉起它）
sudo nixos-container run net-box -- systemctl kill -s SIGKILL sing-box.service
# 2) 连续观察看门狗与 net-box status：若 sing-box 长时间未恢复，看门狗会在 watchdogIntervalSec 内自动卸载宿主引流
watch -n 1 sudo net-box status

# 场景 D：杀掉 netboxd 管理服务本身 -> 透明转发完全不受影响！
NBDPID=$(sudo nixos-container run net-box -- systemctl show -p MainPID --value netboxd.service)
sudo nixos-container run net-box -- kill -9 "$NBDPID"
# sing-box 与 net-box-net 完全不依赖 netboxd 进程存活，流量继续转发；
# systemd 在数秒内自动重启 netboxd，并恢复 reverse-forwards.json 中的动态映射。
```

### 9.6 Web UI / API 冒烟测试

```bash
BASE=http://10.233.1.2:9090

curl -fsS "$BASE/" | grep -q "net-box 控制台" && echo "OK: Web UI HTML 内嵌正常"
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/api/v1/status" | head -c 600; echo
curl -fsS -X POST "$BASE/api/v1/reconcile"
curl -fsS "$BASE/api/v1/vpn"
curl -fsS "$BASE/api/v1/networks"
```

---

## 10. 数据目录、排错与安全说明

### 10.1 `/var/lib/net-box` 目录布局

| 路径（宿主机视角） | 说明 |
| --- | --- |
| `sing-box/config.json` | `netboxd` 渲染并由 sing-box 运行的最终配置（权限 `0600`，属主 `sing-box`） |
| `sing-box/outbounds.json` | 可选的用户自定义 outbound 覆盖文件（见 5.4 节） |
| `reverse-forwards.json` | API 动态反向映射持久化（权限 `0600`） |
| `wireguard/wg0.conf` | 你放置的 WireGuard 配置文件（权限 `0600`） |
| `tailscale/` | `tailscaled` 状态与登录凭据目录 |
| `secrets/` | 推荐存放 Tailscale AuthKey、EasyTier Secret 等密钥文件（目录 `0700`、文件 `0600`） |

容器内 `/run/net-box` 仅保存运行期临时文件（如 `tailscaled.sock`、`wg-setconf-*.conf` 临时文件），用完即删或随容器停止清理。

### 10.2 管理面安全须知

- **管理 API 无内置登录鉴权**：`netboxd` 的 HTTP 控制台与 API（含增删反向映射、触发 reconcile）监听在容器 `0.0.0.0:<managementPort>`（默认 `9090`），默认假定访问者来自可信宿主机（点对点 `10.233.1.0/30`）。
- **切勿将管理端口映射到公网或不可信 LAN**：不要把 `managementPort`（9090）配置到 `reverseForwards` 中（这会被保留端口校验拒绝），也不要在宿主防火墙上额外把 `10.233.1.2:9090` 做 DNAT/端口转发给外网。若需要从其他管理机访问控制台，请通过 SSH 本地端口转发：

  ```bash
  # 在笔记本上执行：通过 SSH 连到宿主，把本地 19090 转发到宿主视角的 10.233.1.2:9090
  ssh -L 19090:10.233.1.2:9090 user@<宿主机地址>
  # 然后浏览器打开 http://127.0.0.1:19090
  ```

- 反向端口映射的 `listenPort` 绑定在容器 `0.0.0.0` 上，因此同一点对点网段（宿主 `10.233.1.1`）和容器所有 mesh 接口 IP 都能访问该端口。请只为确实希望暴露给组网对端的服务配置反向映射。

### 10.3 常用排错命令

```bash
# 1. 宿主侧服务与引流日志
sudo journalctl -u container@net-box.service -u net-box-redirect.service -u net-box-watchdog.service -b --no-pager | tail -n 120

# 2. 容器内 sing-box / netboxd / net-box-net / VPN 插件日志
sudo journalctl -M net-box -u sing-box.service -u netboxd.service -u net-box-net.service -b --no-pager | tail -n 150
# 自定义插件日志：
sudo journalctl -M net-box -u net-box-vpn-zt.service -b --no-pager | tail -n 80

# 3. 查看容器内策略路由与 nftables
sudo nixos-container run net-box -- ip -4 rule show
sudo nixos-container run net-box -- ip route show table 805   # tproxy 模式看 804
sudo nixos-container run net-box -- nft list table inet netbox-in

# 4. 查看当前渲染后的 sing-box 配置与状态
sudo cat /var/lib/net-box/sing-box/config.json
curl -s http://10.233.1.2:9090/api/v1/status

# 5. 强制手动进入 Fail-open（兜底保险）
sudo net-box off
```

## 仓库结构

```text
.
├── flake.nix                 # packages、nixosModules、devShells、checks（含 -race Go 测试与模块断言）
├── go.mod / go.sum           # Go 1.21+ 模块（netlink、x/sys）
├── modules/
│   ├── default.nix           # 模块入口（导入 host.nix 并传入 buildGoModule 包）
│   ├── package.nix           # buildGoModule 统一打包（fileset 精确追踪源码 + vendorHash）
│   ├── nft-rules.nix         # 宿主 table inet netbox 与容器 table inet netbox-in 纯函数模板
│   ├── host.nix              # services.net-box 选项、容器声明、Fail-open redirect/watchdog、CLI
│   └── container.nix         # 容器内 sing-box、bootstrap、net-box-net、netboxd 与 netboxd.json 配置
├── cmd/netboxd/main.go       # netboxd 入口：装配 watcher、VPN、forward、singbox、InnerGuard 与 HTTP 服务
├── internal/
│   ├── config/               # Settings 定义、加载、默认值与 Normalize
│   ├── netwatch/             # Netlink 网卡/路由订阅与快照、CIDR 前缀过滤
│   ├── singbox/              # 配置渲染、CompactCIDRs、outbounds.json、check+SIGHUP Manager、InnerGuard
│   ├── vpn/                  # Adapter 接口 + tailscale / wireguard / easytier / generic 实现与脱敏
│   ├── forward/              # TCP/UDP 反向映射管理器（声明式保护 + 持久化动态映射）
│   ├── debounce/             # 可复用 timer 防抖循环（带竞态与多次触发回归单测）
│   └── web/                  # HTTP API 服务（net/http ServeMux）
└── web/
    ├── embed.go              # //go:embed index.html
    └── index.html            # 零外部依赖单页 Web 控制台
```
