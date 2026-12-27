# net-box — NixOS 轻量透明代理与多虚拟组网容器

`net-box` 是一个基于 **NixOS 原生容器（`containers.net-box`，systemd-nspawn）** 的透明代理与多虚拟组网集成模块：

- **零 Docker**：直接运行 NixOS 声明式 nspawn 容器（`privateNetwork = true`），与宿主机共享只读 `/nix/store`，无容器镜像构建、无 Docker daemon。
- **宿主机零侵入**：绝不修改宿主机默认路由、绝不改写 `/etc/resolv.conf`、绝不让 NetworkManager / `nmtui` 接管 `ve-net-box`；网络切换（Wi-Fi / 有线 / `nmtui`）后透明引流与组网无需重配。
- **按 IPv4 目的地保护**。普通互联网在代理故障时可以直连，显式保护的目的地和期望开启但不可达的 VPN 网段会被阻断。本地直连网段冲突时优先走本地并记录告警。IPv6 不受保护。
- **多 VPN 主备**。内核按网段选择线路并记住连接的出口。代理上游可以位于 VPN 内。代理节点选择仍由 sing-box 管理，VPN 路由变化不会单独触发 SIGHUP。
- **分级操作**。全局代理、单条 VPN 和整个容器分别控制。参见[架构与配置示例](docs/ARCHITECTURE.md)和[分阶段验收清单](docs/ROADMAP.md)。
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

### 1.1 宿主机

宿主机的 netbox-plane 协调器通过 nftables 和策略路由将需处理的 IPv4 流量送到 ve-net-box。容器经 veth 回来的流量只清除标记并按需做源地址转换，不进入宿主本地 OUTPUT。宿主保留自己的主路由表、默认网关和 resolv.conf。引流使用动态分配的路由表和标记，运行时可用 `sudo net-box status` 查看。

### 1.2 容器

来自 eth0 的 VPN 流量先进入 netbox_l3，命中路由的包跳过 netbox-in 透明代理。sing-box 自己发出的连接经过相同的 L3 选路，支持 Proxy over VPN。未匹配 VPN 的代理流量才使用 TProxy 或 TUN 入口。回环、容器互联地址和保留地址不进入透明代理。详见[选路顺序](docs/ARCHITECTURE.md)。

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

仓库锁定的 sing-box 1.12.25 在 TUN 模式下会应用 [sing-tun 的 TCP 连接映射修复](https://github.com/SagerNet/sing-tun/commit/8caaa93f8de5697701c2e19ad39b92a17985828c)，允许同一源端口连接不同目标。首次构建可能需要重新编译 sing-box。TProxy 不受影响。使用其他版本或自行指定软件包时，请确认其包含等效修复。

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
| `dnsPort` | `port` | `53` | sing-box 在回环地址（`dns-in`）和容器 `localAddress`（`dns-host`）上提供真实 DNS 解析，避免占用 TProxy 应答地址 |
| `managementPort` | `port` | `9090` | `netboxd` 管理 API 与 Web 控制台监听端口（监听在容器 localAddress） |
| `autoStart` | `bool` | `true` | 开机是否自动启动 `container@net-box.service`（容器 active 后会通过 `wantedBy` 自动拉起 `net-box-redirect.service`） |
| `redirectTimeoutSec` | `int` (5–600) | `90` | `net-box-redirect` 等待容器内数据面就绪的最长秒数，超时保留目的地保护 |
| `watchdogIntervalSec` | `int` (1–60) | `3` | 宿主策略看门狗检查周期（秒） |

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
| `vpn.extra.<name>.staticCIDRs` | `listOf str` | `[]` | 没有健康接口时保持阻断的静态 VPN 网段 |
| `vpn.extra.<name>.privateDomains` | `listOf str` | `[]` | 该插件对应的私有域名后缀（复用全局 `privateDNSServers` 转发） |
| `vpn.extra.<name>.unit` | `attrs` | `{}` | 一个 NixOS `systemd.services` 片段（如 `{ serviceConfig = { ExecStart = "..."; Restart = "always"; }; }`），自动生成为容器内 `net-box-vpn-<name>.service` |

> 内置断言保护：`hostAddress != localAddress`，且 `proxyPort`、`dnsPort`、`managementPort` 三者必须两两不同，否则 `nixos-rebuild` 直接报错提示。

---

### 4.4 故障保护与远程管理

参见[完整示例](docs/ARCHITECTURE.md)。routing 下的 protectedCIDRs、excludeCIDRs、localDomains、localDNS 默认均为空列表，priorities 和 probes 默认均为空属性集。guardPort 默认为 19553。remoteManagement 默认关闭，启用后默认使用 9443 端口。

## 5. 核心机制详解

### 5.1 故障与恢复

宿主 net-box-guard 独立于容器生命周期，net-box-watchdog 默认每 3 秒检查一次。代理停止时维持 VPN 选路。容器离线或 L3 状态不可读时，宿主保留上次确认的保护范围。手动暂停单个 VPN 会释放它独占的动态网段保护。

### 5.2 DNS 与 FakeIP

代理开启时，sing-box 将私有和本地域名交给配置的解析器。普通 A/AAAA 查询使用 FakeIP，TTL 为 1 秒。代理暂停时请求真实地址。容器 DNS 不可用时由宿主保护套接字过滤私有和本地后缀。适用范围和故障行为见[DNS 说明](docs/ARCHITECTURE.md)。

### 5.3 配置渲染与重载

`net-box reload` 触发重新扫描和配置校验。有效内容变化时，netboxd 先执行 sing-box check，再原子替换配置并按需发送 SIGHUP。仅 L3 线路或路由变化不触发重载。outbounds.json 还支持 route_rules 数组，按顺序追加在系统规则之后。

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
- 私有域名和本地域名优先使用系统规则。VPN 目的 IP 经容器内核选路。
- 修改 `outbounds.json` 后执行 `sudo net-box reload` 立即生效（`netboxd` 自身也会在下次 reconcile 时读取）。
- 注意：若 `final` 指向的代理服务器地址是公网 IP，sing-box 从容器内连接该服务器走的是容器本地 `OUTPUT` → `eth0` → 宿主 NAT，不会再次进入透明代理，不会形成回环。

---

## 6. 多虚拟组网配置指南

### 6.1 多 VPN 选路

同一目的网段的多个出口必须指向同一网络。使用 `routing.priorities` 为网段设置固定顺序，使用 `routing.probes` 指定探测地址。没有网关的隧道建议显式配置 TCP 探测。详见[主备示例](docs/ARCHITECTURE.md)。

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
- 默认使用 `--accept-dns=false` 和 `--netfilter-mode=off`。不支持 Exit Node。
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
- AllowedIPs 中的普通 IPv4 目的网段交给 L3 协调器，忽略全网和超宽通告，不覆盖主路由表。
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
curl -s -H "X-Net-Box: 1" -X POST "$BASE/api/v1/forwards" \
  -H 'Content-Type: application/json' \
  -d '{"protocol":"tcp","listen_port":2222,"host_port":22}'

# 删除动态映射
curl -s -H "X-Net-Box: 1" -X DELETE "$BASE/api/v1/forwards?protocol=tcp&listen_port=2222"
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
| `sudo net-box on [--no-container-start]` | 恢复互联网代理，默认启动容器 |
| `sudo net-box off` | 暂停互联网代理，保留 VPN、反向转发和保护规则 |
| `sudo net-box vpn wireguard off` | 暂停单条线路，使用 on 恢复 |
| `sudo net-box stop` | 停止容器，与 off --stop-container 等效 |
| `sudo net-box status` | 查看请求模式、实际健康状态、路由资源及各网段出口 |
| `sudo net-box reload` | 重新协调，配置变化时重载 |
| `net-box ui` | 打印管理控制台 URL（`http://<localAddress>:9090`）；若存在 `DISPLAY`/`WAYLAND_DISPLAY` 且安装了 `xdg-open`，自动在后台打开浏览器 |

> **重启持久性说明**：`/run/net-box/redirect-disabled` 位于 tmpfs（`/run`），因此执行 `net-box off` 后**重启宿主机**会清除该标志，并按 `autoStart` 恢复自动引流。若希望每次开机都保持关闭，可设置 `services.net-box.autoStart = false` 或 `services.net-box.enable = false`。

### 8.2 内嵌 Web 控制台

浏览器访问 `net-box ui` 输出的地址（默认 `http://10.233.1.2:9090`）。控制台为**单个 HTML 文件**通过 `go:embed` 内嵌进 `netboxd` 二进制，不引用任何外部 CDN、字体或 JS/CSS 框架，离线内网可直接打开，并自适应系统深色模式。

功能面板：

- **运行总览**：sing-box 运行状态与 PID、`proxyPort`、应用次数与 SIGHUP 热重载次数、最近应用是否成功、配置 SHA256 短哈希（点击复制完整哈希，兼容 HTTP 非安全上下文）、配置文件路径、`netboxd` 运行时长与 `dataDir`、直连网段与私有域名数量。若 `sing_box.last_error` 非空或上次应用失败，顶部显示醒目告警横幅。
- **手动操作**：“立即同步”按钮触发 `/api/v1/reconcile` 并弹出结果提示；“刷新状态”立即拉取；默认每 3 秒自动刷新（可勾选关闭，浏览器标签页隐藏时自动暂停轮询以节省资源）。API 暂时不可达时显示断线横幅并自动重连，保留上一次成功渲染的数据。
- **组网适配器状态卡片**：展示每个适配器的状态徽章（`运行中`、`启动中`、`降级/待认证`、`已停止`、`未启用`）、PID、接口名、CIDR 与详情（如 Tailscale 离线待认证原因、WireGuard 握手配置摘要等）。
- **反向端口映射管理**：表格展示协议、监听端口、宿主目标端口、来源（`声明式` / `API 动态`）、活跃连接、累计连接、运行状态与错误详情；动态映射可一键删除，声明式映射显示“NixOS 托管”保护标识；底部表单支持在线新增/更新 TCP/UDP 映射（同一动态监听端口重复提交会更新目标端口），并即时弹出后端返回的错误原因（保留端口、声明式端口冲突等，输入框内容自动保留）。
- **分流与 Netlink 接口**：展示当前生效的 `direct_cidrs`、私有域名列表、Netlink 汇总 CIDR，以及被探测到的组网接口表（接口名、ifindex、前缀、UP/DOWN、地址/网段、所属路由表）。

---

## 9. 验证与测试手册

以下命令均在**宿主机**上执行。假设默认 `localAddress = "10.233.1.2"`。

### 9.1 GitHub Actions 与本地验证

[net-box CI](https://github.com/TianTianHang/netbox/actions/workflows/test.yml) 在 PR、合并队列（`merge_group`）和推送到 `main` 时运行，也可以在 Actions 页面手动触发。七个任务并行执行，随后由 `net-box gate` 汇总。任一任务失败、取消或跳过，汇总检查均不会通过。仓库如需强制拦截合并，可在分支规则中将 `net-box gate` 设为必需检查。

| 任务 | 验证范围 |
| --- | --- |
| Workflow lint and Go coverage | actionlint、ShellCheck 错误检查、Go 单元测试和语句覆盖率，核对普通测试中跳过的用例 |
| Chromium console | 桌面与手机宽度下的控制台交互、API 写操作、断线保护与重连 |
| Flake checks × 2 | x86_64 和 aarch64 原生构建宿主及容器，执行 Go 竞态检测、真实 sing-box 配置校验、LKL 防火墙测试与模块断言 |
| Go vet and Linux network tests | 静态检查，在独立命名空间逐项执行 5 个特权测试，跳过或未匹配到测试也判失败 |
| NixOS container × 2 | x86_64 KVM 虚拟机分别启动 TProxy 和 TUN，实测双 WireGuard 主备、Proxy over VPN、DNS、访问控制、端口转发、停机恢复、连续断线与 NixOS 配置升级回滚 |

虚拟机内的对端、密钥、DNS 和 SOCKS5 服务均为临时测试设施。无需提供 VPN 凭据。在 Actions 中可下载 `go-coverage` 报告。浏览器或虚拟机测试失败时可查看 `browser-diagnostics` 或 `vm-*-log`。这些产物均保留 7 天。详见[集成测试说明](docs/ROADMAP.md#自动化集成测试)。

[net-box endurance](.github/workflows/soak.yml) 在每周日北京时间 03:17 定时触发，也可在 Actions 中手动运行。两种模式并行，各持续至少两小时，最后执行系统配置升级和回滚。PR 使用同一套虚拟机和故障场景，缩短稳定性阶段。详见[长测与回滚验收](docs/ROADMAP.md#长测与回滚验收)。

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

### 9.2 检查故障行为

按[验收清单](docs/ROADMAP.md)操作。记录主路由表、组网接口计数器和 sing-box reload_count。用实验网段验证单线故障、恢复后新旧连接、全线故障和人工暂停。检查本地冲突时只绕过直连部分。建议在隔离虚拟机里测试整个容器停止时的 DNS 保护。

### 9.3 Web UI / API 冒烟测试

```bash
BASE=http://10.233.1.2:9090

curl -fsS "$BASE/" | grep -q "net-box 控制台" && echo "OK: Web UI HTML 内嵌正常"
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/api/v1/status" | head -c 600; echo
curl -fsS -H "X-Net-Box: 1" -X POST "$BASE/api/v1/reconcile"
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

- 默认仅信任宿主机端的 veth 地址，HTTP Host 必须与监听地址匹配。写请求须带 `X-Net-Box: 1`。远程管理需要显式启用 remoteManagement、HTTPS、源网络白名单及密码文件。参见[访问控制示例](docs/ARCHITECTURE.md)。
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

# 5. 暂停普通互联网代理，继续保护 VPN 目的地
sudo net-box off
```

## 仓库结构

- `cmd/netboxd` 运行容器管理进程，`cmd/netbox-plane` 运行宿主协调器及故障 DNS 过滤器。
- `internal/plane` 管理选路、内核资源与连接标记，`internal/netwatch` 监听接口变化，`internal/vpn` 管理适配器。
- `internal/singbox` 渲染并校验代理配置，`internal/dnsguard` 保护故障期间的宿主 DNS。
- `internal/forward` 管理反向映射，`internal/web` 和 `web` 提供 API 与控制台。
- `modules` 和 `flake.nix` 提供 NixOS 模块、构建及检查。
