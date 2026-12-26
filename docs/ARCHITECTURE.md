# net-box 的 IPv4 流量路径

本分支保留 NixOS 和 systemd-nspawn。宿主机只负责引流、故障保护和容器监测。VPN 进程、线路选择、代理配置和管理接口运行在容器内。IPv6 继续使用系统原有路径，**不受下列保护**。

## 选路顺序

1. 宿主机排除回环、veth 互联地址和广播。若启用 DNS 接管，先处理普通 TCP/UDP 53。
2. 宿主直连网段与 VPN 或保护范围重叠时，冲突部分走本地。看门狗在日志中报告冲突。判断依据是主路由表中 scope link 的 IPv4 路由。
3. 已接管的 VPN 网段在普通 RFC1918 绕过规则之前进入容器。仅接受已启用适配器的普通 IPv4 路由，忽略 /0 至 /7、IPv6、FakeIP 和保留地址。与 excludeCIDRs 重叠的整条通告会被忽略。多条线路必须通向同一个远端网络。
4. 容器先匹配最长前缀，再按该前缀的 priorities 排序；未列出的候选按名称排序后追加。健康的旧连接通过 conntrack mark 保留出口，新连接选第一条健康线路。所有线路都不可用时丢弃。线路中断后原连接能否继续取决于端点和 NAT，应用可能需要重连。
5. 其余流量按 protectedCIDRs、extraProxiedCIDRs、bypassCIDRs 和普通代理规则处理。protectedCIDRs 在代理路径不可用时阻断。健康时实际出口仍由 sing-box 配置决定，默认 final 为 direct。要求强制代理时须配置非直连出口和相应规则。

## 主备示例

以下配置假设 WireGuard 与 EasyTier 已启用并且都能到达 10.80.0.0/16。示例中的服务地址需换成该网段实际稳定的 TCP 服务。

```nix
services.net-box.routing = {
  priorities."10.80.0.0/16" = [ "wireguard" "easytier" ];
  probes = {
    "wireguard@10.80.0.0/16" = "10.80.0.10:443";
    "easytier@10.80.0.0/16" = "10.80.0.10:443";
  };
  protectedCIDRs = [ "203.0.113.0/24" ];
  excludeCIDRs = [ "192.168.77.0/24" ];
  localDomains = [ "home.arpa" ];
  localDNS = [ "192.168.1.1" ];
};
```

priorities 声明保护意图，不凭空创建可达性。WireGuard 使用 AllowedIPs，其他适配器使用接口路由或 staticCIDRs。探测按「VPN 名@网段」、VPN 名、自动发现的下一跳依次选择。自动探测 TCP 443 收到拒绝连接也算可达。没有网关且未配置探针时，线路状态仅代表本地配置就绪。WireGuard 会核对接口是否启用、地址、指定的 MTU 和 Peer 公钥集合。用户态进程重建后会完整下发配置。握手和对端可达性仍需独立验证。对点到点 VPN 建议配置探针。容器每 3 秒协调一次，宿主默认每 3 秒同步一次，切换时间还包括探测和 Netlink 更新时间。

## 故障与人工操作

| 条件 | 已接管 VPN 目的地 | 普通 IPv4 互联网 |
| --- | --- | --- |
| 正常 | 按优先级走隧道 | 由 sing-box 分流 |
| 单线路故障 | 选健康备用，无可用线路则阻断 | 继续分流 |
| net-box off 或代理失效 | 保留 VPN 选路 | 直连，显式保护及过期 FakeIP 除外 |
| net-box vpn NAME off | 释放该 VPN 独占的动态保护，保留其他线路和显式策略 | 维持原设置 |
| net-box stop、容器停止或控制状态不可读 | 保护最后一次确认的网段 | 普通地址可直连 |

新网段在首次被发现前无法自动保护。对首次启动即需保护的目的地应声明 protectedCIDRs。宿主在 /var/lib/net-box-host 下保存上次确认的网段和资源记录。容器在 dataDir/l3 保存学习记录和线路资源，在 dataDir/paused-vpns.json 保存人工暂停状态。全局代理暂停标志位于 /run，宿主重启后清除。

宿主与 VPN 线路分别在自己的网络命名空间中，从 1000 到 4999 自动选择空闲路由表、规则优先级和标记，检查掩码冲突。路由和规则带协议号 197。更新顺序为准备路径、原子提交 nftables 规则、清理已退出路径。未确认所有权的同名表会导致失败。容器原有 TProxy、TUN 入口仍用 804、805，紧随的黑洞规则使用 805、806。冲突时拒绝启动该入口。

## DNS 和代理上游

首次启动或持久化配置缺失、为空时，sing-box 使用 Nix 构建阶段由 `netboxd -render-bootstrap` 生成并检查的配置。启动和运行阶段采用相同的 DNS 规则，依次匹配 `routing.localDomains`、`privateDomains` 和已启用的 `vpn.extra` 私有域名，再处理普通查询和 FakeIP。启动配置不读取 `outbounds.json`。已有非空配置会保留，netboxd 启动后再应用当前设置、代理配置和动态发现的域名。需要从首次查询起保护的域名应在 Nix 中显式声明。

正常查询由 sing-box 处理。localDomains 匹配 localDNS，privateDomains 匹配 privateDNSServers。私有服务器必须通过 VPN 可达，容器在最终出口确定后阻止私有 DNS 通过 eth0 外发，即使动态 L3 表缺失也会拦截。私有后缀同时覆盖裸域和子域，例如 `.ts.net` 匹配 `ts.net` 和 `node.ts.net`，排除 `notts.net`。代理暂停但 DNS 可用时，宿主改用容器的真实解析入口。

容器 DNS 不可用时，宿主仅在启用 interceptDNS 且配置了本地或私有后缀时使用回环保护套接字。routing.guardPort 默认 19553，可修改。UDP 和 TCP 查询只转发单个标准 IN 问题，移除附加区，匹配受保护后缀时返回 REFUSED。宿主从专用系统用户 `net-box-guard` 读取 UID，不能通过 JSON 指定。套接字未激活、用户缺失或 UID 为 0 时，如果配置了受保护后缀且容器 DNS 不可用，宿主会阻断接管范围内的全部 TCP/UDP 53 请求，包括公共域名查询。加密 DNS、外部应用自建解析链及 IPv6 不在此范围。自定义私有后缀应在 Nix 中明确声明，确保容器离线时宿主仍然知道它们。

支持 Proxy over VPN。容器 OUTPUT 与从宿主进入的包共用相同的 VPN 选路。两种流量都按租约标记和实际 VPN 出口做源地址转换。私有 DNS 的 UDP 53 查询和应答使用所选租约对应的 conntrack zone，切换时可复用同一 UDP 套接字。其他业务连接继续按原策略保留健康出口。代理上游、健康检查、负载均衡和故障切换交给 sing-box。outbounds.json 支持原生 outbounds、final 和 route_rules，用户规则排在系统 DNS、私有域名规则后。不接管 Exit Node，也不支持 VPN over Proxy。仅线路、优先出口或探测结果变化时不重载 sing-box。配置检查失败保留旧文件，SIGHUP 发送失败尝试恢复原文件。信号送达仍需结合服务日志检查实际运行状态。

## 管理权限

本地 HTTP 默认仅允许宿主 veth 地址访问容器地址，依赖宿主用户可信。远程管理使用独立 HTTPS 监听，默认关闭。以下文件必须在容器中可读，密码文件只含密码，至少 16 字节，用户名为 admin。

```nix
services.net-box.remoteManagement = {
  enable = true;
  port = 9443;
  allowed = [ "10.80.0.50/32" ];
  passwordFile = "/var/lib/net-box/secrets/admin-password";
  certFile = "/var/lib/net-box/secrets/cert.pem";
  keyFile = "/var/lib/net-box/secrets/key.pem";
};
```

所有写请求需要请求头 `X-Net-Box: 1`。浏览器的 Origin 如存在须与目标匹配。NixOS 声明式转发始终优先，冲突的 API 记录保留在磁盘、暂停监听并记日志。移除声明后记录可恢复。
