# 增量升级与验收

以下版本号用于标记讨论阶段，尚未发布。建议在测试机保留上一代 NixOS 系统，先执行 `nixos-rebuild test`。回退可切回上一代并恢复匹配的配置和状态备份。不要手工清空共享路由表。

| 阶段 | 分支中的实现 | 上机验收要点 |
| --- | --- | --- |
| 0.4.2 | 默认仅宿主管理、可选 HTTPS、声明式优先 | 从 VPN 对端验证本地端口被拒绝，重启后检查冲突转发 |
| 0.4.3 | 宿主和 L3 自动分配资源，代理入口冲突检查 | 预占表和标记，确认冲突重分配及退出时原规则仍在 |
| 0.4.4 | 期望状态、运行状态、持久化暂停 | 分别模拟手动暂停和意外掉线 |
| 0.4.5 | 选择性阻断与 DNS 保护 | 分别关闭代理、停止容器并验证公共和私有查询 |
| 0.5.0–0.5.2 | 独立 L3 路径、受限自动接管、连接级主备 | 两条 VPN 到同一网段，主备切换、恢复、全断和本地冲突 |
| 0.5.3 | Proxy over VPN、有效配置比较、失败回滚 | 原生代理上游改走备用 VPN 时检查 reload_count 不增加 |
| 0.5.4 | CLI 分级操作、Web 单线路控制和状态展示 | 检查操作后期望状态和实际出口，容器启停保留在宿主 CLI |
| 0.6.0 | 集成与稳定性验收仍在进行 | 双模式 NixOS 实机、真实 VPN 长连接、重启与网络切换、长稳测试 |

## 可复现检查

```bash
SING_BOX_BIN="$(command -v sing-box)" go test -race ./...
go vet ./...
nix flake check
```

以下命令只在一次性 Linux 虚拟机或隔离网络命名空间内以 root 运行。会创建临时虚拟接口、策略路由和 nftables 规则，并在回环地址 127.0.0.29 的 53 端口运行模拟 DNS。需安装 iproute2、nftables 并支持 dummy、conntrack、NAT 和 mark。

```bash
NETBOX_TEST_NETLINK=1 go test -p 1 -count=1 -v ./internal/plane ./internal/netwatch ./internal/dnsguard ./internal/singbox
```

验证线路时，对比 GET /api/v1/plane 的候选线路和各接口的实际发送包数。使用同一个 UDP socket 检查备用连接在主线恢复后是否保留，再用新 socket 验证新连接是否回到主线。已建立的 TCP 连接跨故障迁移不作保证。

## 故障恢复回归

在一次性虚拟机中安装 `wireguard-go`、`wg` 和 iproute2，确保 `/dev/net/tun` 可用。以下测试只终止自己创建的进程。

```bash
NETBOX_TEST_WIREGUARD=1 go test -count=1 -v ./internal/vpn -run TestWireGuardUserspaceRecovery
```

| 验收项 | 应检查的行为 |
| --- | --- |
| T15、T40、T46 | 将 SOCKS 与私有 DNS 部署在双线路共享网段，服务端只允许相应隧道源地址。依次切换主线、备线、主线，检查每次新建的代理连接和同一 UDP 套接字查询不同私有域名时的源地址。确认 sing-box 未重载。暂停代理后再查私有域名，停止 L3 后检查 eth0 无私有 DNS 出站。 |
| T25 | 强制终止用户态进程，核对新 PID、UP 标志、地址、MTU、Peer 集合和独占网段可达性。运行期间分别删除地址、移除 Peer、关闭接口，检查每次自动修复。 |
| T52、T53 | 保留优先级 1805 的外部规则，分别移除表 805 路由和规则、仅移除规则。检查两种场景均补回 805 且不影响 1805。 |
| OBS-04 | 保留表和归属标记，清空 vpn_nat 链。检查下一轮恢复其内容，后续不重复重建。 |

## 自动化集成测试

### 工作流和覆盖率

在仓库根目录执行，使用 `flake.lock` 锁定的工具版本。

```bash
nix shell --inputs-from . nixpkgs#go nixpkgs#sing-box nixpkgs#jq \
  nixpkgs#actionlint nixpkgs#shellcheck -c bash tests/quality.sh
nix develop --no-update-lock-file .#browser -c bash tests/browser.sh
```

脚本会打印临时输出目录。可设置 `QUALITY_REPORT` 或 `BROWSER_REPORT` 指定绝对路径。Actions 的 `go-coverage` 包含逐行覆盖率 `coverage.html`、原始 profile、函数统计和测试事件。覆盖率只统计非特权 Go 测试，不包含独立命名空间、浏览器、NixOS 虚拟机或竞态检测任务。当前用于观察覆盖情况，不设置最低百分比。

`tests/kernel-cases.txt` 按 C 语言环境排序，每行写内部包名和测试名。普通 Go 测试报告的跳过清单必须与它完全相同。Linux 任务逐条执行并要求每条都有明确的 PASS 记录。添加需特权的测试时同步更新该清单，普通测试不应依赖跳过来适配运行环境。

### 浏览器回归

`TestConsoleBrowser` 用本机临时端口启动项目 HTTP 服务，Chromium 在 1440×900 和 390×844 两个视口加载内嵌页面。用例覆盖导航和页面宽度、配色与刷新偏好、线路暂停和恢复、主备与阻断筛选、端口映射增删改、保留端口报错、手动同步、状态请求中断时禁写及重连。测试使用真实的 Go 请求校验、序列化和端口映射管理器，模拟 VPN、路由、接口与 sing-box 状态。浏览器内的线路显示不代表真实流量已切换。

测试在临时目录保存映射状态，运行期间会短暂监听临时端口，建议在隔离的 Linux 测试机执行。失败时检查 `browser-diagnostics` 中的日志和可用的截图、Playwright trace。

### 双模式虚拟机

在支持 KVM 的 x86_64 Linux 上，运行以下命令即可独立复现两个虚拟机任务。使用仓库的 `flake.lock`，构建用户必须能访问 `/dev/kvm`。

```bash
nix build --no-update-lock-file --no-link -L .#vm-tproxy
nix build --no-update-lock-file --no-link -L .#vm-tun
```

`tests/vm.nix` 启动 NixOS，加载仓库的真实模块。`tests/integration.sh` 仅供该虚拟机内部使用。客体内的网络命名空间模拟公网和私有服务。两条 WireGuard 隧道通过 `vpn.extra` 托管，使用运行时生成的密钥。直连与两个隧道各有独立源地址，HTTP、SOCKS5 测试端点和私有 DNS 均返回实际观察到的地址。

- 先验证直连可达，再分别执行单线暂停、恢复和对端掉线，在主线、备线和恢复后的主线上核对真实请求，并检查 sing-box 的 PID 与重载次数。
- 让两条线路同时不可用，检查受保护流量超时且模拟公网入口计数为零。暂停代理后验证普通流量直连、公共解析从 FakeIP 切回真实 DNS、VPN 仍可达。停止容器后验证私有 DNS 被拒绝、公共 DNS 可用。
- 验证 Web UI、管理请求限制、声明式 TCP 与动态 UDP 反向映射，重启后验证动态映射和宿主默认路由、解析器配置。

在一次性 Linux 测试机上复现 Go 特权测试，需要 sudo 和内核 TUN、dummy、nftables 支持。

```bash
nix shell --inputs-from . nixpkgs#go nixpkgs#iproute2 nixpkgs#nftables \
  nixpkgs#wireguard-go nixpkgs#wireguard-tools -c bash tests/kernel.sh
```

自动化覆盖上述 IPv4 场景。真实 Tailscale、EasyTier 控制面、物理网络切换和长时间稳定性仍需单独验收。
