# nftables Forward Manager

交互式管理 Debian/Ubuntu VPS 上的 nftables 端口转发规则，支持交互菜单和命令行两种模式。

## 概览

| 脚本 | 场景 | SNAT 方式 | 独立 table |
|------|------|-----------|------------|
| `nft.sh` | 公网 VPS、已有默认出口的 IEPL | `masquerade` | `nft_mgr_nat` |
| `nft-po0.sh` | 需要指定内网源 IP 的专线 | `snat to $RELAY_LAN_IP` | `nft_po0_nat` / `nft_po0_filter` |

> 每台机器只用其中一个脚本，不要混用。

例如，上海入口机转发到东京 VPS 的流量已经默认走东京出口，就用 `nft.sh`。脚本按系统路由选择出接口，不改路由。若运营商在东京再做一次 NAT，VPS 看到的是运营商的出口地址。

## 功能

- 交互式菜单 + 命令行子命令双模式
- 快速添加规则：`PORT [PROTO] IP[:RPORT]`，一行完成
- 添加前自动检测本机端口占用（`ss`）
- 添加 / 删除操作前确认（CLI 可 `-y` 跳过）
- 自动检测并安装 nftables
- 修改后自动语法校验并生效
- Docker-safe：不使用 `flush ruleset`，保留 Docker 的 `FORWARD` 默认策略
- `nft.sh repair` 兼容旧规则，安装开机恢复服务和 Docker 启动恢复钩子

## 安装

```bash
# 通用模式
curl -fsSL https://raw.githubusercontent.com/Tiiwoo/nftables/main/nft.sh -o nft.sh
chmod +x nft.sh

# 指定内网源 IP
curl -fsSL https://raw.githubusercontent.com/Tiiwoo/nftables/main/nft-po0.sh -o nft-po0.sh
chmod +x nft-po0.sh
```

## 使用

### 交互式菜单

```bash
sudo ./nft.sh        # 通用模式
sudo ./nft-po0.sh    # 指定内网源 IP
```

### 命令行模式

**nft.sh：**

```bash
sudo ./nft.sh list                          # 列出规则
sudo ./nft.sh add 10086 172.81.1.1:33333    # 添加规则 (both tcp+udp)
sudo ./nft.sh add 10086 tcp 172.81.1.1      # 添加规则 (tcp only, 远端端口=本机端口)
sudo ./nft.sh add 29595 192.0.2.2:19595 198.51.100.8  # 只允许该来源 IP
sudo ./nft.sh del 1                         # 删除规则 #1 (需确认)
sudo ./nft.sh del 1 -y                      # 删除规则 #1 (跳过确认)
sudo ./nft.sh set-mss 1400                  # 可选：限制 TCP MSS，取值 536 到 9000
sudo ./nft.sh set-mss 0                     # 关闭 MSS 限制（默认）
sudo ./nft.sh apply                         # 重新应用规则
sudo ./nft.sh repair                        # 修复旧规则，并启用开机 / Docker 重启恢复
sudo ./nft.sh help                          # 显示帮助
```

新装机器先 `add`，再运行一次 `repair`（菜单选 `5`）启用开机恢复。`add` 成功后若发现 `nft-forward.service` 未启用，只会提示运行 `repair`，不会自行安装服务。

`nft.sh` 默认写入 `/etc/nft-forward.conf`，保留 Debian 自带的 `/etc/nftables.conf`。没有独立文件时，脚本会沿用能识别的旧版 `nft.sh` 配置。显式指定 `NFT_CONF` 时始终用指定路径。

线路正常时保持 MSS 限制关闭。若确认路径 MTU 偏小，可用 `set-mss` 或在菜单中选 `7`。脚本只调低转发连接中 SYN 和 SYN-ACK 上过大的 MSS，不影响 UDP。`list` 会显示当前设置。

### 升级已有 nft.sh 规则

将新版 `nft.sh` 放到服务器后，运行一次以下命令。旧连接没有新版的连接跟踪标签，依赖脚本放行的客户端可能需要重连。

```bash
sudo bash ./nft.sh repair
```

无需删除或重新添加原有转发。`repair` 会：

1. 读取配置里的旧版 `# RULE` 记录（四字段和带来源 IP 的五字段均支持），并兼容最早版本生成的 `table ip nat` 配置。没有记录时，尝试识别 `nft_mgr_nat` 中旧版单独 TCP/UDP 或合并协议的 DNAT 规则及对应 masquerade；配置缺失时可从运行中的同名表恢复。
2. 备份原配置为 `${NFT_CONF}.bak.XXXXXX`，再保存为带完整管理记录的配置。不支持的裸表语法、冲突记录或包含其他防火墙表的文件会报错并停止，避免覆盖未知配置。
3. 持久化 IPv4 转发，重新应用 NAT，按需挂接 `nft_mgr_forward` 链。只放行脚本管理的连接和回包，不改防火墙默认策略。
4. 安装固定路径的脚本副本 `/usr/local/libexec/nft-forward`、`nft-forward.service`，以及 Docker drop-in `docker.service.d/50-nft-forward.conf`。安装时不重启 Docker 或 nftables。

开机时，恢复服务在 Docker 前恢复 NAT。Docker 每次启动成功后，`ExecStartPost` 重建放行链；该钩子只更新过滤规则，不重建 NAT。两者都从同一份保存配置读取，后续 `add` / `del` / `apply` 无需再安装钩子。恢复命令不询问输入，并通过锁避免与手工修改并发；等待交互确认时不占用锁，确认后重新读取当前规则。重复运行不会叠加跳转规则。钩子出错会记入 Docker 日志，不会阻止 Docker 自身启动。

最早版本的 `nat` 表只有在配置和运行中的整表都能确认为该版本生成的规则时才会迁移。若旧表已混入 Docker 或其他规则，会停止并保留原状，避免删除其他组件的配置。

如果旧版 `nft_mgr_nat` 和其他防火墙表混在 `/etc/nftables.conf` 中，先确认旧规则正在运行，且独立文件尚不存在，再从内核导入：

```bash
sudo env NFT_CONF=/etc/nft-forward.conf bash ./nft.sh repair
sudo bash ./nft.sh list
```

这只导入 `nft_mgr_nat`，不会改动混合配置文件。请核对原文件，避免以后重载系统防火墙时再次加载旧映射。

### FORWARD 放行范围

- Docker 使用系统级 `docker.service` 和 **iptables-nft 后端**时，脚本在 `DOCKER-USER` 的用户规则之后挂接放行链。如果末尾有无条件 `RETURN`，跳转放在它之前。已有的 `DROP` 优先。Docker 恢复钩子不支持 rootless、iptables-legacy 或 Docker 原生 nftables 后端。
- 对于 `ip filter` 和 `inet filter` 表中默认策略为 `DROP` 的 `FORWARD` 或 `forward` 基链，脚本把跳转加在链末尾，保留显式拒绝规则。若已有 `DOCKER-USER`，脚本不会再给 `ip filter FORWARD` 加第二个跳转。
- 其他表或链的 `forward` 默认策略若为 `DROP`，脚本会提示链名，留给管理员处理。规则加载成功不代表这些链允许流量通过。

验证和排错：

```bash
systemctl is-enabled nft-forward.service
systemctl cat nft-forward.service docker.service
nft list table ip nft_mgr_nat
nft list chains
# 使用 Docker 时：
nft list chain ip filter DOCKER-USER
nft list chain ip filter nft_mgr_forward
journalctl -u nft-forward.service -u docker.service -b --no-pager
```

请使用 `nft.sh apply` 或 `systemctl reload nft-forward.service` 重载转发，避免手工导出整个 ruleset 覆盖配置或通过 nftables 服务清空其他组件的规则。若以前手工添加过临时放行规则，`repair` 会保留它们，需要自行核对后删除。

**nft-po0.sh 的设置命令：**

```bash
sudo ./nft-po0.sh set-ip 10.100.1.1        # 设置 RELAY_LAN_IP
sudo ./nft-po0.sh set-mss 1400             # 设置 TCP MSS (0=关闭)
```

如果 `/etc/nftables.conf` 已有系统防火墙规则，请保留原文件，每次都指定同一个独立配置文件，例如 `sudo env NFT_CONF=/etc/nft-po0.conf ./nft-po0.sh set-ip 10.100.1.1`。系统的 `nftables.service` 默认不读这个路径，需另行配置开机加载。

`nft-po0.sh` 一次提交 `nft_po0_nat` 和 `nft_po0_filter` 两张表，成功后才替换配置文件。它兼容旧版独立表中分开的 TCP/UDP 规则。最早使用共享 `ip nat`、`ip filter` 和 `flush ruleset` 的配置需先手工核对、迁移，脚本不会覆盖。

### 快速添加格式

添加规则时（交互式或命令行）支持一行输入。末尾的 `SOURCE_IP` 仅适用于 `nft.sh`，不填则允许任意来源：

```
PORT [PROTO] IP[:RPORT] [SOURCE_IP]
```

| 输入 | 效果 |
|------|------|
| `10086 172.81.1.1:33333` | both tcp+udp, 远端端口 33333 |
| `10086 tcp 172.81.1.1:33333` | 仅 tcp |
| `10086 172.81.1.1` | both tcp+udp, 远端端口 = 本机端口 10086 |

交互式菜单中选择"Add"后，可直接输入快速格式，也可回车进入逐步引导。

## 两个脚本的区别

### nft.sh（通用）

- DNAT 只匹配发往本机 IPv4 地址的指定端口。仅经过本机、目的地址为其他机器的同端口流量保持原样。
- `masquerade` 自动使用出接口地址。脚本用连接跟踪标签 `ct label 127` 和原始、应答方向的地址及端口识别自己的映射，保留其他标签和路由标记。请为脚本保留标签位 127。

### nft-po0.sh（固定源 IP）

- DNAT 按端口匹配
- SNAT 使用固定 `snat to $RELAY_LAN_IP`（专线内网 IP）
- 启动时如果已有 `RELAY_LAN_IP` 配置，直接加载并跳过询问
- 支持 TCP MSS 钳制（默认 1452，`0` 关闭），防止 MTU 不匹配导致断流
- 适合 PO0 / 专线中转场景

## 生成的 nft 规则示例

以 `nft-po0.sh` 为例，添加两条 both 规则后生成的配置：

```nft
define RELAY_LAN_IP = 10.100.1.1
define TCP_MSS = 1452

table ip nft_po0_nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        meta l4proto { tcp, udp } th dport 10086 dnat to 172.81.1.1:33333
        meta l4proto { tcp, udp } th dport 20086 dnat to 82.40.2.2:44444
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr 172.81.1.1 meta l4proto { tcp, udp } th dport 33333 snat to $RELAY_LAN_IP
        ip daddr 82.40.2.2 meta l4proto { tcp, udp } th dport 44444 snat to $RELAY_LAN_IP
    }
}

table ip nft_po0_filter {
    chain forward {
        type filter hook forward priority 0; policy accept;
        ip daddr { 172.81.1.1, 82.40.2.2 } tcp flags syn tcp option maxseg size set $TCP_MSS
    }
}
```

## 环境变量

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `NFT_CONF` | `nft.sh` 新装用 `/etc/nft-forward.conf`，`nft-po0.sh` 用 `/etc/nftables.conf` | 配置文件路径 |
| `SYSCTL_FILE` | `/etc/sysctl.d/99-nft-*.conf` | IPv4 forwarding 持久化文件 |
| `NFTMGR_TEST_MODE` | `0` | 测试模式，不实际执行 nft / systemctl |
| `NFTMGR_SKIP_ROOT_CHECK` | `0` | 跳过 root 权限检查 |
| `NFTMGR_SKIP_PORT_CHECK` | `0` | 跳过端口占用检查 |
| `NFTMGR_INSTALL_PATH` | `/usr/local/libexec/nft-forward` | `nft.sh` 自动恢复用的固定脚本路径 |
| `NFTMGR_SYSTEMD_DIR` | `/etc/systemd/system` | `nft.sh` 恢复服务及 Docker drop-in 目录 |
| `NFTMGR_LOCK_FILE` | `/run/nft-forward.lock` | `nft.sh` 写操作和恢复命令共用的锁 |
| `DEFAULT_MSS` | `1452`（仅 nft-po0.sh） | TCP MSS 默认值 |

## 测试模式

测试模式仍会写配置，请用 `NFT_CONF` 指定临时文件。`nft.sh` 不执行 `nft`、`sysctl` 或 `systemctl`，`restore` 和 `restore-docker` 只检查保存的记录。

```bash
# 通用
NFTMGR_TEST_MODE=1 NFTMGR_SKIP_ROOT_CHECK=1 NFT_CONF=/tmp/nft-test.conf ./nft.sh

# 专线
NFTMGR_TEST_MODE=1 NFTMGR_SKIP_ROOT_CHECK=1 NFT_CONF=/tmp/nft-po0-test.conf ./nft-po0.sh

# CLI 测试
NFTMGR_TEST_MODE=1 NFTMGR_SKIP_ROOT_CHECK=1 NFT_CONF=/tmp/nft-test.conf ./nft.sh add 10086 172.81.1.1:33333 -y
NFTMGR_TEST_MODE=1 NFTMGR_SKIP_ROOT_CHECK=1 NFT_CONF=/tmp/nft-test.conf ./nft.sh list
```

## 注意事项

- 升级前备份正在使用的配置文件。更新 `nft.sh` 后运行一次 `repair`，更新开机恢复用的脚本副本。
- 请用脚本增删转发，不要只修改生成文件里的 `# RULE`。两个脚本都会核对新版配置里的记录和实际规则，发现不一致时会停止。请先核对备份，再恢复一致的配置。
- 需要 bash 4.0+（关联数组支持）
- 需要 `ss`（iproute2）用于端口占用检测
- `nft.sh` 自动恢复需要 systemd、`flock`（util-linux）和 `sysctl`（procps），路径配置须为绝对路径

## 集成测试

测试会清空测试容器中的防火墙规则，只能在一次性的特权容器中运行，不要直接在生产 VPS 上执行。使用真实 nftables、网络命名空间和 systemd；Docker 服务由重建真实 iptables-nft 过滤链的测试服务模拟，不运行嵌套 Docker 守护进程。

```bash
docker build -f tests/Dockerfile -t nft-forward-test .
docker run -d --name nft-forward-test --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v "$PWD:/work:ro" -w /work nft-forward-test
docker exec nft-forward-test shellcheck nft.sh nft-po0.sh
docker exec nft-forward-test python3 tests/test_nft.py -v
docker exec nft-forward-test python3 tests/test_nft.py --prepare-reboot
docker restart nft-forward-test
docker exec nft-forward-test python3 tests/test_nft.py --verify-reboot
docker rm -f nft-forward-test
```
