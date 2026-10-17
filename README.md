# nftables Forward Manager

交互式管理 Debian/Ubuntu VPS 上的 nftables 端口转发规则，支持交互菜单和命令行两种模式。

## 概览

| 脚本 | 场景 | SNAT 方式 | 独立 table |
|------|------|-----------|------------|
| `nft.sh` | 通用公网出口 | `masquerade` | `nft_mgr_nat` |
| `nft-po0.sh` | 专线/内网固定源 IP | `snat to $RELAY_LAN_IP` | `nft_po0_nat` / `nft_po0_filter` |

> 每台机器只用其中一个脚本，不要混用。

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

# 专线模式
curl -fsSL https://raw.githubusercontent.com/Tiiwoo/nftables/main/nft-po0.sh -o nft-po0.sh
chmod +x nft-po0.sh
```

## 使用

### 交互式菜单

```bash
sudo ./nft.sh        # 通用模式
sudo ./nft-po0.sh    # 专线模式
```

### 命令行模式

**nft.sh：**

```bash
sudo ./nft.sh list                          # 列出规则
sudo ./nft.sh add 10086 172.81.1.1:33333    # 添加规则 (both tcp+udp)
sudo ./nft.sh add 10086 tcp 172.81.1.1      # 添加规则 (tcp only, 远端端口=本机端口)
sudo ./nft.sh del 1                         # 删除规则 #1 (需确认)
sudo ./nft.sh del 1 -y                      # 删除规则 #1 (跳过确认)
sudo ./nft.sh apply                         # 重新应用规则
sudo ./nft.sh repair                        # 修复旧规则，并启用开机 / Docker 重启恢复
sudo ./nft.sh help                          # 显示帮助
```

### 升级已有 nft.sh 规则

将新版 `nft.sh` 放到服务器后，运行一次：

```bash
sudo bash ./nft.sh repair
```

无需删除或重新添加原有转发。`repair` 会：

1. 读取配置里的旧版 `# RULE` 记录（四字段和带来源 IP 的五字段均支持），并兼容最早版本生成的 `table ip nat` 配置。没有记录时，尝试识别 `nft_mgr_nat` 中旧版单独 TCP/UDP 或合并协议的 DNAT 规则及对应 masquerade；配置缺失时可从运行中的同名表恢复。
2. 备份原配置为 `${NFT_CONF}.bak.XXXXXX`，再保存为带完整管理记录的配置。不支持的裸表语法、冲突记录或包含其他防火墙表的文件会报错并停止，避免覆盖未知配置。
3. 持久化 IPv4 forwarding，重新应用 NAT，并在 Docker 的 `DOCKER-USER` 中挂接脚本自己的 `nft_mgr_forward` 链。仅允许对应 DNAT 映射及回包，保留来源 IP 限制；不改 Docker 的默认 `DROP` 策略，也不删除其他用户规则。
4. 安装固定路径的脚本副本 `/usr/local/libexec/nft-forward`、`nft-forward.service`，以及 Docker drop-in `docker.service.d/50-nft-forward.conf`。安装时不重启 Docker 或 nftables。

开机时，恢复服务在 Docker 前恢复 NAT。Docker 每次启动成功后，`ExecStartPost` 重建放行链；该钩子只更新过滤规则，不重建 NAT。两者都从同一份保存配置读取，后续 `add` / `del` / `apply` 无需再安装钩子。恢复命令不询问输入，并通过锁避免与手工修改并发；等待交互确认时不占用锁，确认后重新读取当前规则。重复运行不会叠加跳转规则。钩子出错会记入 Docker 日志，不会阻止 Docker 自身启动。

最早版本的 `nat` 表只有在配置和运行中的整表都能确认为该版本生成的规则时才会迁移。若旧表已混入 Docker 或其他规则，会停止并保留原状，避免删除其他组件的配置。

新装机器在添加规则后也需运行一次 `repair`（或交互菜单选 `5`）。以后更新脚本时，再运行 `repair` 即可更新固定路径副本和服务。

如果 `/etc/nftables.conf` 还包含其他防火墙配置，可以用独立文件接管运行中的旧规则：

```bash
sudo env NFT_CONF=/etc/nft-forward.conf bash ./nft.sh repair
# 此后手工管理时也使用同一 NFT_CONF：
sudo env NFT_CONF=/etc/nft-forward.conf bash ./nft.sh list
```

仅导入脚本自己的 `nft_mgr_nat`，不会导入或修改 PO0、Docker 的 NAT 表。此机制针对系统级 `docker.service` 的 **iptables-nft 后端**；不适用于 rootless Docker、iptables-legacy 或 Docker 的原生 nftables 后端。

验证和排错：

```bash
systemctl is-enabled nft-forward.service
systemctl cat nft-forward.service docker.service
nft list chain ip filter DOCKER-USER
nft list chain ip filter nft_mgr_forward
journalctl -u nft-forward.service -u docker.service -b --no-pager
```

请使用 `nft.sh apply` 或 `systemctl reload nft-forward.service` 重载转发，避免手工导出整个 ruleset 覆盖配置或通过 nftables 服务清空其他组件的规则。若以前手工添加过临时放行规则，`repair` 会保留它们，需要自行核对后删除。

**nft-po0.sh 额外支持：**

```bash
sudo ./nft-po0.sh set-ip 10.100.1.1        # 设置 RELAY_LAN_IP
sudo ./nft-po0.sh set-mss 1400             # 设置 TCP MSS (0=关闭)
```

### 快速添加格式

添加规则时（交互式或命令行）支持一行输入：

```
PORT [PROTO] IP[:RPORT]
```

| 输入 | 效果 |
|------|------|
| `10086 172.81.1.1:33333` | both tcp+udp, 远端端口 33333 |
| `10086 tcp 172.81.1.1:33333` | 仅 tcp |
| `10086 172.81.1.1` | both tcp+udp, 远端端口 = 本机端口 10086 |

交互式菜单中选择"Add"后，可直接输入快速格式，也可回车进入逐步引导。

## 两个脚本的区别

### nft.sh（通用）

- DNAT 将本机端口流量转发到远端
- SNAT 使用 `masquerade`（自动取出口 IP）
- 适合普通公网 VPS

### nft-po0.sh（专线）

- DNAT 同上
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
| `NFT_CONF` | `/etc/nftables.conf` | nftables 配置文件路径 |
| `SYSCTL_FILE` | `/etc/sysctl.d/99-nft-*.conf` | IPv4 forwarding 持久化文件 |
| `NFTMGR_TEST_MODE` | `0` | 测试模式，不实际执行 nft / systemctl |
| `NFTMGR_SKIP_ROOT_CHECK` | `0` | 跳过 root 权限检查 |
| `NFTMGR_SKIP_PORT_CHECK` | `0` | 跳过端口占用检查 |
| `NFTMGR_INSTALL_PATH` | `/usr/local/libexec/nft-forward` | `nft.sh` 自动恢复用的固定脚本路径 |
| `NFTMGR_SYSTEMD_DIR` | `/etc/systemd/system` | `nft.sh` 恢复服务及 Docker drop-in 目录 |
| `NFTMGR_LOCK_FILE` | `/run/nft-forward.lock` | `nft.sh` 写操作和恢复命令共用的锁 |
| `DEFAULT_MSS` | `1452`（仅 nft-po0.sh） | TCP MSS 默认值 |

## 测试模式

不下发 nft 规则、不动 systemctl，用于安全地演练脚本逻辑：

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

- 两个脚本默认都写入 `/etc/nftables.conf`，同一台机器只用一个
- 生产环境建议先备份：`sudo cp /etc/nftables.conf /etc/nftables.conf.bak.$(date +%F-%H%M%S)`
- 需要 bash 4.0+（关联数组支持）
- 需要 `ss`（iproute2）用于端口占用检测
- `nft.sh` 自动恢复需要 systemd、`flock`（util-linux）和 `sysctl`（procps），路径配置须为绝对路径

## 集成测试

测试会清空测试容器中的防火墙规则，只能在一次性的特权容器中运行，不要直接在生产 VPS 上执行。使用真实 nftables、网络命名空间和 systemd；Docker 服务由重建真实 iptables-nft 过滤链的测试服务模拟，不运行嵌套 Docker 守护进程。

```bash
docker build -f tests/Dockerfile -t nft-forward-test .
docker run -d --name nft-forward-test --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock -v "$PWD:/work:ro" -w /work nft-forward-test
docker exec nft-forward-test shellcheck nft.sh
docker exec nft-forward-test python3 tests/test_nft.py -v
docker exec nft-forward-test python3 tests/test_nft.py --prepare-reboot
docker restart nft-forward-test
docker exec nft-forward-test python3 tests/test_nft.py --verify-reboot
docker rm -f nft-forward-test
```
