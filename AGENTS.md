# AGENTS.md

给能执行命令的 AI Agent 看的安装契约。人类说明看 [README.md](README.md)。

## 这是什么

Linux 服务器蜜罐一键安装包：假 sshd（记录爆破账号密码、卡住 shell 会话）+ HTTP 诱饵页 + 自动封禁（ipset/iptables）+ 独立网页控制台。装上之后不改变正常业务，只是把攻击流量记下来并封掉。

## 一条命令装

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.21.sh | sudo bash -s -- --yes --domain auto
```

`--domain auto` 会自己检测本机公网 IP 并挂到 nginx 的 default_server 上，控制台入口变成 `http://<IP>/honeypot/`。不想挂网站就把 `--domain auto` 换成 `--no-nginx`（只装 SSH 蜜罐 + 面板）。

常用参数（全量见 `... | sudo bash -s -- --help`）：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--name <实例>` | `default` | 多套并存时区分；目录/服务名会带 `-<实例>` 后缀 |
| `--ssh-port <端口>` | `2222` | SSH 蜜罐监听端口 |
| `--panel-port <端口>` | `8092` | 面板后端，只监听 `127.0.0.1` |
| `--panel-path <路径>` | `/honeypot` | 控制台对外路径 |
| `--domain <域名/IP/auto>` | 交互时问 | 挂到哪个站点；`auto` 自动检测公网 IP |
| `--admin-user` / `--admin-pass` | `admin` / 随机 | 密码不留明文，只在安装输出里打印一次 |
| `--no-nginx` | — | 不挂 HTTP 诱饵与控制台入口 |
| `--no-firewall` | — | 不装 ipset/iptables 自动封禁 |
| `--yes` | — | 非交互，全用默认值（管道执行必须带） |

## 装完必须自己验，别只看脚本退出码

默认实例下执行（有 `--name x` 时，配置文件名、日志/状态目录、服务名统一加 `-x` 后缀）：

```bash
grep -o '"version": *"[^"]*"' /etc/honeypot/default.json      # 期望 1.0.21
systemctl is-active honeypot-ssh honeypot-panel               # 两个都要 active
ss -lntp | grep -E ':(2222|8092)\b'                           # 端口在监听
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8092/            # 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8092/honeypot/   # 401（未登录必须拦住）
ls /var/log/honeypot/honey.log /var/log/honeypot/sshpot.log /var/lib/honeypot/hits.tsv   # 日志与状态已生成
```

挂了 nginx 时再加一条入口链路校验（面板本机 200 ≠ 公网入口通）：

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H "Host: <域名或IP>" http://127.0.0.1:80/honeypot/   # 200
```

任一项不符就把 `systemctl status honeypot-panel`、`tail -50 /var/log/honeypot/*.log` 一起报出来，不要自行猜测成功。

## 硬约束：这些不要动

- **不要改本机 firewalld / ufw / iptables 规则，也不要动云安全组。** 脚本只读检测、被挡时打印放行命令，实际放行由人决定——自动改容易和宝塔、云厂商既有规则打架。
- **不要碰生产实例的端口和 nginx vhost。** 试装一律 `--name <新名字>` + 不同的 `--ssh-port/--panel-port`，或加 `--no-nginx`。
- **不要为了"重来一次"删目录。** 用 `uninstall.sh` 卸载，再装。
- **不要替用户决定域名/站点。** `--domain` 拿不到明确值时，先问人，不要猜一个填进去。
- 控制台密码只在安装输出里出现一次，**必须原样转达**，不要写进任何日志文件或仓库。

## 回滚

```bash
sudo bash /opt/honeypot/uninstall.sh --name <实例> --yes        # 连配置、服务、nginx 片段、封禁表一起清
sudo bash /opt/honeypot/uninstall.sh --name <实例> --keep-data  # 保留日志与状态，只拆服务
```

## 完整性校验（可选但要较真）

```bash
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.21.tar.gz
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## 支持的发行版

脚本读 `/etc/os-release` 的 `ID` 判断包管理器：Debian 系用 `apt-get`（含 Ubuntu、Linux Mint、Raspberry Pi OS、Deepin、UOS、Kali、Armbian），RHEL 系用 `dnf`/`yum`（含 CentOS、Rocky、AlmaLinux、Fedora、RHEL、Alibaba Cloud Linux、openEuler、Anolis、Kylin、TencentOS、EulerOS）。认不出的发行版按 `apt-get`/`dnf`/`yum` 是否存在兜底。nginx 支持宝塔与原生两种布局，找不到 vhost 就用 `--no-nginx`。
