<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit

给已有站点挂一套蜜罐：假 sshd 钓爆破、HTTP 诱饵钓后台扫描、自动封禁，外加一个自带登录的黑底控制台。
不装 Docker、不占额外机器、不碰你现有 vhost。

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![AlmaLinux](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT Panel](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

当前版本 `1.0.31`  ·  **中文** · [English](README.en.md)

## 安装

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash
```

一行装完，全默认值（SSH 蜜罐 2222、面板 127.0.0.1:8092、挂到当前站点的 `/honeypot/`）。自解压单文件，程序、页面、诱饵都在脚本里，不额外下载任何东西。

要逐项改端口/域名（会交互提问），用离线包，也是一句：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.31.tar.gz | tar xz && sudo bash honeypot-kit/install.sh
```

**访问范围先说清楚，免得装完才发现打不开：**

- 上面两条（不带 `--no-nginx`）：控制台经 nginx 挂到站点，**外网可访问** —— `http://IP/honeypot/` 或 `https://域名/honeypot/`。
- 加 `--no-nginx`（或问答里域名填 `-`）：**只能本机** —— 面板只绑 `127.0.0.1:8092`，外网要看控制台得开隧道 `ssh -L 8092:127.0.0.1:8092 root@服务器`，再开 `http://127.0.0.1:8092/`。
- SSH 蜜罐（默认 2222）两种装法都对外监听，它本来就等着陌生人来连。

装完打印控制台地址、账号、密码（只出现一次），并自检 18 项。

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--name <实例>` | `default` | 多套并存时的实例名；目录、服务、日志带 `-<实例>` 后缀 |
| `--ssh-port <端口>` | `2222` | 假 sshd 监听端口，真 sshd 不用动 |
| `--panel-port <端口>` | `8092` | 面板后端，只监听 `127.0.0.1` |
| `--panel-path <路径>` | `/honeypot` | 控制台对外路径 |
| `--domain <域名/IP/auto/->` | 交互时问 | 挂到哪个已有站点。域名按 `server_name` 匹配，IP 按 IP 挂，`auto` 自动探测公网 IP，`-` 等于不挂 HTTP |
| `--ip-port <端口>` | `80` | 裸 IP 请求落到哪个监听端口的站点 |
| `--vhost <文件>` | 自动匹配 | 直接指定要改的 nginx 配置文件 |
| `--nginx-main <文件>` | 自动探测 | 与系统默认不一致时不做 `nginx -t` / reload |
| `--admin-user` | `admin` | 控制台账号 |
| `--admin-pass` | 随机 | 留空随机，只打印一次，不落明文 |
| `--no-nginx` | — | 完全不碰 nginx（面板只有本机可达） |
| `--no-firewall` | — | 不装 ipset/iptables 自动封禁 |
| `--yes` / `-y` | — | 非交互全默认；管道执行必须带 |

`--domain auto` 仍然会改 nginx——它只是「没域名时按 IP 挂」，不是「不挂网站」。要完全不碰 nginx 用 `-` 或 `--no-nginx`。

## 界面

![控制台看板](docs/dashboard-dark.png)

看板里是演示数据。八个 KPI、全球来源地图（24H/7D/30D）、TOP 国家/城市、事件表（IP 属地标注，`▾` 可复制或查同 IP 域名），手机上表格转卡片。

## 挂到已有站点

按 `--domain` 在宝塔 `/www/server/panel/vhost/nginx` 或原生 nginx 的 `sites-enabled` / `conf.d` 里找 `server_name` 命中的 vhost，插两行 include：`http{}` 里的日志格式（带实例名，多套不撞名）+ 目标 `server{}` 里的诱饵 location 和 `/honeypot/` 反代。插入前备份 `*.hp-bak-*`，插完跑 `nginx -t`，不过自动回滚。

按 IP 挂有两个前提，脚本会当场检查：该端口收请求的必须是 nginx（前面是 envoy/负载均衡就改用 `--no-nginx` 自己反代），该端口要有 `default_server`（否则裸 IP 落到别的站点，用 `--vhost` 指定文件）。

完全不挂 HTTP 时，看控制台开隧道：`ssh -L 8092:127.0.0.1:8092 root@服务器`，再访问 `http://127.0.0.1:8092/`。

## 升级 / 卸载

三条命令都是同一个入口，不用记实例名（装了多套时会列出名字，加 `--name` 即可）：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- uninstall --yes                # 卸载
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- uninstall --keep-data --yes    # 卸载，保留日志与状态
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- upgrade                        # 升级程序，配置和日志不动
```

装好之后也可以直接跑本地脚本，效果一样：`sudo bash /opt/honeypot/uninstall.sh --yes`。
nginx 改动按 `#honeypot-kit` 标记精确摘除，只删自己写的东西。

## 安全边界

- 假 sshd 不执行任何命令：没有 `subprocess/os.system/eval`，输出全是查表文本，唯一打开的文件是日志。
- systemd 沙箱：`NoNewPrivileges` / `PrivateTmp` / `ProtectSystem=full` / `MemoryLimit=256M`，崩溃 3 秒重启。
- 面板只监听 `127.0.0.1`，账号 PBKDF2 20 万次、会话 8 小时、5 分钟 8 次失败锁定。
- 日志含攻击者输入的明文密码，权限 `0600`，别放公网可读目录。
- 脚本不改你的防火墙、不碰云安全组；本地被挡时只打印放行命令。

## 常见问题

**控制台 404**：自检会说明原因，多半是检测到的 IP 不是你在用的 IP（机器经 NAT/代理出网），用 `--domain 你的公网IP` 重跑。
**控制台 502**：先看是面板还是你的代理返回的——`systemctl status honeypot-panel`、`/var/log/nginx/access.log` 有没有你这次请求。
**外网连不上 2222**：本地防火墙放行后仍不通，就是云安全组没开入方向。
**日志不增长**：看 `/var/log/honeypot*/sshpot.log` 权限与磁盘；清空请用控制台的「清空 SSH 日志」，它会顺带重启蜜罐。

## 交给 AI Agent

把下面整段复制给 Agent：

```
在这台服务器上装一下 honeypot-kit（蜜罐一键安装包，https://github.com/littleGabriel/honeypot-kit），装完自己验一遍，把控制台地址、账号和密码给我。
```

只装 SSH 蜜罐就在句尾加「别动 nginx」。装法、必验项、禁区、回滚都在 [`AGENTS.md`](AGENTS.md)。

## 版本

`1.0.31` 精简 README（长段落与历史修复表移出正文，留在 [Releases](https://github.com/littleGabriel/honeypot-kit/releases)）。装到不同机器上踩过的 nginx 兼容坑（宝塔换行写法、备份文件被 include、`client_body_buffer_size` 重复、多实例 log_format 撞名）已在 1.0.15–1.0.19 修完。

## 许可

AGPL-3.0。改过之后以网络服务对外提供，需要公开你的修改版源码——介意就别用。
