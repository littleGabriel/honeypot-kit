<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit

给已有站点挂一套蜜罐：假 sshd 钓爆破、HTTP 诱饵钓后台扫描、自动封禁，外加一个自带登录的黑底控制台。
不装 Docker、不占额外机器、不碰你现有 vhost。

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![Mint](https://img.shields.io/badge/Linux_Mint-87CF3E?style=flat-square&logo=linuxmint&logoColor=white) ![RPi](https://img.shields.io/badge/Raspberry_Pi_OS-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white) ![Deepin](https://img.shields.io/badge/Deepin-333333?style=flat-square&logo=deepin&logoColor=white)

![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![Rocky](https://img.shields.io/badge/Rocky_Linux-10B981?style=flat-square&logo=rockylinux&logoColor=white) ![Alma](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![Fedora](https://img.shields.io/badge/Fedora-51A2DA?style=flat-square&logo=fedora&logoColor=white) ![RHEL](https://img.shields.io/badge/RHEL-EE0000?style=flat-square&logo=redhat&logoColor=white) ![AliyunLinux](https://img.shields.io/badge/Alibaba_Cloud_Linux-FF6A00?style=flat-square&logo=alibabacloud&logoColor=white)

![openEuler](https://img.shields.io/badge/openEuler-555555?style=flat-square) ![Anolis](https://img.shields.io/badge/Anolis-555555?style=flat-square) ![Kylin](https://img.shields.io/badge/Kylin-555555?style=flat-square) ![UOS](https://img.shields.io/badge/UOS-555555?style=flat-square) ![TencentOS](https://img.shields.io/badge/TencentOS-555555?style=flat-square) ![EulerOS](https://img.shields.io/badge/EulerOS-555555?style=flat-square) ![Kali](https://img.shields.io/badge/Kali-555555?style=flat-square) ![Armbian](https://img.shields.io/badge/Armbian-555555?style=flat-square)

![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

当前版本 `1.0.32`  ·  **中文** · [English](README.en.md)

## 安装

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.32.tar.gz | tar xz && sudo bash honeypot-kit/install.sh
```

一句装完，全程交互：实例名、SSH 端口、控制台端口与路径、挂载位置。

**访问范围先说清楚，免得装完才发现打不开：**

- 挂到站点（默认，回车自动按 IP 挂）：控制台**外网可访问**，`http://IP/honeypot/` 或 `https://域名/honeypot/`
- 域名填 `-`：**只能本机**，面板只绑 `127.0.0.1:8092`；外网要看控制台得开隧道 `ssh -L 8092:127.0.0.1:8092 root@服务器`

装完打印控制台地址、账号、密码（只出现一次），并自检 18 项：服务、端口、banner、面板、登录、未登录拦截、入口经 nginx 可达、ipset/iptables。

## 界面

![控制台看板](docs/dashboard-dark.png)

看板里是演示数据。八个 KPI、全球来源地图（24H/7D/30D）、TOP 国家/城市、事件表（IP 属地标注，`▾` 可复制或查同 IP 域名），手机上表格转卡片。

## 升级 / 卸载

三条命令同一个入口，不用记实例名（装了多套会列出名字，加 `--name` 即可）。

卸载：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- uninstall --yes
```

卸载但保留日志和状态：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- uninstall --keep-data --yes
```

升级程序，配置和日志不动：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- upgrade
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

1. **控制台 404**：自检会说明原因，多半是检测到的 IP 不是你在用的 IP（机器经 NAT/代理出网），用 `--domain 你的公网IP` 重跑。
2. **控制台 502**：先看是面板还是你的代理返回的——`systemctl status honeypot-panel`、`/var/log/nginx/access.log` 有没有你这次请求。
3. **外网连不上 2222**：本地防火墙放行后仍不通，就是云安全组没开入方向。
4. **日志不增长**：看 `/var/log/honeypot*/sshpot.log` 权限与磁盘；清空请用控制台的「清空 SSH 日志」，它会顺带重启蜜罐。

## 交给 AI Agent

**安装**：

```
在这台服务器上装一下 honeypot-kit（蜜罐一键安装包，https://github.com/littleGabriel/honeypot-kit），端口和挂载位置都用默认值，装完自己验一遍，把控制台地址、账号和密码给我。
```

**升级**：

```
把这台服务器上的 honeypot-kit（https://github.com/littleGabriel/honeypot-kit）升到最新版，配置、日志和账号都别动，升完自己验一遍。
```

**卸载**：

```
把这台服务器上的 honeypot-kit（https://github.com/littleGabriel/honeypot-kit）卸掉，日志和封禁记录留着，卸完检查还有没有残留。
```

只要假 sshd、不要 HTTP 诱饵也不让它改 nginx，就在装的那句末尾补一句「别动我的 nginx」。装法、必验项、禁区、回滚都在 [`AGENTS.md`](AGENTS.md)。

## 版本

详细变更见 [Releases](https://github.com/littleGabriel/honeypot-kit/releases)。1.0.32 起安装只剩交互式一种，界面按系统 locale 中英双语。

## 许可

AGPL-3.0。改过之后以网络服务对外提供，需要公开你的修改版源码——介意就别用。
