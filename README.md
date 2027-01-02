<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit — 网站蜜罐一键安装包

给任意站点装一套「看不见的蜜罐」：SSH 假服务钓爆破/弱口令、HTTP 诱饵钓后台扫描，自动封禁，
外加一个自带登录的独立控制台。

一条命令装完，不用先下载文件；Debian/Ubuntu 与 CentOS/RHEL 系、宝塔与原生 nginx 都能装。

当前版本 `1.0.25`。  **中文** · [English](README.en.md)

## 支持的环境

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![Linux Mint](https://img.shields.io/badge/Linux_Mint-87CF3E?style=flat-square&logo=linuxmint&logoColor=white) ![Raspberry Pi OS](https://img.shields.io/badge/Raspberry_Pi_OS-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white) ![Deepin](https://img.shields.io/badge/Deepin-333333?style=flat-square&logo=deepin&logoColor=white)

![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![Rocky Linux](https://img.shields.io/badge/Rocky_Linux-10B981?style=flat-square&logo=rockylinux&logoColor=white) ![AlmaLinux](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![Fedora](https://img.shields.io/badge/Fedora-51A2DA?style=flat-square&logo=fedora&logoColor=white) ![RHEL](https://img.shields.io/badge/RHEL-EE0000?style=flat-square&logo=redhat&logoColor=white) ![Alibaba Cloud Linux](https://img.shields.io/badge/Alibaba_Cloud_Linux-FF6A00?style=flat-square&logo=alibabacloud&logoColor=white)

![openEuler](https://img.shields.io/badge/openEuler-555555?style=flat-square) ![Anolis](https://img.shields.io/badge/Anolis-555555?style=flat-square) ![Kylin](https://img.shields.io/badge/Kylin-555555?style=flat-square) ![UOS](https://img.shields.io/badge/UOS-555555?style=flat-square) ![TencentOS](https://img.shields.io/badge/TencentOS-555555?style=flat-square) ![EulerOS](https://img.shields.io/badge/EulerOS-555555?style=flat-square) ![Kali](https://img.shields.io/badge/Kali-555555?style=flat-square) ![Armbian](https://img.shields.io/badge/Armbian-555555?style=flat-square)

![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT Panel](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

装的是同一套东西，不为发行版做分支：脚本先读 `/etc/os-release` 的 `ID`，认不出来就按 `apt-get` / `dnf` / `yum` 判断包管理器；Web 侧宝塔 nginx 与原生 nginx 都能自动找到 vhost，不想动 nginx 就加 `--no-nginx`。

## 界面预览

![控制台看板](docs/dashboard-dark.png)

![登录页](docs/login-dark.png)

看板里是演示数据，实际装好就是这套暗色终端风；手机上表格会转成卡片布局。

- 顶部八个 KPI：HTTP 命中、SSH 连接、弱口令尝试、Shell 会话、命令、下载、改密诱捕、封禁中
- 全球来源地图：点阵世界底图 + 命中城市按次数放大，`24H / 7D / 30D` 切换；下面是每小时命中柱状和 TOP 国家/城市
- 事件表按来源 IP 属地标注，IP 后面 `▾` 可复制、查同 IP 域名、翻 shodan

## 装什么

| 组件 | 说明 | 默认 |
|---|---|---|
| SSH 蜜罐 | 假 sshd（banner 伪装 OpenSSH），一律认证成功，记录账号密码/命令/下载 URL，并在登录后弹「密码过期」诱导攻击者自设新密码（交互登录会一路问到底；非交互只执行一条命令的客户端与真机一样被拒，退出码 1） | `0.0.0.0:2222` |
| HTTP 诱饵 | nginx 片段：`.env`、`wp-login.php`、`phpmyadmin`、备份文件等探测一律命中假登录页并记账 | 站点 80/443 内 |
| 自动封禁 | 同一 IP 7 天 3 次 → ipset 封 6 小时，iptables 独立跳转，白名单内网回环永不封 | 每 2 分钟 |
| 控制台 | 独立页面 + API，PBKDF2 账号登录，看事件/属地/行为/改密诱捕、全球来源地图，手动封解封、开关、清空 | `127.0.0.1:8092` |

## 依赖

- Linux + systemd（Debian/Ubuntu、CentOS/RHEL/Alma/Rocky 均可）
- Python 3.6+（面板只用标准库；SSH 蜜罐需要 `paramiko`，脚本会自动装）
- 可选：ipset + iptables（自动封禁）、nginx（HTTP 诱饵 + 控制台入口）

## 目录结构

```
install.sh          安装器（参数解析、依赖、systemd 单元、nginx 接入、自检）
uninstall.sh        卸载（按 #honeypot-kit 标记撤片段，只删自己写的东西）
upgrade.sh          换程序保留配置
bin/sshpot.py       假 sshd
bin/panel.py        控制台后端（标准库 HTTP 服务）
conf/guard.sh       封禁巡检（每 2 分钟，由 systemd timer 拉起）
conf/*.tpl          nginx 片段模板（http{} 与 server{} 两份）
lib/nginx_attach.py 解析 server{} 块并插入片段（宝塔/原生两种写法都认）
web/                控制台页面与诱饵页
AGENTS.md           给 AI Agent 的安装契约（怎么装、验什么、不许动什么、怎么回滚）
README.en.md        英文版说明
LICENSE             AGPL-3.0
```

## 安装

### 方式一：一条命令（推荐，不用下载任何文件）

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash
```

带参数装上站点（控制台走 `https://你的域名/honeypot/`）：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- \
  --domain www.example.com --ssh-port 2222 --panel-port 8092
```

这个 `.sh` 是**自解压单文件**：安装包（程序、页面、诱饵、模板）全部 base64 内嵌在里面，
执行时解到临时目录、装完即删，**不额外联网下载任何东西**，所以断网/CDN 抖动也不会装到一半。

> 管道执行时标准输入被脚本占用，交互问答会失效，等于全用默认值；
> 想逐项确认（改端口、填域名）就用方式二在本地跑。
> 校验完整性：脚本头部注释里有内嵌包的 sha256；发布目录里另有 `SHA256SUMS.txt`，
> `curl -fsSLO <安装包 url> && sha256sum -c SHA256SUMS.txt` 可按名核对。

### 方式二：离线包（可交互、可改参数）

```bash
# 带版本号的离线包（约 96 KB），先校验再解包
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.25.tar.gz
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar xzf honeypot-kit-1.0.25.tar.gz && cd honeypot-kit
sudo bash install.sh                       # 交互式，逐项问
# 或
sudo bash install.sh --yes --domain www.example.com --ssh-port 2222 --panel-port 8092
```

交互式会依次问：实例名 → SSH 端口 → 面板端口 → 控制台路径 → **挂到哪个站点域名** → 控制台账号。
域名那栏**直接回车**就行：默认值 `auto` 会自己检测本机公网 IP，
按「云厂商元数据（阿里/腾讯/169.254.169.254）→ 本机网卡上直绑的公网 IP → 公网回显服务 → 默认路由源地址」的顺序取值，
打印机检出的 IP、**来源**和**候选一览**（例如 `候选：网卡 10.0.0.8｜出口 203.0.113.7`，两者不一致说明机器出网走了别的机器），选错了肉眼就能看出来。
所有探测都加 `--noproxy` 绕开代理（机器上设了 `http_proxy` 时，回显服务会返回代理那台机的 IP，这是把 A 机检测成 B 机的典型原因）；
公网 IP 直绑网卡的机器直接取网卡地址，连回显服务都不用问。
然后按 IP 挂载、再问一句挂哪个监听端口的 `default_server`（一般 80），控制台入口变成 `http://IP/honeypot/`。
填 `-` 才是只装 SSH 蜜罐不挂 HTTP；填域名就按域名挂，填 IP 就按那个 IP 挂。
命令行等价写法：`--domain auto`。

装完会打印**控制台地址、账号、密码**（密码只打印一次），并做自检：
服务状态、端口监听、SSH banner、面板页面、登录与鉴权、未登录拦截、**控制台入口经 nginx 的反代链路**、ipset/iptables 规则。
入口那项会用 `Host: <域名/IP>` 去 `127.0.0.1:<ip-port>/honeypot/` 实测一次：面板本机 200 不代表公网入口通，
这一项不过就直接告诉你「公网入口会是 404」并给出原因（前面不是 nginx / 该端口没有 default_server / 该用 https）。
任何一项失败脚本会以非 0 退出并给出排查命令。

自检里还有一项**端口放行检查**：脚本会读本机 firewalld / ufw / iptables 的现状，判断 SSH 蜜罐端口有没有被本地防火墙挡住。
挡住时会直接打印对应放行命令（`firewall-cmd --permanent --add-port=2222/tcp && firewall-cmd --reload`、
`ufw allow 2222/tcp` 或 `iptables -I INPUT -p tcp --dport 2222 -j ACCEPT`）。
**脚本不会自己改防火墙，也不会碰云安全组**——那两块归你和云控制台管，改了反而可能和宝塔/云厂商既有规则打架。
本地防火墙放行后外网仍连不上，就是云安全组没放行 TCP 2222 的入方向。

### 方式三：交给 AI Agent，一句话部署

把下面这一句丢给能执行命令的客户端（Claude Code、Cursor、Codex、豆包都行），它自己装、自己验、把入口和密码交回来：

> 在这台服务器上装一下 honeypot-kit（蜜罐一键安装包，https://github.com/littleGabriel/honeypot-kit），装完自己验一遍，把控制台地址、账号和密码给我。

只想要 SSH 蜜罐、不碰 nginx，就在句尾加半句「别动 nginx」。

装法、装完必须验哪几项、哪些东西不许碰（生产端口、防火墙、云安全组）、失败怎么回滚，全写在仓库根的 [`AGENTS.md`](AGENTS.md) 里，Agent 读到就按它走，不用你在 prompt 里重复交代。

## 参数

`install.sh` 的全部参数（管道执行时用 `sudo bash -s -- <参数>` 传）：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--name <实例>` | `default` | 多套并存时的实例名；目录、服务、日志都带 `-<实例>` 后缀 |
| `--ssh-port <端口>` | `2222` | 假 sshd 监听端口，真 sshd 不用动 |
| `--panel-port <端口>` | `8092` | 面板后端端口，只监听 `127.0.0.1` |
| `--panel-path <路径>` | `/honeypot` | 控制台对外路径（nginx 反代到这个前缀） |
| `--domain <域名/IP/auto/->` | 交互时问 | 蜜罐挂到哪个已有站点。填域名按 `server_name` 匹配；填 IP 按 IP 挂；`auto` 自动探测公网 IP 按 IP 挂；填 `-` 等于不挂 HTTP |
| `--ip-port <端口>` | `80` | 裸 IP 请求落到哪个监听端口的站点（配合 IP 挂载用） |
| `--vhost <文件>` | 自动匹配 | 直接指定要改的 nginx 站点配置文件，跳过自动探测 |
| `--nginx-main <文件>` | 自动探测 | nginx 主配置位置；与你系统默认不一致时不做 `nginx -t` / reload |
| `--admin-user <账号>` | `admin` | 控制台账号 |
| `--admin-pass <密码>` | 随机生成 | 控制台密码；留空则随机，只打印一次，不落明文 |
| `--no-nginx` | — | 完全不碰 nginx：只装假 sshd + 面板（面板只有本机可达，需自己反代或隧道） |
| `--no-firewall` | — | 不装 ipset/iptables 自动封禁 |
| `--yes` / `-y` | — | 非交互，全部用默认值；管道执行必须带，否则卡在提问 |

一个容易踩的点：`--domain auto` 仍然会改 nginx——它只是「没有域名时按 IP 挂」，不是「不挂网站」。要完全不碰 nginx 就填 `-` 或用 `--no-nginx`。

## 挂到已有站点

`install.sh` 会在宝塔的 `/www/server/panel/vhost/nginx`、以及原生 nginx 的 `/etc/nginx/sites-enabled`、`/etc/nginx/conf.d`、`/etc/nginx/sites-available` 里找 `server_name` 命中 `--domain` 的 vhost（Debian/Ubuntu 的站点基本都在 `sites-enabled`，用软链引入，脚本会跟软链读），插入两行 include：

- `http{}` 顶部：日志格式 `honey_<实例名>`（多套并存时不会重名冲突）
- 目标 `server{}` 内：诱饵 location + `/honeypot/` 反代

插入前会备份（`*.hp-bak-<时间戳>`），插完跑 `nginx -t`，不通过自动回滚。
宝塔环境自动用 `/www/server/nginx/sbin/nginx`；原生 nginx 用其 conf-path。

`--domain` 也可以填**服务器 IP**（填 `auto` 让脚本自己检测，或直接写你访问用的那个 IP）：这时脚本不去匹配 `server_name`，而是挂到该监听端口上的 `default_server`（接 IP 访问的那个 server 块），控制台地址是 `http://IP/honeypot/`。IP 没有证书，所以只能走 HTTP；监听端口用 `--ip-port` 指定，默认 80。

按 IP 挂载有两个前提，脚本会当场检查并警告：

- **该端口上收请求的必须是 nginx**。如果 80 前面是 envoy / 负载均衡 / 别的反代，改 nginx 配置不会生效，`/honeypot/` 照样 404；这种情况用 `--no-nginx` 装再自己反代，或 `--ip-port` 指到 nginx 实际监听的端口。
- **该端口要有 `default_server`（或至少有一个 server 块兜底裸 IP 请求）**。没有的话裸 IP 会落到第一个 server 块，可能压根不是我们改的那个文件——用 `--vhost` 指定真正接收这些请求的配置文件，或者干脆用域名挂。

不给 `--domain` 或加 `--no-nginx`：只有 SSH 蜜罐 + `127.0.0.1:8092` 的面板后端，要看控制台就开 SSH 隧道 `ssh -L 8092:127.0.0.1:8092 root@服务器`，再访问 `http://127.0.0.1:8092/`。
控制台入口默认 `/honeypot/`，可用 `--panel-path` 改。

## 多套并存

```bash
sudo bash install.sh --name shop --ssh-port 2223 --panel-port 8093 --domain shop.example.com
```

实例名不同 → 目录、端口、ipset、iptables 链、systemd 单元、日志全部分开，互不影响。

## 升级 / 卸载

用**一条命令**装完的，管理脚本已经落在实例目录里，直接调它就行，不用再下载安装包：

```bash
sudo /opt/honeypot/uninstall.sh --yes                     # 默认实例
sudo /opt/honeypot-shop/uninstall.sh --name shop --yes     # 命名实例
sudo /opt/honeypot-shop/uninstall.sh --name shop --keep-data  # 保留日志与状态
```

也可以让安装器代跑（同样不用先下载）：

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- uninstall --name shop --yes
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- upgrade --name shop
```

用**离线包**装的，在包目录里跑：

```bash
sudo bash upgrade.sh --name shop          # 换程序，保留配置/账号/日志（自动备份）
sudo bash uninstall.sh --name shop        # 干净卸载：停服务、撤 nginx include、删规则与目录
sudo bash uninstall.sh --name shop --keep-data   # 保留日志与状态目录
```

卸载只删自己写的东西，nginx 改动按 `#honeypot-kit` 标记精确移除。

## 安全边界

- SSH 蜜罐**不执行任何命令**：`sshpot.py` 里没有 `subprocess/os.system/popen/eval`，所有输出都是查表返回的写死文本；唯一打开的文件是日志，唯一的 socket 是监听口。
- 蜜罐进程有 systemd 沙箱：`NoNewPrivileges` / `PrivateTmp` / `ProtectSystem=full` / `ProtectHome` / `MemoryLimit=256M`，崩溃 3 秒自动重启。
- 面板默认只监听 `127.0.0.1`，必须经 nginx 反代访问；账号 PBKDF2-HMAC-SHA256（20 万次），会话 8 小时滑动续期，5 分钟 8 次失败即锁。
- 日志含攻击者输入的**明文密码**，权限 `0600/0640`，别放到能公网读的目录。
- 自动封禁装了独立跳转链，卸载会精确摘除，不会影响你原有的 iptables 规则。

## 常见问题

**控制台 404**：自检里「控制台入口经 nginx 可达」那项会给出原因。最常见三种：① 自动检测到的 IP 不是你访问用的那个 IP（机器经 NAT 网关/代理出网，检测拿到的是出口地址）——用 `--domain 你的公网IP` 显式指定重跑；② 80 端口前面不是 nginx（envoy、云负载均衡等），改 nginx 没用；③ 该端口没有 `default_server`，裸 IP 请求落到别的站点——用域名挂或用 `--vhost` 指定。

**控制台 502**：先分清是谁返回的 502。① 面板进程在重启或端口对不上（改过 `--panel-port` 没重跑 install）：`systemctl status honeypot-panel`、`ss -lntp | grep 8092`；② 你自己网络里的代理返回的 502：到服务器上看 `/var/log/nginx/access.log`，如果没有你这次请求的记录，说明请求根本没到机器上，关掉代理或把该 IP 加进直连规则；③ 面板真的崩了：`journalctl -u honeypot-panel -n 50`。

**外网连不上 2222**：控制台自检那行「本地防火墙未放行」会给出具体命令；本地放行了还连不上，就是云安全组没放行入方向。

**蜜罐日志不增长**：`/var/log/honeypot*/sshpot.log` 权限或磁盘满；清空日志请用控制台的「清空 SSH 日志」，它会顺带重启蜜罐（蜜罐常驻持有旧 fd，直接截断会丢新日志）。

**想临时关掉封禁**：控制台「关闭自动封禁」，或 `touch /opt/honeypot/DISABLE`。

## 版本修复记录

装到不同机器上会遇到的几类坑，都在 1.0.15–1.0.20 之间补掉了：

| 版本 | 修的问题 |
|---|---|
| 1.0.15 | 站点只放在 `/etc/nginx/sites-enabled`（Ubuntu/Debian 常见）时报「找不到站点配置」；nginx 备份文件被 `include sites-enabled/*` 当成站点，报 `duplicate default server` |
| 1.0.16 | 宝塔写出的站点是 `server` 换行再 `{`，旧版只认 `server {` 同一行；同时一个文件里 80 跳转 + 443 SSL 两个 `server{}` 要一起挂 |
| 1.0.17 | 站点自己写了 `client_body_buffer_size` 时，片段再写一遍会让 `nginx -t` 报 `directive is duplicate` 并整体回滚 |
| 1.0.18 | `log_format honey` 固定名，同机装第二套就撞名；改为带实例名（`honey_default`、`honey_shop`） |
| 1.0.19 | 内部诱饵 `location = /hp-kit-decoy.html` 在同一站点叠第二套时报 `duplicate location`；路径改为带实例后缀 |
| 1.0.25 | README 补回完整的参数表（13 个参数 + 默认值），并写清 `--domain auto` 仍会改 nginx、要完全不挂网站用 `-` 或 `--no-nginx` |
| 1.0.24 | README 的「交给 AI Agent 一句话部署」压成真正一句话：只说装什么、验一遍、把入口和密码给回来，其余交给 `AGENTS.md` |
| 1.0.23 | 非交互登录（`ssh host '命令'`）也按「密码已过期」拒绝：先记下它想跑的命令，再回过期告警并以 1 退出；面板上这类事件标注「已提示过期必须改密」 |
| 1.0.22 | 仓库转为 AGPL-3.0 并补 `LICENSE`、英文版 README（`README.en.md`）、社交预览图；离线包带上许可证与英文说明 |
| 1.0.21 | 控制台加 logo（罐体+盾+锁的极简标记，内联进页面，不额外发请求），登录页与顶栏共用，favicon 也换掉 |
| 1.0.20 | 控制台整页改成黑底荧光绿终端风；新增全球来源地图（国家/城市/次数 + 24H·7D·30D + 每小时柱状）；属地解析补国家码与经纬度，ip-api 拉不到时自动退到 ipwho.is / ipinfo.io；修掉 `ThreadPoolExecutor` 漏导入导致属地长期只显示 `-` |

还没在真机验证过的组合：Debian 12 一类非 Ubuntu 的 Debian 系、CentOS 7（yum 与 Python 3.6 并存）、Apache / Caddy 在前面做反代、以及只有 IPv6 的站点。遇到问题按同一条思路查：先看自检里「站点配置目录」认没认对，再看 `nginx -t` 的具体报错。

## 许可

AGPL-3.0。改动后以网络服务形式对外提供，也需要公开你的修改版本源码——这条是 AGPL 与 GPL 的区别，介意就别用。
