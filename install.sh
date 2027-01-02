#!/usr/bin/env bash
# honeypot-kit 一键安装脚本
#   SSH 蜜罐（假 sshd，钓爆破/弱口令/改密） + HTTP 诱饵 + 自动封禁 + 独立控制台
#
# 支持：Debian/Ubuntu、CentOS/RHEL/Alma/Rocky 系；宝塔 或 原生 nginx
# 用法：sudo bash install.sh                # 交互式
#       sudo bash install.sh --yes --domain www.example.com --ssh-port 2222 --panel-port 8092
# 卸载：sudo bash uninstall.sh
set -uo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VER="$(cat "$KIT_DIR/VERSION" 2>/dev/null || echo 1.0.0)"

INST="default"
SSH_PORT=2222
PANEL_PORT=8092
PANEL_BIND=127.0.0.1
ADMIN_USER=admin
ADMIN_PASS=""
DOMAIN=""
IP_LISTEN_PORT="80"
IS_IP=0
PANEL_PATH="/honeypot"
NGINX_VHOST=""
NGINX_MAIN=""
WITH_NGINX=auto
WITH_FIREWALL=yes
ASSUME_YES=0

# ---------- 输出 ----------
if [ -t 1 ]; then
  C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_WARN=$'\033[33m'; C_DIM=$'\033[2m'; C_END=$'\033[0m'
else
  C_OK=''; C_BAD=''; C_WARN=''; C_DIM=''; C_END=''
fi
PASS_N=0; FAIL_N=0

# ---------- 语言：默认跟系统 locale，LANG=en_* 或 --lang en 输出英文 ----------
if [ -z "${HP_LANG:-}" ]; then
  _hp_loc="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
  case "$_hp_loc" in
    zh*|*_CN*|*_TW*|*_HK*|*_SG*) HP_LANG=zh ;;
    C|POSIX|C.*|"") HP_LANG=zh ;;
    *) HP_LANG=en ;;
  esac
fi
case "${HP_LANG:-zh}" in en|EN|en_*|EN_*) HP_LANG=en ;; *) HP_LANG=zh ;; esac
if [ "$HP_LANG" = "en" ]; then
  L_OK="ok"; L_BAD="FAIL"; L_WARN="warn"; L_ABORT="ABORT"
else
  L_OK="通过"; L_BAD="失败"; L_WARN="注意"; L_ABORT="中止"
fi
# LV 中文 English —— 英文环境下取第二个
LV() { if [ "$HP_LANG" = "en" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

say()  { printf '%s\n' "$*"; }
ok()   { printf '  %s[%s]%s %s\n' "$C_OK" "$L_OK" "$C_END" "$*"; PASS_N=$((PASS_N + 1)); }
bad()  { printf '  %s[%s]%s %s\n' "$C_BAD" "$L_BAD" "$C_END" "$*"; FAIL_N=$((FAIL_N + 1)); }
warn() { printf '  %s[%s]%s %s\n' "$C_WARN" "$L_WARN" "$C_END" "$*"; }
info() { printf '%s%s%s\n' "$C_DIM" "$*" "$C_END"; }
die()  { printf '%s[%s]%s %s\n' "$C_BAD" "$L_ABORT" "$C_END" "$*" >&2; exit 1; }
step() { printf '\n%s== %s ==%s\n' "$C_OK" "$*" "$C_END"; }

# ---------- 端口放行检查（只读；不改任何防火墙）----------
HP_FW_TOOL=""; HP_FW_STATE=""; HP_FW_HINT=""
hp_fw_report() {
  local port="$1" acc=0 acc_all=0 rej_port=0 rej_all=0 pol="ACCEPT" rules=""
  HP_FW_TOOL="none"; HP_FW_STATE="open"; HP_FW_HINT=""
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
    HP_FW_TOOL="firewalld"
    if firewall-cmd --query-port="${port}/tcp" >/dev/null 2>&1; then
      HP_FW_STATE="open"
    else
      HP_FW_STATE="blocked"
      HP_FW_HINT="firewall-cmd --permanent --add-port=${port}/tcp && firewall-cmd --reload"
    fi
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    HP_FW_TOOL="ufw"
    if ufw status 2>/dev/null | grep -Eq "^${port}(/tcp)?[[:space:]]+(ALLOW|LIMIT)"; then
      HP_FW_STATE="open"
    else
      HP_FW_STATE="blocked"
      HP_FW_HINT="ufw allow ${port}/tcp"
    fi
  elif command -v iptables >/dev/null 2>&1; then
    HP_FW_TOOL="iptables"
    rules=$(iptables -S INPUT 2>/dev/null)
    pol=$(printf '%s\n' "$rules" | sed -n 's/^-P INPUT //p' | head -1)
    acc=$(printf '%s\n' "$rules" | grep -E -- "--dport ${port}([[:space:]]|$)" | grep -c -- '-j ACCEPT')
    acc_all=$(printf '%s\n' "$rules" | grep -cE -- '^-A INPUT -j ACCEPT$')
    rej_port=$(printf '%s\n' "$rules" | grep -E -- "--dport ${port}([[:space:]]|$)" | grep -cE -- '-j (DROP|REJECT)')
    rej_all=$(printf '%s\n' "$rules" | grep -E -- '-j (DROP|REJECT)[[:space:]]*$' | grep -vcE -- '-(p|m) (tcp|udp|multiport|set)')
    if [ "$rej_port" -gt 0 ]; then
      HP_FW_STATE="blocked"
      HP_FW_HINT="iptables -I INPUT -p tcp --dport ${port} -j ACCEPT   # 要排在拦它的规则之前"
    elif [ "$acc" -gt 0 ] || [ "$acc_all" -gt 0 ]; then
      HP_FW_STATE="open"
    elif [ "${pol:-ACCEPT}" = "DROP" ] || [ "$rej_all" -gt 0 ]; then
      HP_FW_STATE="blocked"
      HP_FW_HINT="iptables -I INPUT -p tcp --dport ${port} -j ACCEPT   # 默认策略为 DROP，需要显式放行"
    fi
  fi

  case "$HP_FW_STATE" in
    blocked)
      warn "$(LV "本地 $HP_FW_TOOL 没有放行 $port/tcp，外网会连不进来" "local $HP_FW_TOOL does not allow $port/tcp; the internet cannot reach it")"
      say "        $(LV "放行命令：" "allow it with: ")$HP_FW_HINT"
      ;;
    *)
      if [ "$HP_FW_TOOL" = "none" ]; then
        ok "$(LV "本地未启用 firewalld/ufw，端口 $port 无需额外放行" "no local firewalld/ufw, port $port needs no extra rule")"
      else
        ok "$(LV "本地防火墙（$HP_FW_TOOL）已放行 $port/tcp" "local firewall ($HP_FW_TOOL) already allows $port/tcp")"
      fi
      ;;
  esac
  info "$(LV "  云厂商安全组要单独在控制台放行 TCP $port（脚本不动它，也不该动）" "  allow TCP $port inbound in your cloud security group too (this script never touches it)")"
}

# ---------- 公网 IP 自动检测（只读）----------
# 输出格式：第 1 行 "IP<TAB>来源"，第 2 行 "候选：网卡…｜元数据…｜出口…" 供人眼复核；失败输出空
# 关键点：所有探测都加 --noproxy。机器上设了 http_proxy 时，回显服务返回的是**代理那台机**的 IP，
# 这是把 A 机检测成 B 机、再拿错 IP 去访问、必然 404 的最常见原因。
hp_curl() { curl --noproxy '*' -fsS --max-time "$1" "$2" 2>/dev/null; }
hp_is_private() {
  case "$1" in
    10.*|127.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|0.*|"") return 0 ;;
  esac
  return 1
}
detect_public_ip() {
  local ip="" u="" nic="" T=$'\t'
  local nic_list="" meta="" egress="" route="" pick="" src="" hint=""
  # 本机网卡（公网 IP 直绑网卡的机器，这就是答案，不用猜）
  for nic in $(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1); do
    hp_is_private "$nic" || nic_list="${nic_list}${nic_list:+,}$nic"
  done
  # 云厂商元数据：NAT/EIP 场景下唯一反映「入向」公网 IP 的来源
  meta=$(hp_curl 2 http://100.100.100.200/latest/meta-data/eipv4 | tr -d ' \r\n' | head -1)
  case "$meta" in ""|*[!0-9.]*) meta="" ;; esac
  [ -n "$meta" ] || { meta=$(hp_curl 2 http://metadata.tencentyun.com/latest/meta-data/public-ipv4 | tr -d ' \r\n' | head -1); case "$meta" in ""|*[!0-9.]*) meta="" ;; esac; }
  [ -n "$meta" ] || { meta=$(hp_curl 2 http://169.254.169.254/latest/meta-data/public-ipv4 | tr -d ' \r\n' | head -1); case "$meta" in ""|*[!0-9.]*) meta="" ;; esac; }
  # 出口 IP（已绕代理；只用于交叉核对，不优先）
  for u in https://api.ipify.org https://ifconfig.me/ip https://ipinfo.io/ip; do
    egress=$(hp_curl 3 "$u" | tr -d ' \r\n' | head -1)
    case "$egress" in ""|*[!0-9.]*) egress="" ;; *) break ;; esac
  done
  route=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
  # 选谁：网卡上直绑的公网 IP > 云元数据 > 出口 IP > 默认路由源地址
  if [ -n "$nic_list" ]; then pick="${nic_list%%,*}"; src="本机网卡"
  elif [ -n "$meta" ]; then pick="$meta"; src="云厂商元数据"
  elif [ -n "$egress" ]; then pick="$egress"; src="出口 IP（回显服务）"
  elif [ -n "$route" ]; then pick="$route"; src="默认路由源地址"
  else return 1; fi
  [ -n "$nic_list" ] && hint="网卡 $nic_list"
  [ -n "$meta" ] && hint="${hint:+$hint｜}元数据 $meta"
  [ -n "$egress" ] && hint="${hint:+$hint｜}出口 $egress"
  [ -n "$route" ] && hint="${hint:+$hint｜}路由源 $route"
  printf '%s%s%s\n候选：%s\n' "$pick" "$T" "$src" "$hint"
}
usage() {
  if [ "$HP_LANG" = "en" ]; then
    cat <<EOF
honeypot-kit v$VER

  (no flags)              interactive: asks instance name, ports, path and domain
  --name <instance>       default "default"; use another name to run several kits side by side
  --ssh-port <port>       SSH honeypot port, default 2222
  --panel-port <port>     console backend port, default 8092 (binds 127.0.0.1 only)
  --panel-path <path>     public console path, default /honeypot
  --domain <domain/IP>    which site to mount the HTTP decoy and console entry on;
                          an IP means bare-IP access, "auto" auto-detects the public IP,
                          empty/auto-off means no HTTP hookup
  --vhost <file>          point at the nginx site config directly (skip auto-detection)
  --admin-user <name>     console account, default admin
  --admin-pass <pass>     console password, random when omitted
  --nginx-main <file>     nginx main config (auto-detected; when it differs, no -t/reload is run)
  --no-nginx              no HTTP decoy and no console entry (SSH honeypot + panel only)
  --no-firewall           skip ipset/iptables auto-banning
  --lang <zh|en>          output language (default: follows LANG)
  --yes, -y               non-interactive, all defaults
  --help, -h              this help
EOF
  else
    cat <<EOF
honeypot-kit v$VER

  （不带参数）           交互式：逐项询问实例名、端口、路径、域名
  --name <实例名>        默认 default；多套并存时用不同名字区分
  --ssh-port <端口>      SSH 蜜罐监听端口，默认 2222
  --panel-port <端口>    控制台后端端口，默认 8092（只监听 127.0.0.1）
  --panel-path <路径>    控制台对外路径，默认 /honeypot
  --domain <域名/IP>     HTTP 诱饵挂到哪个站点（及控制台入口）；填 IP 表示按 IP 访问
                        填 auto 则自动检测本机公网 IP 并按 IP 挂载；不填则不挂 HTTP
  --vhost <文件>         直接指定 nginx 站点配置（跳过自动探测）
  --admin-user <账号>    控制台账号，默认 admin
  --admin-pass <密码>    控制台密码，留空则随机生成
  --nginx-main <文件>    指定 nginx 主配置（默认自动探测；与系统默认不同则不做 -t/reload）
  --no-nginx             不挂 HTTP 诱饵与控制台入口（只装 SSH 蜜罐 + 面板）
  --no-firewall          不装 ipset/iptables 自动封禁
  --lang <zh|en>         输出语言（默认跟随系统 LANG）
  --yes, -y              非交互，全部用默认值
  --help, -h             显示本帮助
EOF
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --name) INST="${2:-}"; shift 2 ;;
    --name=*) INST="${1#*=}"; shift ;;
    --ssh-port) SSH_PORT="${2:-}"; shift 2 ;;
    --ssh-port=*) SSH_PORT="${1#*=}"; shift ;;
    --panel-port) PANEL_PORT="${2:-}"; shift 2 ;;
    --panel-port=*) PANEL_PORT="${1#*=}"; shift ;;
    --panel-path) PANEL_PATH="${2:-}"; shift 2 ;;
    --panel-path=*) PANEL_PATH="${1#*=}"; shift ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --ip-port) IP_LISTEN_PORT="${2:-}"; shift 2 ;;
    --domain=*) DOMAIN="${1#*=}"; shift ;;
    --vhost) NGINX_VHOST="${2:-}"; shift 2 ;;
    --vhost=*) NGINX_VHOST="${1#*=}"; shift ;;
    --admin-user) ADMIN_USER="${2:-}"; shift 2 ;;
    --admin-pass) ADMIN_PASS="${2:-}"; shift 2 ;;
    --nginx-main) NGINX_MAIN="${2:-}"; shift 2 ;;
    --nginx-main=*) NGINX_MAIN="${1#*=}"; shift ;;
    --no-nginx) WITH_NGINX=no; shift ;;
    --no-firewall) WITH_FIREWALL=no; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --lang) HP_LANG="${2:-}"; shift 2 ;;
    --lang=*) HP_LANG="${1#*=}"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "$(LV "未知参数：$1（--help 查看用法）" "unknown option: $1 (see --help)")" ;;
  esac
done

case "${HP_LANG:-zh}" in en|EN|en_*|EN_*) HP_LANG=en ;; *) HP_LANG=zh ;; esac
if [ "$HP_LANG" = "en" ]; then L_OK="ok"; L_BAD="FAIL"; L_WARN="warn"; L_ABORT="ABORT"
else L_OK="通过"; L_BAD="失败"; L_WARN="注意"; L_ABORT="中止"; fi

[ "$(id -u)" = "0" ] || die "$(LV "请用 root 运行（sudo bash install.sh）" "run as root (sudo bash install.sh)")"
[ -n "$INST" ] || die "$(LV "--name 不能为空" "--name cannot be empty")"
case "$INST" in *[!A-Za-z0-9_-]*) die "$(LV "--name 只能用字母数字和 _ -" "--name may contain letters, digits, _ and - only")" ;; esac

# ---------- 交互问答 ----------
ask() {
  local prompt="$1" def="$2" ans=""
  if [ "$ASSUME_YES" = "1" ] || [ ! -t 0 ]; then printf '%s' "$def"; return; fi
  printf '%s [%s]: ' "$prompt" "$def" >&2
  read -r ans
  [ -n "$ans" ] || ans="$def"
  printf '%s' "$ans"
}

step "$(LV "0/8 收集参数" "0/8 Parameters")"
if [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
  info "$(LV "说明：实例名用于多套并存；端口冲突时脚本会提前报错。" "Note: the instance name lets several kits coexist; port conflicts abort early.")"
  INST=$(ask "$(LV "实例名" "instance name")" "$INST")
  SSH_PORT=$(ask "$(LV "SSH 蜜罐端口" "SSH honeypot port")" "$SSH_PORT")
  PANEL_PORT=$(ask "$(LV "控制台后端端口（只监听本机）" "console backend port (localhost only)")" "$PANEL_PORT")
  PANEL_PATH=$(ask "$(LV "控制台对外路径" "console public path")" "$PANEL_PATH")
  DOMAIN=$(ask "$(LV "挂到哪个站点域名（回车=自动检测公网 IP 按 IP 挂；填 - 表示不挂 HTTP）" "domain to mount under (Enter = auto-detect public IP and mount by IP; - = no HTTP)")" "${DOMAIN:-auto}")
  [ "$DOMAIN" = "-" ] && DOMAIN=""
  ADMIN_USER=$(ask "$(LV "控制台账号" "console username")" "$ADMIN_USER")
else
  info "$(LV "非交互模式：实例 $INST，SSH 端口 $SSH_PORT，面板端口 $PANEL_PORT" "non-interactive: instance $INST, SSH port $SSH_PORT, panel port $PANEL_PORT")"
fi
# --domain auto（交互式直接回车）：自动检测本机公网 IP，按 IP 挂载
case "$DOMAIN" in
  auto|AUTO|Auto|ip|IP|myip|autoip)
    # 机器上设了代理时，回显服务返回的是代理机的 IP，先告个别
    for _pv in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
      _pv_val="$(eval "printf '%s' \"\${$_pv:-}\"")"
      [ -n "$_pv_val" ] && { HP_PROXY_ENV="$_pv=$_pv_val"; break; }
    done
    [ -n "${HP_PROXY_ENV:-}" ] && info "$(LV "检出 shell 代理（$HP_PROXY_ENV），检测已绕过代理直连" "shell proxy detected ($HP_PROXY_ENV); probing bypasses it")"
    _det=$(detect_public_ip)
    _line1=$(printf '%s\n' "$_det" | head -1)
    _cand=$(printf '%s\n' "$_det" | tail -n +2)
    DETECTED_IP="${_line1%%$'\t'*}"
    IP_SRC="${_line1#*$'\t'}"
    [ "$_line1" = "$DETECTED_IP" ] && IP_SRC="未知"
    if [ -n "$DETECTED_IP" ]; then
      DOMAIN="$DETECTED_IP"
      info "$(LV "已自动检测公网 IP：$DOMAIN（来源：$IP_SRC；按 IP 挂载，只能走 HTTP，签不到证书）" "detected public IP: $DOMAIN (source: $IP_SRC; mounted by IP, HTTP only, no certificate)")"
      [ -n "$_cand" ] && info "  $_cand"
      case "$IP_SRC" in
        出口*|默认路由*)
          warn "$(LV "这个来源拿到的是出口地址，如果机器经 NAT 网关/代理出网，它可能不是你对外访问用的入向 IP" "that source gave the egress address; behind NAT or a proxy it may not be your inbound IP")"
          warn "$(LV "  装完访问不到就换显式写法重跑：--domain 你的公网IP" "  if the console is unreachable, rerun with --domain <your public IP>")" ;;
      esac
      case "$DOMAIN" in
        10.*|127.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
          warn "$(LV "检测到的是内网地址，外网多半访问不到；要挂域名请重跑并直接填域名" "that is a private address; rerun and enter your domain instead")" ;;
      esac
    else
      warn "$(LV "检测不到公网 IP（内网机器或出网受限），本次只装 SSH 蜜罐、不挂 HTTP" "no public IP detected (private host or restricted egress): installing the SSH honeypot only")"
      DOMAIN=""
    fi
    ;;
esac
IS_IP=0
if [[ "$DOMAIN" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then IS_IP=1; fi
if [ "$IS_IP" = "1" ]; then
  info "$(LV "  识别为 IP：控制台入口会是 http://$DOMAIN$PANEL_PATH/（IP 签不到证书，只能 HTTP）" "  recognized as an IP: console will be http://$DOMAIN$PANEL_PATH/ (no certificate for IPs)")"
  IP_LISTEN_PORT=$(ask "$(LV "IP 访问挂在哪个监听端口的 default_server" "which listening port's default_server serves bare IP")" "$IP_LISTEN_PORT")
fi
case "$PANEL_PATH" in /*) ;; *) PANEL_PATH="/$PANEL_PATH" ;; esac
PANEL_PATH="${PANEL_PATH%/}"

# ---------- 派生路径与实例后缀（必须在交互问答之后，否则交互模式填的实例名会被忽略）----------
[ -n "$INST" ] || die "$(LV "--name 不能为空" "--name cannot be empty")"
case "$INST" in *[!A-Za-z0-9_-]*) die "$(LV "--name 只能用字母数字和 _ -" "--name may contain letters, digits, _ and - only")" ;; esac
if [ "$INST" = "default" ]; then SUF=""; else SUF="-$INST"; fi
DIR="/opt/honeypot$SUF"
LOG_DIR="/var/log/honeypot$SUF"
STATE_DIR="/var/lib/honeypot$SUF"
ETC_DIR="/etc/honeypot"
CONF="$ETC_DIR/$INST.json"
ENVF="$ETC_DIR/$INST.env"
USERF="$ETC_DIR/$INST.user.json"
UNIT_SSH="honeypot-ssh$SUF.service"
UNIT_PANEL="honeypot-panel$SUF.service"
UNIT_GUARD="honeypot-guard$SUF.service"
UNIT_TIMER="honeypot-guard$SUF.timer"
SET="hp$(printf '%s' "$SUF" | tr '-' '_')"
CHAIN="HONEYPOT$(printf '%s' "$SUF" | tr '-' '_' | tr 'a-z' 'A-Z')"
HONEY_LOG="$LOG_DIR/honey.log"
SSH_LOG="$LOG_DIR/sshpot.log"
DECOY_ROOT="$DIR/decoys"

# ---------- 环境探测 ----------
step "$(LV "1/8 环境探测" "1/8 Environment")"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-unknown}"; OS_VER="${VERSION_ID:-?}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
else
  OS_ID=unknown; OS_VER=?; OS_NAME=unknown
fi
case "$OS_ID" in
  debian|ubuntu|linuxmint|raspbian|kali|armbian|deepin|uos|uniontech) FAMILY=debian ;;
  centos|rhel|redhat|fedora|rocky|almalinux|alinux|alios|anolis|openeuler|openEuler|kylin|neokylin|bc-linux|euleros|tencentos|anolisos) FAMILY=rhel ;;
  *) FAMILY="";;
esac
# 发行版标识五花八门（阿里云 Alibaba Cloud Linux 的 ID 是 alinux），按包管理器兜底
if [ -z "$FAMILY" ]; then
  if command -v apt-get >/dev/null 2>&1; then FAMILY=debian
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then FAMILY=rhel
  fi
fi
ok "$(LV "系统：$OS_NAME" "system: $OS_NAME")"
[ -n "$FAMILY" ] || warn "$(LV "未识别的发行版，将按已有命令尝试，缺依赖时需手动安装" "unknown distribution; trying existing commands, install missing deps by hand")"

# python
PY=""
for c in python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6 python3; do
  command -v "$c" >/dev/null 2>&1 || continue
  v=$("$c" -c 'import sys;print(sys.version_info[0]*100+sys.version_info[1])' 2>/dev/null || echo 0)
  if [ "${v:-0}" -ge 306 ]; then PY="$c"; break; fi
done
[ -n "$PY" ] || die "$(LV "找不到 Python 3.6+，请先安装 python3" "no Python 3.6+ found; install python3 first")"
ok "$(LV "Python：$($PY -V 2>&1)（$PY）" "python: $($PY -V 2>&1) ($PY)")"

# nginx 探测（宝塔与原生都要覆盖；主配置按 -V 编译参数取，取不到再按 prefix 兜底）
NGINX_BIN=""
NGINX_MAIN_AUTO=""
NGINX_VHOST_DIR=""
# 站点配置可能散在多个目录：宝塔有独立目录；Debian/Ubuntu 系放在 sites-enabled（conf.d 常常是空的），
# 只认 conf.d 会"找不到 vhost → 跳过挂载 → 装完入口 404"，所以这里全列出来逐个搜。
NGINX_VHOST_DIRS=""
if [ -x /www/server/nginx/sbin/nginx ]; then
  NGINX_BIN=/www/server/nginx/sbin/nginx
  NGINX_VHOST_DIR=/www/server/panel/vhost/nginx
  NGINX_VHOST_DIRS="/www/server/panel/vhost/nginx"
elif command -v nginx >/dev/null 2>&1; then
  NGINX_BIN=$(command -v nginx)
  for d in /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/sites-available; do
    [ -d "$d" ] && NGINX_VHOST_DIRS="${NGINX_VHOST_DIRS:+$NGINX_VHOST_DIRS }$d"
  done
  NGINX_VHOST_DIR="${NGINX_VHOST_DIRS%% *}"
fi
if [ -n "$NGINX_BIN" ]; then
  NGINX_MAIN_AUTO=$("$NGINX_BIN" -V 2>&1 | tr ' ' '\n' | grep -m1 '^--conf-path=' | cut -d= -f2)
  if [ -z "$NGINX_MAIN_AUTO" ]; then
    _prefix=$("$NGINX_BIN" -V 2>&1 | tr ' ' '\n' | grep -m1 '^--prefix=' | cut -d= -f2)
    NGINX_MAIN_AUTO="${_prefix:-/usr/local/nginx}/conf/nginx.conf"
  fi
  if [ ! -f "$NGINX_MAIN_AUTO" ]; then
    for cand in /www/server/nginx/conf/nginx.conf /usr/local/nginx/conf/nginx.conf /etc/nginx/nginx.conf; do
      [ -f "$cand" ] && NGINX_MAIN_AUTO=$cand && break
    done
  fi
  if [ -z "$NGINX_VHOST_DIRS" ]; then
    NGINX_VHOST_DIR="$(dirname "$NGINX_MAIN_AUTO")/conf.d"
    [ -d "$NGINX_VHOST_DIR" ] && NGINX_VHOST_DIRS="$NGINX_VHOST_DIR"
  fi
  [ -n "$NGINX_VHOST_DIRS" ] && ok "$(LV "站点配置目录：" "site config dirs: ")$NGINX_VHOST_DIRS"
fi
if [ -n "$NGINX_BIN" ]; then
  if [ "$NGINX_BIN" = "/www/server/nginx/sbin/nginx" ]; then
    ok "$(LV "nginx：宝塔 $NGINX_BIN" "nginx: BT Panel $NGINX_BIN")"
  else
    ok "$(LV "nginx：$NGINX_BIN" "nginx: $NGINX_BIN")"
  fi
else
  warn "$(LV "未发现 nginx：HTTP 诱饵与控制台入口将跳过（SSH 蜜罐仍可用）" "nginx not found: HTTP decoys and the console entry are skipped (the SSH honeypot still works)")"
  [ "$WITH_NGINX" = "auto" ] && WITH_NGINX=no
fi
if [ -z "$NGINX_MAIN" ]; then NGINX_MAIN="$NGINX_MAIN_AUTO"; CUSTOM_MAIN=0; else CUSTOM_MAIN=1; fi

# 端口占用（本实例自己占着不算冲突：会重启服务）
port_busy() { (ss -lnt 2>/dev/null || netstat -lnt 2>/dev/null) | awk '{print $4}' | grep -qE "[:.]$1\$"; }
SELF_SSH_PORT=""
[ -f "/etc/systemd/system/$UNIT_SSH" ] && SELF_SSH_PORT=$(grep -o 'SSHPOT_PORT=[0-9]*' "/etc/systemd/system/$UNIT_SSH" 2>/dev/null | cut -d= -f2)
SELF_PANEL_PORT=""
[ -f "$CONF" ] && SELF_PANEL_PORT=$($PY -c "import json;print(json.load(open('$CONF')).get('panel_port',''))" 2>/dev/null)
if port_busy "$SSH_PORT" && [ "${SELF_SSH_PORT:-}" != "$SSH_PORT" ]; then
  die "$(LV "端口 $SSH_PORT 已被别的程序占用，换一个：--ssh-port 2223" "port $SSH_PORT is taken by another program; pick another: --ssh-port 2223")"
fi
if port_busy "$PANEL_PORT" && [ "${SELF_PANEL_PORT:-}" != "$PANEL_PORT" ]; then
  die "$(LV "端口 $PANEL_PORT 已被别的程序占用，换一个：--panel-port 8093" "port $PANEL_PORT is taken by another program; pick another: --panel-port 8093")"
fi
if [ "${SELF_SSH_PORT:-}" = "$SSH_PORT" ] || [ "${SELF_PANEL_PORT:-}" = "$PANEL_PORT" ]; then
  ok "$(LV "端口 $SSH_PORT / $PANEL_PORT 由本实例占用，将原地重启" "ports $SSH_PORT / $PANEL_PORT belong to this instance; restarting in place")"
else
  ok "$(LV "端口 $SSH_PORT / $PANEL_PORT 空闲" "ports $SSH_PORT / $PANEL_PORT are free")"
fi

# ---------- 依赖 ----------
step "$(LV "2/8 安装依赖" "2/8 Dependencies")"
pkg_install() {
  [ "$FAMILY" = "debian" ] || [ "$FAMILY" = "rhel" ] || return 1
  local pkgs="$*"
  if [ "$FAMILY" = "debian" ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs >/dev/null 2>&1 && return 0
    apt-get update -q >/dev/null 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs >/dev/null 2>&1
    return $?
  fi
  if command -v dnf >/dev/null 2>&1; then dnf install -y -q $pkgs >/dev/null 2>&1 && return 0; fi
  yum install -y -q $pkgs >/dev/null 2>&1
  return $?
}

if [ "$WITH_FIREWALL" = "yes" ]; then
  if ! command -v ipset >/dev/null 2>&1; then
    info "$(LV "安装 ipset / iptables…" "installing ipset / iptables…")"
    pkg_install ipset iptables || true
  fi
  if command -v ipset >/dev/null 2>&1; then
    ok "$(LV "ipset：" "ipset: ")$(command -v ipset)"
  else
    warn "$(LV "ipset 装不上，自动封禁降级为不可用（可稍后手工装 ipset）" "ipset unavailable: auto-ban disabled (install ipset later if you want it)")"
    WITH_FIREWALL=no
  fi
fi

if ! $PY -c 'import paramiko' >/dev/null 2>&1; then
  info "$(LV "安装 paramiko…" "installing paramiko…")"
  if [ "$FAMILY" = "debian" ]; then pkg_install python3-paramiko "$(basename "$PY")-paramiko" || true
  else pkg_install python3-paramiko || true; fi
fi
if ! $PY -c 'import paramiko' >/dev/null 2>&1; then
  info "$(LV "改用 pip 安装 paramiko…" "falling back to pip for paramiko…")"
  ($PY -m pip install -q --upgrade paramiko 2>/dev/null) \
    || ($PY -m pip install -q --break-system-packages paramiko 2>/dev/null) \
    || warn "$(LV "pip 安装失败" "pip install failed")"
fi
$PY -c 'import paramiko' >/dev/null 2>&1 || die "$(LV "paramiko 不可用，SSH 蜜罐无法启动（请手工 pip install paramiko）" "paramiko unavailable; the SSH honeypot cannot start (run pip install paramiko)")"
ok "$(LV "paramiko：" "paramiko: ")$($PY -c 'import paramiko;print(paramiko.__version__)')"

# ---------- 目录与文件 ----------
step "$(LV "3/8 部署文件到 $DIR" "3/8 Files to $DIR")"
mkdir -p "$DIR"/{bin,lib,web,decoys,nginx} "$LOG_DIR" "$STATE_DIR" "$ETC_DIR"
install -m 0755 "$KIT_DIR/bin/sshpot.py" "$DIR/bin/sshpot.py"
install -m 0755 "$KIT_DIR/bin/panel.py"  "$DIR/bin/panel.py"
install -m 0755 "$KIT_DIR/lib/nginx_attach.py" "$DIR/lib/nginx_attach.py"
install -m 0644 "$KIT_DIR/web/index.html" "$DIR/web/index.html"
install -m 0644 "$KIT_DIR/web/decoy/fake-login.html" "$DECOY_ROOT/fake-login.html"
install -m 0755 "$KIT_DIR/conf/guard.sh" "$DIR/bin/guard.sh"
sed -i "s#@@ENV_FILE@@#$ENVF#; s#@@PY@@#$PY#" "$DIR/bin/guard.sh"
# 日志只在不存在时创建：重装/升级绝不能清空已有取证数据
[ -f "$HONEY_LOG" ] || install -m 0664 /dev/null "$HONEY_LOG"
[ -f "$SSH_LOG" ] || install -m 0640 /dev/null "$SSH_LOG"
# nginx access_log 由 master 打开，但宝塔环境 worker 是 www，给足组权限更稳
if id www >/dev/null 2>&1; then chown root:www "$HONEY_LOG" 2>/dev/null || true; fi
if id nginx >/dev/null 2>&1; then chown root:nginx "$HONEY_LOG" 2>/dev/null || true; fi
ok "$(LV "文件已就位（面板 $DIR/bin/panel.py，蜜罐 $DIR/bin/sshpot.py）" "files in place (panel $DIR/bin/panel.py, honeypot $DIR/bin/sshpot.py)")"

# 主机密钥
if [ ! -f "$DIR/host_rsa" ]; then
  $PY - "$DIR/host_rsa" <<'PYEOF' || die "$(LV "生成主机密钥失败" "generating host keys failed")"
import sys
from paramiko import RSAKey
RSAKey.generate(2048).write_private_key_file(sys.argv[1])
PYEOF
  chmod 600 "$DIR/host_rsa"
fi
ok "$(LV "SSH 主机密钥就绪" "SSH host keys ready")"

# ---------- 账号与配置 ----------
step "$(LV "4/8 生成配置" "4/8 Config")"
if [ -z "$ADMIN_PASS" ]; then
  if [ -f "$USERF" ]; then
    info "$(LV "沿用已存在的控制台账号 $ADMIN_USER（密码不变）" "reusing the existing console account $ADMIN_USER (password unchanged)")"
    KEEP_USER=1
  else
    ADMIN_PASS=$($PY -c 'import secrets,string;a=string.ascii_letters+string.digits;print("".join(secrets.choice(a) for _ in range(14)))')
    KEEP_USER=0
  fi
else
  KEEP_USER=0
fi

if [ "${KEEP_USER:-0}" != "1" ]; then
  $PY - "$USERF" "$ADMIN_USER" "$ADMIN_PASS" <<'PYEOF' || die "$(LV "写入账号失败" "writing the account failed")"
import hashlib, json, os, secrets, sys
path, user, pw = sys.argv[1], sys.argv[2], sys.argv[3]
salt = secrets.token_hex(16)
rec = {'user': user, 'salt': salt, 'iter': 200000,
       'hash': hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 200000).hex()}
os.makedirs(os.path.dirname(path), exist_ok=True)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w') as f:
    json.dump(rec, f)
PYEOF
fi
chmod 600 "$USERF"

export HP_INST="$INST" HP_DIR="$DIR" HP_LOG_DIR="$LOG_DIR" HP_STATE="$STATE_DIR" \
       HP_SSH_PORT="$SSH_PORT" HP_PANEL_PORT="$PANEL_PORT" HP_BIND="$PANEL_BIND" \
       HP_USERF="$USERF" HP_HONEY="$HONEY_LOG" HP_SSHLOG="$SSH_LOG" HP_SET="$SET" \
       HP_UNIT_SSH="$UNIT_SSH" HP_UNIT_PANEL="$UNIT_PANEL" HP_VER="$VER" \
       HP_WL="$DIR/whitelist.txt" HP_HTTPS="${HP_HTTPS:-0}"
$PY - "$CONF" <<'PYEOF' || die "$(LV "写入配置失败" "writing the config failed")"
import json, os, sys
e = os.environ
cfg = {
    'instance': e['HP_INST'],
    'version': e['HP_VER'],
    'install_dir': e['HP_DIR'],
    'state_dir': e['HP_STATE'],
    'web_dir': os.path.join(e['HP_DIR'], 'web'),
    'http_log': e['HP_HONEY'],
    'ssh_log': e['HP_SSHLOG'],
    'whitelist': e['HP_WL'],
    'user_file': e['HP_USERF'],
    'ipset': e['HP_SET'],
    'panel_bind': e['HP_BIND'],
    'panel_port': int(e['HP_PANEL_PORT']),
    'unit_ssh': e['HP_UNIT_SSH'],
    'unit_panel': e['HP_UNIT_PANEL'],
    'nginx_unit': e.get('HP_NGINX_UNIT') or 'nginx',
    'https': e.get('HP_HTTPS') == '1',
    'session_ttl': 8 * 3600,
}
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
PYEOF
chmod 600 "$CONF"

cat > "$ENVF" <<EOF
# honeypot-kit 守护脚本配置（实例 $INST）
HP_HONEY_LOG="$HONEY_LOG"
HP_SSH_LOG="$SSH_LOG"
HP_STATE="$STATE_DIR"
HP_SET="$SET"
HP_CHAIN="$CHAIN"
HP_WL="$DIR/whitelist.txt"
HP_HITS="$STATE_DIR/hits.tsv"
HP_BANS="$STATE_DIR/banned.tsv"
HP_DISABLE="$DIR/DISABLE"
HP_THRESH=3
HP_BAN_SEC=21600
EOF
chmod 600 "$ENVF"
ok "$(LV "配置：$CONF" "config: $CONF")"

# 白名单：本机 + 当前 SSH 连接来源（避免自测把自己封掉）
touch "$DIR/whitelist.txt"
{
  echo "127.0.0.1"
  echo "::1"
  if [ -n "${SSH_CLIENT:-}" ]; then echo "${SSH_CLIENT%% *}"; fi
  if [ -n "${SSH_CONNECTION:-}" ]; then echo "${SSH_CONNECTION%% *}"; fi
} >> "$DIR/whitelist.txt"
sort -u "$DIR/whitelist.txt" -o "$DIR/whitelist.txt"
chmod 644 "$DIR/whitelist.txt"
touch "$STATE_DIR/hits.tsv" "$STATE_DIR/banned.tsv"
ok "$(LV "白名单：" "whitelist: ")$(tr '\n' ' ' < "$DIR/whitelist.txt")"

# ---------- systemd ----------
step "$(LV "5/8 注册服务" "5/8 Services")"
cat > "/etc/systemd/system/$UNIT_SSH" <<EOF
[Unit]
Description=Honeypot SSH decoy ($INST, port $SSH_PORT)
After=network.target

[Service]
Type=simple
ExecStart=$PY $DIR/bin/sshpot.py
Environment=SSHPOT_PORT=$SSH_PORT
Environment=SSHPOT_LOG=$SSH_LOG
Environment=SSHPOT_KEY=$DIR/host_rsa
Restart=always
RestartSec=3
MemoryLimit=256M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=yes
ReadWritePaths=$LOG_DIR $STATE_DIR $DIR

[Install]
WantedBy=multi-user.target
EOF

cat > "/etc/systemd/system/$UNIT_PANEL" <<EOF
[Unit]
Description=Honeypot control panel ($INST)
After=network.target

[Service]
Type=simple
Environment=HP_CONFIG=$CONF
ExecStart=$PY $DIR/bin/panel.py
Restart=always
RestartSec=3
PrivateTmp=yes
NoNewPrivileges=yes
ProtectHome=yes
ReadWritePaths=$LOG_DIR $STATE_DIR $DIR $ETC_DIR

[Install]
WantedBy=multi-user.target
EOF

cat > "/etc/systemd/system/$UNIT_GUARD" <<EOF
[Unit]
Description=Honeypot guard (ban by threshold, $INST)

[Service]
Type=oneshot
ExecStart=$DIR/bin/guard.sh
EOF

cat > "/etc/systemd/system/$UNIT_TIMER" <<EOF
[Unit]
Description=Run honeypot guard every 2 minutes ($INST)

[Timer]
OnBootSec=60
OnUnitActiveSec=120
AccuracySec=10

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload || die "$(LV "systemd 重新加载失败" "systemd daemon-reload failed")"
# enable 后再 restart：重装时才能加载新代码/新配置（enable --now 对已运行的服务不重启）
systemctl enable "$UNIT_SSH" >/dev/null 2>&1 || warn "$(LV "SSH 蜜罐自启注册失败" "could not enable the SSH honeypot")"
systemctl restart "$UNIT_SSH" >/dev/null 2>&1 || warn "$(LV "SSH 蜜罐启动失败" "the SSH honeypot failed to start")"
systemctl enable "$UNIT_PANEL" >/dev/null 2>&1 || warn "$(LV "面板自启注册失败" "could not enable the panel")"
systemctl restart "$UNIT_PANEL" >/dev/null 2>&1 || warn "$(LV "面板启动失败" "the panel failed to start")"
if [ "$WITH_FIREWALL" = "yes" ]; then
  systemctl enable "$UNIT_TIMER" >/dev/null 2>&1 || warn "$(LV "封禁定时器注册失败" "could not enable the ban timer")"
  systemctl restart "$UNIT_TIMER" >/dev/null 2>&1 || true
fi
sleep 1
ok "$(LV "服务：" "services: ")$UNIT_SSH / $UNIT_PANEL $([ "$WITH_FIREWALL" = yes ] && printf '/ %s' "$UNIT_TIMER")"

# ---------- 防火墙 ----------
if [ "$WITH_FIREWALL" = "yes" ]; then
  step "$(LV "6/8 自动封禁（ipset + iptables）" "6/8 Auto-ban (ipset + iptables)")"
  ipset create "$SET" hash:ip timeout 0 -exist >/dev/null 2>&1 && ok "$(LV "ipset $SET 就绪" "ipset $SET ready")" || warn "$(LV "ipset 创建失败" "ipset create failed")"
  cnt=$(iptables -S INPUT 2>/dev/null | grep -c -- "--comment $CHAIN")
  if [ "${cnt:-0}" -eq 0 ]; then
    if iptables -I INPUT -m set --match-set "$SET" src -m comment --comment "$CHAIN" -j DROP 2>/dev/null; then
      ok "$(LV "iptables 规则已插入" "iptables rule inserted")"
    else
      warn "$(LV "iptables 规则插入失败（nftables 后端缺 -m set 支持时属正常，需改用 nft 规则）" "iptables rule insert failed (normal when the nftables backend lacks -m set; use nft rules instead)")"
    fi
  else
    # 历史遗留多插的，顺手去重
    while [ "$(iptables -S INPUT 2>/dev/null | grep -c -- "--comment $CHAIN")" -gt 1 ]; do
      iptables -D INPUT -m set --match-set "$SET" src -m comment --comment "$CHAIN" -j DROP 2>/dev/null || break
    done
    ok "$(LV "iptables 规则已存在（幂等，${cnt} 条）" "iptables rule already present (idempotent, ${cnt} entries)")"
  fi
else
  step "$(LV "6/8 自动封禁（已跳过）" "6/8 Auto-ban (skipped)")"
  warn "$(LV "未启用封禁：只记录不拦截" "banning disabled: log only, no blocking")"
fi

# ---------- nginx ----------
if [ "$WITH_NGINX" = "yes" ] || { [ "$WITH_NGINX" = "auto" ] && [ -n "$NGINX_BIN" ] && [ -n "$DOMAIN" ]; }; then
  step "$(LV "7/8 接入 nginx" "7/8 nginx hookup")"
  # 前置端口上到底是谁在收请求：本安装包只会改 nginx 配置，
  # 如果 80 前面是 envoy/宝塔反代以外的程序，改完公网入口照样 404，必须当场说清楚
  FRONT_PROC=""
  FRONT_PROC=$( (ss -lntp 2>/dev/null || netstat -lntp 2>/dev/null) | awk -v p=":$IP_LISTEN_PORT" '$4 ~ p"$" {print $NF}' | head -1 )
  if [ -n "$FRONT_PROC" ] && ! printf '%s' "$FRONT_PROC" | grep -q 'nginx'; then
    warn "$(LV "端口 $IP_LISTEN_PORT 上是 $FRONT_PROC，不是 nginx" "port $IP_LISTEN_PORT is served by $FRONT_PROC, not nginx")"
    warn "$(LV "  本安装包只改 nginx 配置，这种情况下 $PANEL_PATH/ 的公网入口不会生效（请求根本走不到 nginx）" "  this kit only edits nginx config, so $PANEL_PATH/ will not work publicly (requests never reach nginx)")"
    warn "$(LV "  两条路：① 用 --no-nginx 装，再手工把 $PANEL_PATH/ 反代到 127.0.0.1:$PANEL_PORT" "  option 1: install with --no-nginx and proxy $PANEL_PATH/ to 127.0.0.1:$PANEL_PORT yourself")"
    warn "$(LV "          ② nginx 在后面（比如监听 8080）就加 --ip-port 8080 重跑" "  option 2: if nginx listens behind (say 8080), rerun with --ip-port 8080")"
  elif [ -z "$FRONT_PROC" ]; then
    warn "$(LV "端口 $IP_LISTEN_PORT 上没有进程在监听，按 IP 访问会连不上（检查 nginx 是否在跑、端口是否填错）" "nothing listens on $IP_LISTEN_PORT; bare-IP access will fail (check nginx and the port)")"
  fi
  # -R：sites-enabled 里是软链，必须 -R 才会跟进去读
  hp_vhost_search() {
    local pat="$1" d f
    for d in $NGINX_VHOST_DIRS; do
      [ -d "$d" ] || continue
      f=$(grep -RlE "$pat" "$d" 2>/dev/null | grep -vE '\.(hp-)?bak' | head -1)
      [ -n "$f" ] && { printf '%s' "$f"; return 0; }
    done
    return 1
  }
  if [ -z "$NGINX_VHOST" ] && [ -n "$DOMAIN" ] && [ -n "$NGINX_VHOST_DIRS" ]; then
    if [ "$IS_IP" = "1" ]; then
      NGINX_VHOST=$(hp_vhost_search "listen[^;]*\b$IP_LISTEN_PORT\b[^;]*default_server")
      [ -z "$NGINX_VHOST" ] && NGINX_VHOST=$(hp_vhost_search "listen[^;]*\b$IP_LISTEN_PORT\b")
    else
      NGINX_VHOST=$(hp_vhost_search "server_name[^;]*\b$DOMAIN\b")
    fi
    [ -n "$NGINX_VHOST" ] && NGINX_VHOST=$(readlink -f "$NGINX_VHOST")
  fi
  if [ -z "$NGINX_VHOST" ] || [ ! -f "$NGINX_VHOST" ]; then
    warn "$(LV "没找到站点配置（可用 --vhost 指定），跳过 nginx 接入" "no site config found (use --vhost); skipping the nginx hookup")"
  else
    INST_SLUG=$(printf '%s' "$INST" | tr -c 'a-zA-Z0-9' '_')
    HONEY_LOGNAME="honey_$INST_SLUG"
    sed -e "s#@@HP_LOG@@#$HONEY_LOG#g" \
        -e "s#@@HONEY_LOGNAME@@#$HONEY_LOGNAME#g" \
        -e "s#@@INST_SLUG@@#$INST_SLUG#g" \
        -e "s#@@DECOY_ROOT@@#$DECOY_ROOT#g" \
        -e "s#@@PANEL_PORT@@#$PANEL_PORT#g" \
        -e "s#@@PANEL_PATH@@#$PANEL_PATH#g" \
        "$KIT_DIR/conf/nginx_server.conf.tpl" > "$DIR/nginx/server_include.conf"
    sed -e "s#@@HONEY_LOGNAME@@#$HONEY_LOGNAME#g" \
        "$KIT_DIR/conf/nginx_http.conf.tpl" > "$DIR/nginx/http_include.conf"
    HP_BACKUP_DIR="$STATE_DIR/nginx-backup"
    if HP_BACKUP_DIR="$HP_BACKUP_DIR" $PY "$DIR/lib/nginx_attach.py" attach --main "$NGINX_MAIN" --vhost "$NGINX_VHOST" \
         --http-inc "$DIR/nginx/http_include.conf" --server-inc "$DIR/nginx/server_include.conf" \
         --domain "$DOMAIN" --ip-mode "$IS_IP" --ip-port "$IP_LISTEN_PORT" >/dev/null 2>&1; then
      printf '%s\n%s\n' "$NGINX_MAIN" "$NGINX_VHOST" > "$DIR/nginx/attached"
      if [ "${CUSTOM_MAIN:-0}" = "1" ]; then
        if "$NGINX_BIN" -t -c "$NGINX_MAIN" -p "$(dirname "$NGINX_MAIN")" >/dev/null 2>&1; then
          ok "$(LV "nginx 片段已挂到 $(basename "$NGINX_VHOST")（自定义主配置，未 reload 生产 nginx）" "nginx snippet attached to $(basename "$NGINX_VHOST") (custom main config, production nginx not reloaded)")"
        else
          "$NGINX_BIN" -t -c "$NGINX_MAIN" -p "$(dirname "$NGINX_MAIN")" 2>&1 | tail -3
          bad "$(LV "自定义 nginx 主配置检查失败" "custom nginx main config check failed")"
        fi
      elif "$NGINX_BIN" -t >/dev/null 2>&1; then
        "$NGINX_BIN" -s reload >/dev/null 2>&1 || systemctl reload nginx >/dev/null 2>&1 || true
        ok "$(LV "nginx 片段已挂到 $(basename "$NGINX_VHOST")，配置检查通过并已 reload" "nginx snippet attached to $(basename "$NGINX_VHOST")，config check passed and reloaded")"
      else
        "$NGINX_BIN" -t 2>&1 | tail -3
        bad "$(LV "nginx 配置检查失败，已回滚" "nginx config check failed, rolled back")"
        _vsafe=$(printf '%s' "$(readlink -f "$NGINX_VHOST")" | sed 's#^/##; s#/#_#g')
        _msafe=$(printf '%s' "$(readlink -f "$NGINX_MAIN")" | sed 's#^/##; s#/#_#g')
        cp -f "$(ls -t "$HP_BACKUP_DIR/$_vsafe.hp-bak-"* 2>/dev/null | head -1)" "$NGINX_VHOST" 2>/dev/null
        cp -f "$(ls -t "$HP_BACKUP_DIR/$_msafe.hp-bak-"* 2>/dev/null | head -1)" "$NGINX_MAIN" 2>/dev/null
      fi
    else
      bad "$(LV "nginx 片段插入失败（结构不识别），请手工在 server{} 里 include $DIR/nginx/server_include.conf;" "could not insert the snippet (unknown structure); add include $DIR/nginx/server_include.conf; inside server{} by hand")"
    fi
  fi
else
  step "$(LV "7/8 接入 nginx（已跳过）" "7/8 nginx hookup (skipped)")"
  info "$(LV "只有 SSH 蜜罐与控制台后端（127.0.0.1:$PANEL_PORT）" "SSH honeypot and console backend only (127.0.0.1:$PANEL_PORT)")"
fi

# ---------- 日志轮转 ----------
cat > "/etc/logrotate.d/honeypot$SUF" <<EOF
$LOG_DIR/*.log {
    size 50M
    rotate 3
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF

# ---------- 自检 ----------
step "$(LV "8/8 自检" "8/8 Self-check")"
svc_active() { systemctl is-active "$1" 2>/dev/null | grep -q '^active$'; }
svc_active "$UNIT_SSH" && ok "$(LV "$UNIT_SSH 运行中" "$UNIT_SSH is running")" || bad "$(LV "$UNIT_SSH 未运行（journalctl -u $UNIT_SSH -n 30）" "$UNIT_SSH is not running (journalctl -u $UNIT_SSH -n 30)")"
svc_active "$UNIT_PANEL" && ok "$(LV "$UNIT_PANEL 运行中" "$UNIT_PANEL is running")" || bad "$(LV "$UNIT_PANEL 未运行（journalctl -u $UNIT_PANEL -n 30）" "$UNIT_PANEL is not running (journalctl -u $UNIT_PANEL -n 30)")"
port_busy "$SSH_PORT" && ok "$(LV "端口 $SSH_PORT 已监听" "port $SSH_PORT is listening")" || bad "$(LV "端口 $SSH_PORT 未监听" "port $SSH_PORT is not listening")"
port_busy "$PANEL_PORT" && ok "$(LV "端口 $PANEL_PORT 已监听" "port $PANEL_PORT is listening")" || bad "$(LV "端口 $PANEL_PORT 未监听" "port $PANEL_PORT is not listening")"
hp_fw_report "$SSH_PORT"

banner=$($PY - "$SSH_PORT" <<'PYEOF' 2>/dev/null
import socket, sys
try:
    s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=6)
    print(s.recv(200).decode('utf-8', 'replace').strip())
    s.close()
except Exception:
    print('')
PYEOF
)
case "$banner" in SSH-2.0-*) ok "$(LV "SSH 握手正常：$banner" "SSH handshake fine: $banner")" ;; *) bad "$(LV "SSH 蜜罐没吐出 banner（$banner）" "the SSH honeypot returned no banner ($banner)")" ;; esac

page_code=$($PY - "http://$PANEL_BIND:$PANEL_PORT/" <<'PYEOF' 2>/dev/null
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=8) as r:
        print(r.status)
except Exception:
    print(0)
PYEOF
)
[ "$page_code" = "200" ] && ok "$(LV "控制台页面 HTTP 200" "console page HTTP 200")" || bad "$(LV "控制台页面返回 $page_code" "console page returned $page_code")"

login_test=$($PY - "$ADMIN_USER" "${KEEP_USER:-0}" "http://$PANEL_BIND:$PANEL_PORT" "${ADMIN_PASS:-}" <<'PYEOF' 2>/dev/null
import json, sys, urllib.request
user, keep, base, pw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def post(body):
    req = urllib.request.Request(base + '/api/login', data=json.dumps(body).encode(),
                                 method='POST', headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read()), (r.headers.get('Set-Cookie') or '')
try:
    if keep == '1':
        print('SKIP')
        sys.exit()
    body, sc = post({'u': user, 'p': pw})
    if not body.get('ok'):
        print('ERR:login rejected')
        sys.exit()
    ck = sc.split(';')[0]
    if not ck:
        print('ERR:no cookie')
        sys.exit()
    try:
        post({'u': user, 'p': 'x' * 3})
        print('ERR:wrong password accepted')
        sys.exit()
    except Exception:
        pass
    try:
        urllib.request.urlopen(base + '/api/summary', timeout=8)
        print('ERR:unauthenticated access allowed')
        sys.exit()
    except Exception:
        pass
    req2 = urllib.request.Request(base + '/api/summary', headers={'Cookie': ck})
    with urllib.request.urlopen(req2, timeout=10) as r:
        d = json.loads(r.read())
    print('OK' if d.get('ok') else 'ERR:summary failed')
except Exception as e:
    print('ERR:%s' % e)
PYEOF
)
case "$login_test" in
  OK) ok "$(LV "控制台登录 + 接口鉴权正常" "console login and API auth work")" ;;
  SKIP) info "$(LV "账号已存在，跳过登录自检" "account already exists; skipping the login check")" ;;
  *) bad "$(LV "控制台登录自检失败：" "console login check failed: ")$login_test" ;;
esac

# ---------- 控制台入口链路校验（自检盲区：面板本机 200 不代表 nginx 那层通了）----------
ENTRY_OK=""; ENTRY_CHECKED=0
if [ -f "$DIR/nginx/attached" ] && [ -n "$DOMAIN" ]; then
  if [ "${CUSTOM_MAIN:-0}" = "1" ]; then
    info "$(LV "自定义主配置：未 reload 生产 nginx，跳过 $PANEL_PATH/ 反代校验（手动 reload 后自行访问）" "custom main config: production nginx not reloaded, skipping the $PANEL_PATH/ proxy check (open it yourself after reloading)")"
  else
    ENTRY_CHECKED=1
    entry_code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 6 -H "Host: $DOMAIN" "http://127.0.0.1:$IP_LISTEN_PORT$PANEL_PATH/" 2>/dev/null)
    case "$entry_code" in
      200)
        ok "$(LV "控制台入口经 nginx 可达（$PANEL_PATH/ → 127.0.0.1:$PANEL_PORT）" "console entry reachable through nginx ($PANEL_PATH/ → 127.0.0.1:$PANEL_PORT)")"
        ENTRY_OK=1 ;;
      301|302|307|308)
        https_code=""
        if [ "$IS_IP" != "1" ]; then
          https_code=$(curl --noproxy '*' -sk -o /dev/null -w '%{http_code}' --max-time 6 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN$PANEL_PATH/" 2>/dev/null)
        fi
        if [ "$https_code" = "200" ]; then
          ok "$(LV "控制台入口经 nginx 可达（站点强制 https，入口走 https://$DOMAIN$PANEL_PATH/）" "console entry reachable through nginx (site forces https, use https://$DOMAIN$PANEL_PATH/)")"
          ENTRY_OK=1
        else
          warn "$(LV "http 访问被站点跳 https（$entry_code），入口应用 https://$DOMAIN$PANEL_PATH/；https 本地校验未通过（$https_code）" "the site redirects http to https ($entry_code); use https://$DOMAIN$PANEL_PATH/; local https check failed ($https_code)")"
        fi ;;
      *)
        bad "$(LV "经 nginx 访问 $PANEL_PATH/ 返回 $entry_code —— 公网入口会是 404" "nginx returned $entry_code for $PANEL_PATH/ — the public entry would be a 404")"
        warn "$(LV "  同 Host 访问站点根 → " "  same Host, site root → ")$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $DOMAIN" "http://127.0.0.1:$IP_LISTEN_PORT/" 2>/dev/null)"
        if [ -n "${FRONT_PROC:-}" ] && ! printf '%s' "$FRONT_PROC" | grep -q nginx; then
          warn "$(LV "  端口 $IP_LISTEN_PORT 前面是 $FRONT_PROC，请求根本到不了 nginx" "  port $IP_LISTEN_PORT is fronted by $FRONT_PROC; requests never reach nginx")"
        fi
        if [ "$IS_IP" = "1" ]; then
          warn "$(LV "  按 IP 访问靠监听该端口的 default_server 兜底；没有 default_server 时请求会落到别的 server 块" "  bare-IP access relies on a default_server on that port; without one requests land on another server block")"
        fi
        warn "$(LV "  解法：用域名重跑（--domain 你的域名），或 --vhost 指定真正接收这些请求的配置文件" "  fix: rerun with your domain (--domain), or point --vhost at the file that actually receives these requests")" ;;
    esac
  fi
fi

if [ "$WITH_FIREWALL" = "yes" ]; then
  if ipset list "$SET" >/dev/null 2>&1; then ok "$(LV "ipset $SET 存在" "ipset $SET exists")"; else bad "$(LV "ipset $SET 不存在" "ipset $SET missing")"; fi
  if iptables -C INPUT -m set --match-set "$SET" src -m comment --comment "$CHAIN" -j DROP 2>/dev/null; then
    ok "$(LV "iptables 封禁跳转存在" "iptables ban jump present")"
  else
    warn "$(LV "iptables 封禁跳转不在（可能是 nft 后端），只影响拦截不影响记录" "iptables ban jump missing (likely an nft backend); affects blocking only, not logging")"
  fi
fi

# ---------- 收尾 ----------
# 把管理脚本落到实例目录，一条命令装完的人也能本地卸载
for f in install.sh uninstall.sh; do
  if [ -f "$KIT_DIR/$f" ]; then install -m 755 "$KIT_DIR/$f" "$DIR/$f" 2>/dev/null || true; fi
done

step "$(LV "完成" "Done")"
say "$(LV "  实例        : " "  instance    : ")$INST"
say "$(LV "  安装目录    : " "  directory   : ")$DIR"
say "$(LV "  卸载命令    : " "  uninstall   : ")bash $DIR/uninstall.sh --yes"
say "$(LV "  SSH 蜜罐    : " "  ssh honeypot: ")0.0.0.0:$SSH_PORT"
say "$(LV "  控制台后端  : " "  panel bind  : ")$PANEL_BIND:$PANEL_PORT"
if [ -n "$DOMAIN" ] && [ "$WITH_NGINX" != "no" ]; then
  if [ "$IS_IP" = "1" ]; then
    say "$(LV "  控制台入口  : http://$DOMAIN$PANEL_PATH/  （IP 访问只能走 HTTP，证书签不到 IP）" "  console     : http://$DOMAIN$PANEL_PATH/  (bare IP is HTTP only, no certificate)")"
  else
    say "$(LV "  控制台入口  : " "  console     : ")https://$DOMAIN$PANEL_PATH/"
  fi
  if [ "${ENTRY_CHECKED:-0}" = "1" ] && [ "${ENTRY_OK:-}" != "1" ]; then
    say "$(LV "              ^ 未通过入口校验，先看上面 [失败]/[注意] 的提示再访问" "              ^ entry check did not pass; read the [FAIL]/[warn] notes above first")"
  fi
fi
if [ "${KEEP_USER:-0}" = "1" ]; then
  say "$(LV "  控制台账号  : $ADMIN_USER（密码沿用原有）" "  console user: $ADMIN_USER (password unchanged)")"
else
  say "$(LV "  控制台账号  : " "  console user: ")$ADMIN_USER"
  say "$(LV "  控制台密码  : " "  console pass: ")$ADMIN_PASS"
  say "  ${C_WARN}$(LV "请立刻保存上面的密码，脚本不在别处留存明文" "save this password now; the script keeps no plaintext copy anywhere")${C_END}"
fi
say ""
say "$(LV "  通过 $PASS_N 项，失败 $FAIL_N 项" "  $PASS_N passed, $FAIL_N failed")"
if [ "$FAIL_N" -gt 0 ]; then
  say "$(LV "  有失败项，按上面的提示排查；服务日志：journalctl -u $UNIT_SSH -n 50" "  some checks failed; see the notes above. Service log: journalctl -u $UNIT_SSH -n 50")"
  exit 1
fi
if [ "$HP_FW_STATE" = "blocked" ]; then
  say "$(LV "  下一步 1：" "  next 1: ")$(LV "本地 $HP_FW_TOOL 还没放行 $SSH_PORT/tcp，先执行：$HP_FW_HINT" "local $HP_FW_TOOL still blocks $SSH_PORT/tcp; run: $HP_FW_HINT")"
else
  say "$(LV "  下一步 1：" "  next 1: ")$(LV "去云控制台安全组放行 TCP $SSH_PORT 的入方向（本机防火墙已放行）" "allow TCP $SSH_PORT inbound in your cloud security group (the local firewall is fine)")"
fi
if [ -z "$DOMAIN" ] || [ "$WITH_NGINX" = "no" ]; then
  say "$(LV "  下一步 2：控制台现在只能本机访问。要挂到网站上（自动配 nginx 并给出 /honeypot/ 入口），" "  next 2: the console is local-only right now. To mount it on your site (auto nginx + /honeypot/ entry),")"
  say "$(LV "            带域名重跑一次即可，已装的部分会原地复用、日志和账号都不丢：" "            rerun once with your domain; the installed parts are reused, logs and account kept:")"
  say "$(LV "            curl -fsSL <安装器地址> | sudo bash -s -- --domain 你的域名" "            curl -fsSL <installer-url> | sudo bash -s -- --domain your.domain")"
fi
exit 0
