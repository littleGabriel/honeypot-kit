#!/usr/bin/env bash
# honeypot-kit 卸载：只删自己装的东西，不动别人的配置
# 用法：sudo bash uninstall.sh [--name <实例名>] [--keep-data] [--yes]
set -uo pipefail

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
LV() { if [ "$HP_LANG" = "en" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

INST="default"
INST_SET=0
KEEP=0
YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --name) INST="${2:-}"; INST_SET=1; shift 2 ;;
    --name=*) INST="${1#*=}"; INST_SET=1; shift ;;
    --keep-data) KEEP=1; shift ;;
    --yes|-y) YES=1; shift ;;
    --lang) HP_LANG="${2:-}"; shift 2 ;;
    --lang=*) HP_LANG="${1#*=}"; shift ;;
    -h|--help) echo "$(LV "用法: uninstall.sh [--name 实例] [--keep-data] [--lang zh|en] [--yes]" "usage: uninstall.sh [--name instance] [--keep-data] [--lang zh|en] [--yes]")"; exit 0 ;;
    *) echo "$(LV "未知参数：$1" "unknown option: $1")"; exit 2 ;;
  esac
done

[ "$(id -u)" = "0" ] || { echo "$(LV "请用 root 运行" "run as root")"; exit 1; }

# 没指定 --name 就自己找已安装的实例，省得记实例名
if [ "$INST_SET" != "1" ]; then
  found=$(ls -1 /etc/honeypot/*.json 2>/dev/null | sed 's#.*/##' | grep -v '\.user\.json$' | sed 's#\.json$##' | sort)
  n=$(printf '%s\n' "$found" | grep -c . || true)
  if [ "$n" = "1" ]; then
    INST="$found"; echo "$(LV "已找到实例：$INST" "found instance: $INST")"
  elif [ "$n" = "0" ]; then
    echo "$(LV "没找到已安装的实例（/etc/honeypot/ 下没有配置）。" "no installed instance found (nothing under /etc/honeypot/).")"
    echo "$(LV "残留目录：" "leftover directories:")"; ls -d /opt/honeypot* 2>/dev/null || echo "$(LV "  无" "  none")"
    exit 1
  else
    echo "$(LV "装了多套，请用 --name 指定要卸哪一套：" "several are installed; pick one with --name:")"
    printf '  %s\n' $found
    echo "$(LV "例：sudo bash uninstall.sh --name " "e.g.: sudo bash uninstall.sh --name ")${found%%$'\n'*} --yes"
    exit 1
  fi
fi

if [ "$INST" = "default" ]; then SUF=""; else SUF="-$INST"; fi
DIR="/opt/honeypot$SUF"
LOG_DIR="/var/log/honeypot$SUF"
STATE_DIR="/var/lib/honeypot$SUF"
ETC_DIR="/etc/honeypot"
CONF="$ETC_DIR/$INST.json"
UNIT_SSH="honeypot-ssh$SUF.service"
UNIT_PANEL="honeypot-panel$SUF.service"
UNIT_GUARD="honeypot-guard$SUF.service"
UNIT_TIMER="honeypot-guard$SUF.timer"
SET="hp$(printf '%s' "$SUF" | tr '-' '_')"
CHAIN="HONEYPOT$(printf '%s' "$SUF" | tr '-' '_' | tr 'a-z' 'A-Z')"

echo "$(LV "将卸载实例：" "uninstalling instance: ")$INST"
if [ "$YES" != "1" ]; then
  printf '%s' "$(LV "确认卸载？[y/N]: " "confirm uninstall? [y/N]: ")"
  read -r a
  case "$a" in y|Y|yes|YES) ;; *) echo "$(LV "已取消" "cancelled")"; exit 0 ;; esac
fi

echo "== $(LV "1/5 停服务" "1/5 stop services") =="
for u in "$UNIT_TIMER" "$UNIT_GUARD" "$UNIT_SSH" "$UNIT_PANEL"; do
  systemctl stop "$u" >/dev/null 2>&1 || true
  systemctl disable "$u" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$u"
  echo "$(LV "  已移除 " "  removed ")$u"
done
systemctl daemon-reload >/dev/null 2>&1 || true

echo "== $(LV "2/5 撤 nginx" "2/5 detach nginx") =="
NGINX_MAIN="$(sed -n '1p' "$DIR/nginx/attached" 2>/dev/null)"
NGINX_VHOST="$(sed -n '2p' "$DIR/nginx/attached" 2>/dev/null)"
if [ -n "$NGINX_MAIN" ] || [ -n "$NGINX_VHOST" ]; then
  PY=$(command -v python3 || command -v python)
  if [ -n "$PY" ]; then
    "$PY" "$DIR/lib/nginx_attach.py" detach --main "$NGINX_MAIN" --vhost "$NGINX_VHOST" 2>/dev/null || true
  fi
  if [ -x /www/server/nginx/sbin/nginx ]; then NGINX_BIN=/www/server/nginx/sbin/nginx
  else NGINX_BIN=$(command -v nginx || true); fi
  if [ -n "$NGINX_BIN" ]; then
    if "$NGINX_BIN" -t >/dev/null 2>&1; then
      "$NGINX_BIN" -s reload >/dev/null 2>&1 || true
      echo "$(LV "  nginx 配置检查通过并已 reload" "  nginx config check passed and reloaded")"
    else
      echo "$(LV "  [注意] nginx 配置检查失败，请手工核对 $NGINX_VHOST" "  [warn] nginx config check failed; check $NGINX_VHOST by hand")"
    fi
  fi
fi

echo "== $(LV "3/5 撤封禁规则" "3/5 remove ban rules") =="
if command -v iptables >/dev/null 2>&1; then
  while iptables -C INPUT -m set --match-set "$SET" src -m comment --comment "$CHAIN" -j DROP 2>/dev/null; do
    iptables -D INPUT -m set --match-set "$SET" src -m comment --comment "$CHAIN" -j DROP 2>/dev/null || break
  done
fi
if command -v ipset >/dev/null 2>&1; then
  # 先清成员再销毁；内核偶尔因引用未释放导致第一次失败，重试几次
  ipset flush "$SET" >/dev/null 2>&1 || true
  for i in 1 2 3 4 5; do
    ipset destroy "$SET" >/dev/null 2>&1 && break
    ipset list "$SET" >/dev/null 2>&1 || break
    sleep 1
  done
  if ipset list "$SET" >/dev/null 2>&1; then
    echo "$(LV "  [注意] ipset $SET 仍存在（可能被其它规则引用）：ipset list $SET 查看后手工 ipset destroy $SET" "  [warn] ipset $SET still exists (referenced elsewhere?): check with ipset list $SET, then ipset destroy $SET")"
  fi
fi
rm -f "/etc/logrotate.d/honeypot$SUF"
echo "$(LV "  已移除 iptables 跳转 / ipset / logrotate" "  removed iptables jump / ipset / logrotate")"

echo "== $(LV "4/5 删文件" "4/5 remove files") =="
rm -rf "$DIR" "/etc/honeypot/$INST.json" "/etc/honeypot/$INST.env" "/etc/honeypot/$INST.user.json"
if [ "$KEEP" = "1" ]; then
  echo "$(LV "  保留数据目录 $LOG_DIR $STATE_DIR（--keep-data）" "  kept data dirs $LOG_DIR $STATE_DIR (--keep-data)")"
else
  rm -rf "$LOG_DIR" "$STATE_DIR"
  echo "$(LV "  已删除 " "  deleted ")$DIR $LOG_DIR $STATE_DIR"
fi

echo "== $(LV "5/5 完成" "5/5 done") =="
echo "$(LV "实例 $INST 已卸载" "instance $INST uninstalled")"
