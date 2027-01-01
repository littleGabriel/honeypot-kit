#!/usr/bin/env bash
# 蜜罐判定与封禁（由 systemd timer 每 2 分钟触发；配置来自 /etc/honeypot/<实例>.env）
# 设计要点：
#   1) 只记「不可能来自正常用户」的请求：HTTP 蜜罐命中 + SSH 蜜罐认证尝试
#   2) 同一 IP 7 天内累计 3 次 → ipset 封 6 小时（ipset 自带 timeout 自动解封）
#   3) 白名单、内网、回环永不封；放 DISABLE 文件可整体停用
set -u

ENV_FILE="@@ENV_FILE@@"
# shellcheck disable=SC1090
. "$ENV_FILE"

mkdir -p "$HP_STATE"
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ipset / iptables 自愈（机器重启后 ipset 会清空）
if command -v ipset >/dev/null 2>&1; then
  ipset create "$HP_SET" hash:ip timeout 0 -exist 2>/dev/null || true
  if command -v iptables >/dev/null 2>&1; then
    cnt=$(iptables -S INPUT 2>/dev/null | grep -c -- "--comment $HP_CHAIN")
    if [ "${cnt:-0}" -eq 0 ]; then
      iptables -I INPUT -m set --match-set "$HP_SET" src -m comment --comment "$HP_CHAIN" -j DROP >/dev/null 2>&1 || true
    elif [ "${cnt:-0}" -gt 1 ]; then
      i=1
      while [ "$i" -lt "$cnt" ]; do
        iptables -D INPUT -m set --match-set "$HP_SET" src -m comment --comment "$HP_CHAIN" -j DROP >/dev/null 2>&1 || break
        i=$((i + 1))
      done
    fi
  fi
fi

touch "$HP_WL" "$HP_HITS" "$HP_BANS"
[ -f "$HP_DISABLE" ] && exit 0

is_edge() {
  case "$1" in
    211.100.8.*|211.100.9.*) return 0 ;;
  esac
  return 1
}

in_wl() {
  [ "$1" = "127.0.0.1" ] && return 0
  [ "$1" = "::1" ] && return 0
  while read -r w; do
    [ -z "$w" ] && continue
    case "$w" in \#*) continue ;; esac
    [ "$w" = "$1" ] && return 0
    case "$w" in
      */*)
        if command -v grepcidr >/dev/null 2>&1; then
          printf '%s\n' "$1" | grepcidr "$w" >/dev/null 2>&1 && return 0
        fi
        ;;
    esac
  done < "$HP_WL"
  return 1
}

consider_ban() {
  ip="$1"; host="$2"; meth="$3"; detail="$4"; ua="$5"
  [ -z "$ip" ] && return 0
  case "$ip" in -*|"") return 0 ;; esac
  is_edge "$ip" && return 0
  case "$ip" in
    127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|::1|0.0.0.0) return 0 ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\t0\t%s\t-\n' "$ip" "$(date +%s)" "$host" "$meth" "$detail" "$ua" >> "$HP_HITS"
  in_wl "$ip" && return 0
  cnt=$(grep -c "^$ip"$'\t' "$HP_HITS" 2>/dev/null || printf 0)
  if [ "${cnt:-0}" -ge "${HP_THRESH:-3}" ]; then
    if ! ipset test "$HP_SET" "$ip" 2>/dev/null; then
      if ipset add "$HP_SET" "$ip" timeout "${HP_BAN_SEC:-21600}" 2>/dev/null; then
        printf '%s\t%s\t%s\t%s\n' "$(date -Is)" "$ip" "${HP_BAN_SEC:-21600}" "$detail" >> "$HP_BANS"
      fi
    fi
  fi
}

# ===== 1) HTTP 蜜罐 =====
if [ -f "$HP_HONEY_LOG" ]; then
  size=$(stat -c%s "$HP_HONEY_LOG" 2>/dev/null || printf 0)
  off=$(cat "$HP_STATE/last_offset" 2>/dev/null || printf 0)
  [ "${off:-0}" -gt "$size" ] && off=0
  if [ "$off" -lt "$size" ]; then
    tail -c +"$((off + 1))" "$HP_HONEY_LOG" | head -c 4000000 > "$HP_STATE/new.log" 2>/dev/null
    newsize=$(stat -c%s "$HP_STATE/new.log" 2>/dev/null || printf 0)
    printf '%s\n' "$((off + newsize))" > "$HP_STATE/last_offset"
    # 日志字段：time|remote|xff|host|method|uri|status|bytes|"ua"|"ref"|body
    while IFS='|' read -r t rem xff host meth uri st byt ua ref body; do
      ip="$rem"
      if is_edge "$rem" && [ -n "${xff:-}" ] && [ "$xff" != "-" ]; then
        ip=$(printf '%s' "$xff" | cut -d, -f1 | tr -d ' ')
      fi
      consider_ban "$ip" "$host" "$meth" "$uri" "$ua"
    done < "$HP_STATE/new.log"
  fi
fi

# ===== 2) SSH 蜜罐 =====
if [ -f "$HP_SSH_LOG" ]; then
  ssize=$(stat -c%s "$HP_SSH_LOG" 2>/dev/null || printf 0)
  soff=$(cat "$HP_STATE/ssh_offset" 2>/dev/null || printf 0)
  [ "${soff:-0}" -gt "$ssize" ] && soff=0
  if [ "$soff" -lt "$ssize" ]; then
    tail -c +"$((soff + 1))" "$HP_SSH_LOG" | tail -n 20000 > "$HP_STATE/ssh_new.log" 2>/dev/null
    printf '%s\n' "$ssize" > "$HP_STATE/ssh_offset"
    "@@PY@@" - "$HP_STATE/ssh_new.log" > "$HP_STATE/ssh_auth.tsv" <<'PYEOF'
import json, sys
p = sys.argv[1]
for line in open(p, 'rb'):
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line.decode('utf-8', 'replace'))
    except Exception:
        continue
    if d.get('event') != 'auth':
        continue
    if (d.get('method') or '') == 'none':
        continue
    ip = (d.get('ip') or '').strip()
    if not ip:
        continue
    user = (d.get('user') or '')[:40].replace('\t', ' ')
    pw = (d.get('password') or '')[:40].replace('\t', ' ')
    meth = d.get('method') or ''
    ua = (d.get('client') or '')[:80].replace('\t', ' ')
    print('%s\tSSH-%s\tuser=%s pass=%s\t%s' % (ip, meth, user, pw, ua))
PYEOF
    while IFS=$'\t' read -r ip meth detail ua; do
      [ -z "${ip:-}" ] && continue
      consider_ban "$ip" "sshpot" "$meth" "$detail" "$ua"
    done < "$HP_STATE/ssh_auth.tsv"
  fi
fi

# hits 只保留最近 7 天
awk -v now="$(date +%s)" -F'\t' '($2+604800)>now' "$HP_HITS" > "$HP_HITS.tmp" 2>/dev/null \
  && mv "$HP_HITS.tmp" "$HP_HITS"
exit 0
