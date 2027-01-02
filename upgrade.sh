#!/usr/bin/env bash
# honeypot-kit 升级：换掉程序文件，保留配置、账号、日志
# 用法：sudo bash upgrade.sh [--name <实例名>]
set -uo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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
while [ $# -gt 0 ]; do
  case "$1" in
    --name) INST="$2"; shift 2 ;;
    --name=*) INST="${1#*=}"; shift ;;
    --lang) HP_LANG="${2:-}"; shift 2 ;;
    --lang=*) HP_LANG="${1#*=}"; shift ;;
    *) echo "$(LV "未知参数：$1" "unknown option: $1")"; exit 2 ;;
  esac
done
[ "$(id -u)" = "0" ] || { echo "$(LV "请用 root 运行" "run as root")"; exit 1; }
[ "$INST" = "default" ] && SUF="" || SUF="-$INST"
DIR="/opt/honeypot$SUF"
UNIT_SSH="honeypot-ssh$SUF.service"
UNIT_PANEL="honeypot-panel$SUF.service"
CONF="/etc/honeypot/$INST.json"
[ -f "$CONF" ] || { echo "$(LV "找不到 $CONF，实例 $INST 没装过" "no $CONF: instance $INST was never installed")"; exit 1; }

TS=$(date +%Y%m%d%H%M%S)
mkdir -p "$DIR/backup-$TS"
cp -a "$DIR/bin" "$DIR/web" "$DIR/backup-$TS/" 2>/dev/null || true
echo "$(LV "已备份到 " "backed up to ")$DIR/backup-$TS"

install -m 0755 "$KIT_DIR/bin/sshpot.py" "$DIR/bin/sshpot.py"
install -m 0755 "$KIT_DIR/bin/panel.py"  "$DIR/bin/panel.py"
install -m 0755 "$KIT_DIR/lib/nginx_attach.py" "$DIR/lib/nginx_attach.py"
install -m 0644 "$KIT_DIR/web/index.html" "$DIR/web/index.html"
cp -f "$KIT_DIR/VERSION" "$DIR/VERSION" 2>/dev/null || true

# 配置里的版本号同步
python3 - "$CONF" "$(cat "$KIT_DIR/VERSION")" <<'PYEOF' || true
import json, sys
p, v = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(p))
    d['version'] = v.strip()
    json.dump(d, open(p, 'w'), ensure_ascii=False, indent=2)
except Exception as e:
    print('版本号更新失败：%s' % e)
PYEOF

systemctl restart "$UNIT_SSH" "$UNIT_PANEL" || { echo "$(LV "重启失败，可从 $DIR/backup-$TS 回滚" "restart failed; roll back from $DIR/backup-$TS")"; exit 1; }
sleep 2
echo "== $(LV "自检" "self-check") =="
FAIL=0
for u in "$UNIT_SSH" "$UNIT_PANEL"; do
  if systemctl is-active "$u" | grep -q '^active$'; then echo "$(LV "  [通过] $u 运行中" "  [ok] $u running")"; else echo "$(LV "  [失败] $u 未运行" "  [FAIL] $u not running")"; FAIL=1; fi
done
if command -v curl >/dev/null 2>&1; then
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(python3 -c "import json;print(json.load(open('$CONF'))['panel_port'])")/" || echo 0)
  [ "$code" = "200" ] && echo "$(LV "  [通过] 面板页面 200" "  [ok] panel page 200")" || { echo "$(LV "  [失败] 面板页面 " "  [FAIL] panel page ")$code"; FAIL=1; }
fi
[ "$FAIL" = "0" ] && echo "$(LV "升级完成，配置与日志未改动" "upgrade done; config and logs untouched")" || exit 1
