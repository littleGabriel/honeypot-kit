#!/usr/bin/env bash
# honeypot-kit 升级：换掉程序文件，保留配置、账号、日志
# 用法：sudo bash upgrade.sh [--name <实例名>]
set -uo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INST="default"
while [ $# -gt 0 ]; do
  case "$1" in
    --name) INST="$2"; shift 2 ;;
    --name=*) INST="${1#*=}"; shift ;;
    *) echo "未知参数：$1"; exit 2 ;;
  esac
done
[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }
[ "$INST" = "default" ] && SUF="" || SUF="-$INST"
DIR="/opt/honeypot$SUF"
UNIT_SSH="honeypot-ssh$SUF.service"
UNIT_PANEL="honeypot-panel$SUF.service"
CONF="/etc/honeypot/$INST.json"
[ -f "$CONF" ] || { echo "找不到 $CONF，实例 $INST 没装过"; exit 1; }

TS=$(date +%Y%m%d%H%M%S)
mkdir -p "$DIR/backup-$TS"
cp -a "$DIR/bin" "$DIR/web" "$DIR/backup-$TS/" 2>/dev/null || true
echo "已备份到 $DIR/backup-$TS"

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

systemctl restart "$UNIT_SSH" "$UNIT_PANEL" || { echo "重启失败，可从 $DIR/backup-$TS 回滚"; exit 1; }
sleep 2
echo "== 自检 =="
FAIL=0
for u in "$UNIT_SSH" "$UNIT_PANEL"; do
  if systemctl is-active "$u" | grep -q '^active$'; then echo "  [通过] $u 运行中"; else echo "  [失败] $u 未运行"; FAIL=1; fi
done
if command -v curl >/dev/null 2>&1; then
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(python3 -c "import json;print(json.load(open('$CONF'))['panel_port'])")/" || echo 0)
  [ "$code" = "200" ] && echo "  [通过] 面板页面 200" || { echo "  [失败] 面板页面 $code"; FAIL=1; }
fi
[ "$FAIL" = "0" ] && echo "升级完成，配置与日志未改动" || exit 1
