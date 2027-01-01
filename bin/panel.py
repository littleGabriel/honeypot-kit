#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""蜜罐控制台后端（独立版）

特点：
  * 只用 Python 标准库，不依赖 mysql / flask / 任何 pip 包
  * 默认只监听 127.0.0.1，由 nginx 反代到 https://站点/honeypot/
  * 自带账号库（PBKDF2-HMAC-SHA256）+ HttpOnly 会话 Cookie，另支持 Basic 方便 curl
  * 所有路径、端口、服务名都从 /etc/honeypot/config.json 读取
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get('HP_CONFIG', '/etc/honeypot/config.json')
with open(CONFIG_PATH) as _cf:
    CFG = json.load(_cf)

BASE = CFG['install_dir']
STATE = CFG['state_dir']
HONEY = CFG['http_log']
SSHLOG = CFG['ssh_log']
HITS = os.path.join(STATE, 'hits.tsv')
BANS = os.path.join(STATE, 'banned.tsv')
DISABLE = os.path.join(BASE, 'DISABLE')
WL = CFG['whitelist']
SET = CFG['ipset']
BIND = (CFG.get('panel_bind') or '127.0.0.1', int(CFG['panel_port']))

WEB_INDEX = os.path.join(CFG['web_dir'], 'index.html')
USER_FILE = CFG['user_file']
SESS_FILE = os.path.join(STATE, 'sessions.json')
COOKIE = CFG.get('cookie_name') or 'hp_sess'
SESS_TTL = int(CFG.get('session_ttl') or 8 * 3600)
COOKIE_SECURE = bool(CFG.get('https'))
UNIT_SSH = CFG['unit_ssh']
UNIT_PANEL = CFG['unit_panel']
NGINX_UNIT = CFG.get('nginx_unit') or 'nginx'

IP_RE = re.compile(r'^[0-9a-fA-F:.]{3,45}$')
TOKEN_RE = re.compile(r'^[A-Za-z0-9_.\-]{8,128}$')

GEO_CACHE = os.path.join(STATE, 'ipgeo.json')
GEO_TTL = 30 * 86400
GEO_BAD_TTL = 15 * 60

_GEO_MEM = {}
_GEO_LOCK = threading.Lock()
_GEO_LOADED = [False]
_SESS_LOCK = threading.Lock()

PBK_ITER = 200000
_LOGIN_FAIL = {}
_LOGIN_LOCK = threading.Lock()


# ---------- 小工具 ----------
def _load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path, obj, mode=0o600):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def pw_hash(pw, salt_hex, it=PBK_ITER):
    return hashlib.pbkdf2_hmac('sha256', str(pw).encode('utf-8'), bytes.fromhex(salt_hex), int(it)).hex()


def _user_rec():
    d = _load_json(USER_FILE, None)
    if not isinstance(d, dict) or not d.get('hash'):
        return None
    return d


def check_credentials(user, pw):
    d = _user_rec()
    if not d:
        return False
    if not hmac.compare_digest(str(user or ''), str(d.get('user') or '')):
        return False
    calc = pw_hash(pw or '', d.get('salt') or '', d.get('iter') or PBK_ITER)
    return hmac.compare_digest(calc, d.get('hash') or '')


# ---------- 会话 ----------
def _sess_all():
    d = _load_json(SESS_FILE, {})
    if not isinstance(d, dict):
        d = {}
    now = time.time()
    return {k: v for k, v in d.items() if isinstance(v, dict) and float(v.get('exp') or 0) > now}


def new_session(ua=''):
    tok = secrets.token_urlsafe(32)
    with _SESS_LOCK:
        d = _sess_all()
        d[tok] = {'exp': time.time() + SESS_TTL, 'ua': (ua or '')[:120]}
        _save_json(SESS_FILE, d)
    return tok


def session_ok(tok):
    if not tok or not TOKEN_RE.match(tok):
        return False
    with _SESS_LOCK:
        d = _sess_all()
    v = d.get(tok)
    if not v:
        return False
    if v['exp'] - time.time() < SESS_TTL - 600:
        with _SESS_LOCK:
            d = _sess_all()
            d[tok] = {'exp': time.time() + SESS_TTL, 'ua': v.get('ua', '')}
            _save_json(SESS_FILE, d)
    return True


def drop_session(tok):
    if not tok:
        return
    with _SESS_LOCK:
        d = _sess_all()
        if tok in d:
            del d[tok]
            _save_json(SESS_FILE, d)


def cookie_token(hdr):
    for part in (hdr or '').split(';'):
        part = part.strip()
        if '=' not in part:
            continue
        k, v = part.split('=', 1)
        if k.strip() == COOKIE:
            return v.strip().strip('"')
    return ''


def basic_ok(hdr):
    if not hdr or not hdr.lower().startswith('basic '):
        return False
    try:
        raw = base64.b64decode(hdr.split(None, 1)[1].strip()).decode('utf-8', 'replace')
        u, p = raw.split(':', 1)
    except Exception:
        return False
    return check_credentials(u, p)




def login_allowed(ip, reset=False):
    """同一来源 5 分钟内最多 8 次失败"""
    now = time.time()
    with _LOGIN_LOCK:
        for k in list(_LOGIN_FAIL.keys()):
            if now - _LOGIN_FAIL[k][0] > 300:
                del _LOGIN_FAIL[k]
        if reset:
            _LOGIN_FAIL.pop(ip, None)
            return True
        cnt = _LOGIN_FAIL.get(ip, (0, 0))[1]
        return cnt < 8


def login_fail(ip):
    now = time.time()
    with _LOGIN_LOCK:
        cnt = _LOGIN_FAIL.get(ip, (0, 0))[1]
        _LOGIN_FAIL[ip] = (now, cnt + 1)


def sh(args, timeout=12):
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out.decode('utf-8', 'replace'), err.decode('utf-8', 'replace')
    except Exception as e:
        return 1, '', str(e)


def tail_lines(path, n=4000):
    try:
        st = os.stat(path)
        size = st.st_size
        if size == 0:
            return []
        with open(path, 'rb') as f:
            back = min(size, 1024 * 1024)
            f.seek(size - back)
            data = f.read()
        lines = data.split(b'\n')
        if back < size:
            lines = lines[1:]
        return [l.decode('utf-8', 'replace') for l in lines[-n:] if l.strip()]
    except Exception:
        return []


def today():
    return time.strftime('%Y-%m-%d')


def parse_honey(lines):
    out = []
    for ln in lines:
        p = ln.split('|')
        if len(p) < 9:
            continue
        ip = p[1]
        if ip.startswith('211.100.8') or ip.startswith('211.100.9'):
            xff = p[2].split(',')[0].strip()
            if xff and xff != '-':
                ip = xff
        out.append({
            'ts': p[0][:19].replace('T', ' '),
            'kind': 'http',
            'ip': ip,
            'detail': '%s %s' % (p[3], p[4] + ' ' + p[5].split('?')[0]),
            'status': p[6],
            'client': pick_client(p[8:10]),
        })
    return out


def pick_client(fields):
    cands = [f.strip().strip('"') for f in fields if f]
    for c in cands:
        if c and c != '-' and not c.lower().startswith('http'):
            return c[:60]
    return ''


def parse_ssh(lines):
    out = []
    for ln in lines:
        try:
            d = json.loads(ln)
        except Exception:
            continue
        if d.get('event') != 'auth':
            continue
        # 'none' 只是客户端在探测可用认证方式，不算凭据尝试
        if (d.get('method') or '') == 'none':
            continue
        out.append({
            'ts': (d.get('ts') or '')[:19].replace('T', ' '),
            'kind': 'ssh',
            'ip': d.get('ip') or '',
            'detail': 'user=%s pass=%s' % ((d.get('user') or '')[:30], (d.get('password') or '')[:30]),
            'status': d.get('method') or '',
            'client': (d.get('client') or '')[:60],
            'user': d.get('user') or '',
            'pass': d.get('password') or '',
        })
    return out


def banned_ips():
    rc, out, _ = sh(['ipset', 'list', SET])
    res = []
    for ln in out.split('\n'):
        ln = ln.strip()
        if not ln or ':' in ln.split(' ')[0] and 'timeout' not in ln:
            continue
        parts = ln.split()
        if len(parts) >= 1 and (parts[0].count('.') == 3 or ':' in parts[0]):
            if parts[0] in ('Name:', 'Type:', 'Revision:', 'Header:', 'Size', 'References:', 'Number', 'Members:'):
                continue
            ttl = ''
            if 'timeout' in parts:
                try:
                    ttl = parts[parts.index('timeout') + 1]
                except Exception:
                    ttl = ''
            res.append({'ip': parts[0], 'ttl': ttl})
    return res


def hits_top(limit=10):
    cnt = {}
    for ln in tail_lines(HITS, 20000):
        ip = ln.split('\t')[0]
        if not ip:
            continue
        cnt[ip] = cnt.get(ip, 0) + 1
    top = sorted(cnt.items(), key=lambda x: -x[1])[:limit]
    return [{'ip': k, 'n': v} for k, v in top]


def ssh_top(lines, field, limit=8):
    cnt = {}
    for ev in parse_ssh(lines):
        v = ev.get(field) or '-'
        cnt[v] = cnt.get(v, 0) + 1
    return [{'v': k, 'n': v} for k, v in sorted(cnt.items(), key=lambda x: -x[1])[:limit]]


def parse_behavior(lines):
    """把 sshpot.log 里的 shell/cmd/download/close 事件按 sid 聚合成会话"""
    sess = {}
    order = []
    for ln in lines:
        try:
            d = json.loads(ln)
        except Exception:
            continue
        ev = d.get('event')
        if ev not in ('shell', 'cmd', 'download', 'close', 'exec', 'passwd'):
            continue
        sid = d.get('sid') or ''
        if not sid:
            continue
        ts = (d.get('ts') or '')[:19].replace('T', ' ')
        s = sess.get(sid)
        if s is None:
            s = sess[sid] = {
                'sid': sid, 'ip': d.get('ip') or '', 'user': d.get('user') or '',
                'client': (d.get('client') or '')[:60], 'start': ts, 'end': ts,
                'cmds': [], 'downloads': [], 'pwds': [], 'dur': 0,
            }
            order.append(sid)
        if ts and ts > s['end']:
            s['end'] = ts
        if d.get('user') and not s['user']:
            s['user'] = d['user']
        if ev in ('cmd', 'exec'):
            if len(s['cmds']) < 60:
                s['cmds'].append({'ts': ts, 'cmd': (d.get('cmd') or '')[:300]})
        elif ev == 'passwd':
            if len(s['pwds']) < 40:
                s['pwds'].append({
                    'ts': ts, 'stage': d.get('stage') or '', 'passwd': (d.get('passwd') or '')[:120],
                })
        elif ev == 'download':
            if len(s['downloads']) < 40:
                s['downloads'].append({
                    'ts': ts, 'tool': d.get('tool') or '', 'url': (d.get('url') or '')[:300],
                })
        elif ev == 'close':
            try:
                s['dur'] = int(d.get('dur') or 0)
            except Exception:
                s['dur'] = 0
    return [sess[k] for k in order]


def ssh_passwd_events(lines):
    out = []
    for ln in lines:
        try:
            d = json.loads(ln)
        except Exception:
            continue
        if d.get('event') != 'passwd' or (d.get('stage') or '') != 'new':
            continue
        out.append({
            'ts': (d.get('ts') or '')[:19].replace('T', ' '),
            'ip': d.get('ip') or '', 'user': d.get('user') or '',
            'passwd': d.get('passwd') or '',
        })
    return out


def top_newpass(lines, limit=8):
    cnt = {}
    for e in ssh_passwd_events(lines):
        v = e['passwd'] or '-'
        cnt[v] = cnt.get(v, 0) + 1
    return [{'v': k, 'n': v} for k, v in sorted(cnt.items(), key=lambda x: -x[1])[:limit]]


def behavior(limit=20):
    try:
        limit = max(1, min(50, int(limit)))
    except Exception:
        limit = 20
    ss = parse_behavior(tail_lines(SSHLOG, 20000))
    ss.sort(key=lambda x: x.get('start') or '', reverse=True)
    total = len(ss)
    items = ss[:limit]
    try:
        locs = geo_resolve([x.get('ip') or '' for x in items if x.get('ip')])
    except Exception:
        locs = {}
    for x in items:
        x['loc'] = locs.get(x.get('ip') or '', '-')
        x['cmds_n'] = len(x.get('cmds') or [])
        x['dl_n'] = len(x.get('downloads') or [])
        x['pwd_n'] = len([p for p in (x.get('pwds') or []) if p.get('stage') == 'new'])
    return {
        'ok': True,
        'items': items,
        'total': total,
        'cmds_total': sum(len(x.get('cmds') or []) for x in ss),
        'dl_total': sum(len(x.get('downloads') or []) for x in ss),
        'pwd_total': sum(len([p for p in (x.get('pwds') or []) if p.get('stage') == 'new']) for x in ss),
    }


def events(page=1, size=20, src='all'):
    h = parse_honey(tail_lines(HONEY, 800)) if src in ('all', 'http') else []
    s = parse_ssh(tail_lines(SSHLOG, 800)) if src in ('all', 'ssh') else []
    all_ev = h + s
    all_ev.sort(key=lambda x: x['ts'], reverse=True)
    try:
        size = max(5, min(100, int(size)))
    except Exception:
        size = 20
    try:
        page = max(1, int(page))
    except Exception:
        page = 1
    total = len(all_ev)
    pages = max(1, (total + size - 1) // size)
    if page > pages:
        page = pages
    start = (page - 1) * size
    items = all_ev[start:start + size]
    try:
        locs = geo_resolve([e.get('ip') or '' for e in items])
        for e in items:
            e['loc'] = locs.get(e.get('ip') or '', '-')
    except Exception:
        for e in items:
            e['loc'] = '-'
    return {'ok': True, 'items': items, 'total': total, 'page': page, 'pages': pages, 'size': size}


def _geo_is_private(ip):
    try:
        import ipaddress
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_reserved or a.is_link_local
    except Exception:
        return True


def _geo_load():
    if _GEO_LOADED[0]:
        return
    try:
        with open(GEO_CACHE) as f:
            d = json.load(f)
        if isinstance(d, dict):
            _GEO_MEM.update(d)
    except Exception:
        pass
    _GEO_LOADED[0] = True


def _geo_save():
    try:
        tmp = GEO_CACHE + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(_GEO_MEM, f, ensure_ascii=False)
        os.replace(tmp, GEO_CACHE)
    except Exception:
        pass


def valid_ip(ip):
    if not ip or not IP_RE.match(ip):
        return False
    try:
        import ipaddress
        ipaddress.ip_address(ip)
        return True
    except Exception:
        return False


from concurrent.futures import ThreadPoolExecutor


_GEO_PROV_BAD = {}

# 常见国家/地区的中文名（接口返回英文名时兜底）
CC_ZH = {
    'US': '美国', 'CN': '中国', 'HK': '中国香港', 'TW': '中国台湾', 'MO': '中国澳门',
    'SG': '新加坡', 'JP': '日本', 'KR': '韩国', 'RU': '俄罗斯', 'BR': '巴西',
    'IN': '印度', 'VN': '越南', 'NL': '荷兰', 'DE': '德国', 'FR': '法国',
    'GB': '英国', 'UA': '乌克兰', 'ID': '印度尼西亚', 'TH': '泰国', 'MY': '马来西亚',
    'PH': '菲律宾', 'TR': '土耳其', 'IR': '伊朗', 'PK': '巴基斯坦', 'BD': '孟加拉国',
    'EG': '埃及', 'ZA': '南非', 'NG': '尼日利亚', 'KE': '肯尼亚', 'MA': '摩洛哥',
    'AR': '阿根廷', 'CL': '智利', 'CO': '哥伦比亚', 'MX': '墨西哥', 'CA': '加拿大',
    'AU': '澳大利亚', 'IT': '意大利', 'ES': '西班牙', 'PL': '波兰', 'RO': '罗马尼亚',
    'SE': '瑞典', 'FI': '芬兰', 'NO': '挪威', 'DK': '丹麦', 'CH': '瑞士',
    'AT': '奥地利', 'BE': '比利时', 'CZ': '捷克', 'HU': '匈牙利', 'GR': '希腊',
    'PT': '葡萄牙', 'IE': '爱尔兰', 'IL': '以色列', 'SA': '沙特阿拉伯', 'AE': '阿联酋',
    'KZ': '哈萨克斯坦', 'UZ': '乌兹别克斯坦', 'MN': '蒙古', 'NP': '尼泊尔',
    'LK': '斯里兰卡', 'MM': '缅甸', 'KH': '柬埔寨', 'LA': '老挝', 'NZ': '新西兰',
    'PE': '秘鲁', 'VE': '委内瑞拉', 'EC': '厄瓜多尔', 'BG': '保加利亚', 'RS': '塞尔维亚',
    'HR': '克罗地亚', 'SK': '斯洛伐克', 'LT': '立陶宛', 'LV': '拉脱维亚',
    'EE': '爱沙尼亚', 'BY': '白俄罗斯', 'MD': '摩尔多瓦', 'GE': '格鲁吉亚',
    'AM': '亚美尼亚', 'AZ': '阿塞拜疆', 'IS': '冰岛', 'LU': '卢森堡',
    'DZ': '阿尔及利亚', 'TN': '突尼斯', 'GH': '加纳', 'CI': '科特迪瓦',
    'UG': '乌干达', 'ZW': '津巴布韦', 'AO': '安哥拉', 'ET': '埃塞俄比亚',
    'IQ': '伊拉克', 'JO': '约旦', 'LB': '黎巴嫩', 'KW': '科威特', 'QA': '卡塔尔',
    'OM': '阿曼', 'AF': '阿富汗', 'CU': '古巴', 'DO': '多米尼加', 'PA': '巴拿马',
}


def _geo_clean(name, region, city):
    if region and city:
        if region.lower() == city.lower():
            region = ''
        elif all(ord(c) < 128 for c in region) and any(ord(c) > 127 for c in city):
            # 省是英文、市是中文时丢省，避免「马来西亚 Kuala Lumpur 吉隆坡」
            region = ''
    # 英文省名（Moskva / California）没什么信息量，有城市就只留城市
    if region and city and all(ord(c) < 128 for c in region) and all(ord(c) < 128 for c in city):
        region = ''
    if region and not any(ord(c) > 127 for c in region) and city:
        region = ''
    out = []
    for p in (name, region, city):
        p = (p or '').strip()
        if p and p not in out:
            out.append(p)
    return ' '.join(out)


def _geo_rec(cc, name, region, city, lat, lon, zh=None):
    cc = (cc or '').upper()[:2]
    name = (zh or CC_ZH.get(cc) or name or '').strip()
    try:
        lat = float(lat)
        lon = float(lon)
    except Exception:
        lat = lon = None
    return {'loc': _geo_clean(name, region, city), 'cc': cc, 'country': name,
            'city': (city or '').strip(), 'lat': lat, 'lon': lon}


def _geo_get(url, timeout=2.5):
    req = urllib.request.Request(url, headers={'User-Agent': 'hp-panel/1.3'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8', 'replace'))


def _geo_ipapi(ip):
    d = _geo_get('http://ip-api.com/json/%s?lang=zh-CN&fields=status,country,countryCode,'
                 'regionName,city,lat,lon' % ip)
    if d.get('status') != 'success':
        return None
    return _geo_rec(d.get('countryCode'), d.get('country'), d.get('regionName'),
                    d.get('city'), d.get('lat'), d.get('lon'), zh=d.get('country'))


def _geo_ipwho(ip):
    d = _geo_get('https://ipwho.is/%s' % ip, 3.5)
    if not d.get('success'):
        return None
    return _geo_rec(d.get('country_code'), d.get('country'), d.get('region'),
                    d.get('city'), d.get('latitude'), d.get('longitude'))


def _geo_ipinfo(ip):
    d = _geo_get('https://ipinfo.io/%s/json' % ip, 3.5)
    loc = (d.get('loc') or '').split(',')
    if len(loc) != 2:
        return None
    return _geo_rec(d.get('country'), d.get('country'), d.get('region'),
                    d.get('city'), loc[0], loc[1])


GEO_PROVIDERS = (('ip-api', _geo_ipapi), ('ipwho', _geo_ipwho), ('ipinfo', _geo_ipinfo))


def _geo_dbg(msg):
    try:
        with open('/var/lib/honeypot/geodbg.log', 'a') as f:
            f.write('%s %s\n' % (time.strftime('%H:%M:%S'), msg))
    except Exception:
        pass


def _geo_fetch(ip):
    """按 ip-api → ipwho.is → ipinfo.io 依次尝试；某家网络不通就 10 分钟内跳过"""
    now = time.time()
    if os.environ.get('HP_GEO_DEBUG'):
        _geo_dbg('try %s' % ip)
    for name, fn in GEO_PROVIDERS:
        if _GEO_PROV_BAD.get(name, 0) > now:
            continue
        try:
            rec = fn(ip)
            if os.environ.get('HP_GEO_DEBUG'):
                _geo_dbg('%s %s -> %r' % (ip, name, rec))
        except Exception as e:
            _GEO_PROV_BAD[name] = now + 600
            if os.environ.get('HP_GEO_DEBUG'):
                _geo_dbg('%s via %s failed: %r' % (ip, name, e))
            continue
        if rec:
            return rec
    return None


def geo_prepare(ips, budget=24):
    """把 IP 批量解析进缓存；budget 为本次最多新查多少个（ip-api 免费额度有限）"""
    _geo_load()
    now = time.time()
    uniq = []
    for ip in ips:
        if ip and ip not in uniq:
            uniq.append(ip)
    miss = []
    with _GEO_LOCK:
        for ip in uniq:
            if _geo_is_private(ip):
                _GEO_MEM[ip] = {'loc': '内网', 'cc': '', 'lat': None, 'lon': None, 'exp': now + GEO_TTL}
                continue
            c = _GEO_MEM.get(ip)
            # 旧版缓存只有 loc 没有国家码/经纬度，按未命中重新查一次
            if c and c.get('exp', 0) > now and (c.get('cc') or c.get('fail') or c.get('loc') == '内网'):
                continue
            miss.append(ip)
    miss = miss[:budget]
    if miss:
        try:
            with ThreadPoolExecutor(max_workers=6) as ex:
                res = list(ex.map(_geo_fetch, miss))
        except Exception as e:
            if os.environ.get('HP_GEO_DEBUG'):
                _geo_dbg('executor failed: %r' % e)
            res = [None] * len(miss)
        with _GEO_LOCK:
            for ip, rec in zip(miss, res):
                if rec:
                    rec['exp'] = now + GEO_TTL
                    _GEO_MEM[ip] = rec
                else:
                    _GEO_MEM[ip] = {'loc': '-', 'cc': '', 'lat': None, 'lon': None,
                                    'fail': 1, 'exp': now + GEO_BAD_TTL}
        _geo_save()


def geo_resolve(ips):
    """批量把 IP 解析成属地字符串，带内存+磁盘缓存"""
    geo_prepare(ips)
    out = {}
    with _GEO_LOCK:
        for ip in ips:
            if not ip or ip in out:
                continue
            out[ip] = (_GEO_MEM.get(ip) or {}).get('loc') or '-'
    return out


def geo_map(days=7):
    """按国家/城市聚合来源 IP，供控制台的地图与排行使用"""
    try:
        days = int(days)
    except Exception:
        days = 7
    days = max(1, min(90, days))
    cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - days * 86400))
    ev = parse_honey(tail_lines(HONEY, 20000)) + parse_ssh(tail_lines(SSHLOG, 20000))
    cnt = {}
    daily = {}
    hourly = {}
    for e in ev:
        ts = e.get('ts') or ''
        if ts < cutoff:
            continue
        ip = e.get('ip') or ''
        if not ip:
            continue
        cnt[ip] = cnt.get(ip, 0) + 1
        kd = e.get('kind') or 'http'
        for bucket, key in ((daily, ts[:10]), (hourly, ts[:13])):
            rec = bucket.get(key)
            if rec is None:
                rec = bucket[key] = {'http': 0, 'ssh': 0}
            rec[kd] = rec.get(kd, 0) + 1
    series = []
    now_t = time.time()
    if days <= 1:
        for i in range(23, -1, -1):
            key = time.strftime('%Y-%m-%d %H', time.localtime(now_t - i * 3600))
            r = hourly.get(key) or {}
            series.append({'d': key[-2:] + ':00', 'http': r.get('http', 0), 'ssh': r.get('ssh', 0),
                           'n': r.get('http', 0) + r.get('ssh', 0)})
    else:
        for i in range(days - 1, -1, -1):
            d = time.strftime('%Y-%m-%d', time.localtime(now_t - i * 86400))
            r = daily.get(d) or {}
            series.append({'d': d, 'http': r.get('http', 0), 'ssh': r.get('ssh', 0),
                           'n': r.get('http', 0) + r.get('ssh', 0)})
    total = sum(cnt.values())
    ips = sorted(cnt.items(), key=lambda x: -x[1])
    geo_prepare([ip for ip, _ in ips[:400]])
    cities, countries = {}, {}
    resolved = pending = private = 0
    with _GEO_LOCK:
        for ip, n in ips:
            if _geo_is_private(ip):
                private += 1
                continue
            r = _GEO_MEM.get(ip) or {}
            cc = r.get('cc') or ''
            lat, lon = r.get('lat'), r.get('lon')
            name = r.get('country') or ''
            if not cc or lat is None or lon is None:
                pending += 1
                continue
            resolved += 1
            k = (cc, name)
            rec = countries.get(k)
            if rec is None:
                rec = countries[k] = {'cc': cc, 'name': name, 'n': 0, 'ips': 0}
            rec['n'] += n
            rec['ips'] += 1
            ck = (cc, name, r.get('city') or '')
            c = cities.get(ck)
            if c is None:
                c = cities[ck] = {'cc': cc, 'name': name, 'city': r.get('city') or '',
                                  'lat': lat, 'lon': lon, 'n': 0, 'ips': 0}
            c['n'] += n
            c['ips'] += 1
    cls = sorted(countries.values(), key=lambda x: -x['n'])
    pts = sorted(cities.values(), key=lambda x: -x['n'])[:150]
    return {'ok': True, 'days': days, 'total': total, 'ips': len(ips),
            'points': pts, 'countries': cls[:10], 'countries_total': len(cls),
            'resolved': resolved, 'pending': pending, 'private': private,
            'cutoff': cutoff, 'series': series}


def summary():
    h = tail_lines(HONEY, 6000)
    s = tail_lines(SSHLOG, 6000)
    t = today()
    s_auth = parse_ssh(s)
    s_bhv = parse_behavior(s)
    s_today = sum(1 for ev in s_auth if ev['ts'].startswith(t[:10]))
    s_conn = sum(1 for ln in s if '"event": "connect"' in ln)
    ips = set(ev['ip'] for ev in s_auth if ev['ip'])
    services = {}
    for name, args in (('sshpot', ['systemctl', 'is-active', UNIT_SSH]),
                       ('nginx', ['systemctl', 'is-active', NGINX_UNIT]),
                       ('panel', ['systemctl', 'is-active', UNIT_PANEL])):
        rc, out, _ = sh(args)
        services[name] = out.strip() == 'active'
    rc, df, _ = sh(['df', '-h', '/'])
    disk = ''
    for ln in df.split('\n'):
        if ln.startswith('/dev/'):
            disk = ' '.join(ln.split()[1:5])
    return {
        'ok': True,
        'version': CFG.get('version') or '',
        'instance': CFG.get('instance') or 'default',
        'http_total': len(h),
        'http_today': sum(1 for ln in h if ln.startswith(t)),
        'ssh_total': s_conn,
        'ssh_auth_total': len(s_auth),
        'ssh_today': s_today,
        'ssh_unique_ips': len(ips),
        'shell_sessions': len(s_bhv),
        'cmds_total': sum(len(x.get('cmds') or []) for x in s_bhv),
        'dl_total': sum(len(x.get('downloads') or []) for x in s_bhv),
        'pwd_total': len(ssh_passwd_events(s)),
        'top_newpass': top_newpass(s),
        'bans': banned_ips(),
        'guard_on': not os.path.exists(DISABLE),
        'services': services,
        'disk': disk,
        'top_ips': hits_top(),
        'top_users': ssh_top(s, 'user'),
        'top_pass': ssh_top(s, 'pass'),
        'server_time': time.strftime('%Y-%m-%d %H:%M:%S'),
    }


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'hp-panel/2.0'

    def log_message(self, fmt, *a):
        pass

    # ---------- 鉴权 ----------
    def _cookie(self):
        return cookie_token(self.headers.get('Cookie'))

    def _authorized(self):
        try:
            return session_ok(self._cookie()) or basic_ok(self.headers.get('Authorization'))
        except Exception:
            return False

    def _deny(self):
        return self._send({'ok': False, 'error': '未登录或会话已过期'}, 401)

    def _client_ip(self):
        return self.client_address[0] if self.client_address else ''

    # ---------- 输出 ----------
    def _send(self, obj, code=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _setcookie(self, tok, clear=False):
        if clear:
            v = '%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' % COOKIE
        else:
            v = '%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d' % (COOKIE, tok, SESS_TTL)
        if COOKIE_SECURE:
            v += '; Secure'
        return ('Set-Cookie', v)

    def _page(self):
        try:
            with open(WEB_INDEX, 'rb') as f:
                body = f.read()
        except Exception:
            body = b'<h1>honeypot panel</h1><p>web/index.html missing</p>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(n) if n else b''
            d = json.loads(raw.decode('utf-8') or '{}')
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    # ---------- 路由 ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path in ('/', '/index.html'):
            return self._page()
        if u.path == '/favicon.ico':
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if u.path == '/api/me':
            if not self._authorized():
                return self._deny()
            return self._send({'ok': True, 'user': (USER_FILE and (_user_rec() or {}).get('user')) or 'admin'})
        if not self._authorized():
            return self._deny()
        if u.path == '/api/summary':
            return self._send(summary())
        if u.path == '/api/events':
            size = (q.get('size') or q.get('limit') or ['20'])[0]
            page = (q.get('page') or ['1'])[0]
            src = (q.get('src') or ['all'])[0]
            return self._send(events(page, size, src))
        if u.path == '/api/behavior':
            return self._send(behavior((q.get('limit') or ['20'])[0]))
        if u.path == '/api/bans':
            return self._send({'ok': True, 'items': banned_ips()})
        if u.path == '/api/geo':
            return self._send(geo_map((q.get('days') or ['7'])[0]))
        if u.path == '/api/ping':
            return self._send({'ok': True, 'pong': time.time()})
        return self._send({'ok': False, 'error': 'not found'}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == '/api/login':
            ip = self._client_ip()
            if not login_allowed(ip):
                return self._send({'ok': False, 'error': '尝试过于频繁，5 分钟后再试'}, 429)
            d = self._body()
            if check_credentials(d.get('u'), d.get('p')):
                login_allowed(ip, reset=True)
                tok = new_session(self.headers.get('User-Agent') or '')
                return self._send({'ok': True, 'user': d.get('u')}, 200,
                                  [self._setcookie(tok)])
            login_fail(ip)
            time.sleep(0.4)
            return self._send({'ok': False, 'error': '账号或密码不对'}, 401)

        if not self._authorized():
            return self._deny()

        if u.path == '/api/logout':
            drop_session(self._cookie())
            return self._send({'ok': True}, 200, [self._setcookie('', clear=True)])

        d = self._body()
        if u.path == '/api/ban':
            ip = (d.get('ip') or '').strip()
            if not valid_ip(ip):
                return self._send({'ok': False, 'error': 'IP 格式不对'}, 400)
            try:
                hours = max(1, min(720, int(d.get('hours') or 6)))
            except Exception:
                hours = 6
            rc, out, err = sh(['ipset', 'add', SET, ip, 'timeout', str(hours * 3600)])
            if rc != 0 and 'exist' not in (err or ''):
                sh(['ipset', 'del', SET, ip])
                rc, out, err = sh(['ipset', 'add', SET, ip, 'timeout', str(hours * 3600)])
            try:
                with open(BANS, 'a') as f:
                    f.write('%s\t%s\t%s\tmanual\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), ip, hours * 3600))
            except Exception:
                pass
            return self._send({'ok': rc == 0, 'ip': ip, 'hours': hours, 'err': (err or '')[:200]})

        if u.path == '/api/unban':
            ip = (d.get('ip') or '').strip()
            if not valid_ip(ip):
                return self._send({'ok': False, 'error': 'IP 格式不对'}, 400)
            rc, out, err = sh(['ipset', 'del', SET, ip])
            return self._send({'ok': rc == 0, 'ip': ip, 'err': (err or '')[:200]})

        if u.path == '/api/toggle':
            what = d.get('what')
            on = bool(d.get('on'))
            if what == 'guard':
                try:
                    if on:
                        if os.path.exists(DISABLE):
                            os.remove(DISABLE)
                    else:
                        open(DISABLE, 'a').close()
                    return self._send({'ok': True, 'guard_on': on})
                except Exception as e:
                    return self._send({'ok': False, 'error': str(e)}, 500)
            if what == 'sshpot':
                sh(['systemctl', ('start' if on else 'stop'), UNIT_SSH], timeout=25)
                rc, out, _ = sh(['systemctl', 'is-active', UNIT_SSH])
                return self._send({'ok': True, 'sshpot': out.strip() == 'active'})
            return self._send({'ok': False, 'error': 'unknown target'}, 400)

        if u.path == '/api/clear':
            what = d.get('what')
            try:
                if what == 'hits':
                    open(HITS, 'w').close()
                elif what == 'sshlog':
                    # 蜜罐常驻持有旧 fd，必须删文件后重建并重启，否则新日志会静默丢失
                    try:
                        os.remove(SSHLOG)
                    except Exception:
                        pass
                    open(SSHLOG, 'a').close()
                    with open(os.path.join(STATE, 'ssh_offset'), 'w') as f:
                        f.write('0')
                    sh(['systemctl', 'restart', UNIT_SSH], timeout=30)
                elif what == 'honeylog':
                    open(HONEY, 'w').close()
                    with open(os.path.join(STATE, 'last_offset'), 'w') as f:
                        f.write('0')
                elif what == 'bans':
                    for ip in banned_ips():
                        sh(['ipset', 'del', SET, ip])
                    open(BANS, 'w').close()
                return self._send({'ok': True})
            except Exception as e:
                return self._send({'ok': False, 'error': str(e)}, 500)
        return self._send({'ok': False, 'error': 'not found'}, 404)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == '__main__':
    srv = Server(BIND, Handler)
    srv.serve_forever()
