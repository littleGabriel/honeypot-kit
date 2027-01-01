#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把蜜罐的 nginx 片段挂进现有站点，幂等、可回滚。

用法：
  attach --main <nginx.conf> --vhost <站点配置> --http-inc <日志格式文件> --server-inc <location 片段> [--domain 域名]
  detach --main <nginx.conf> --vhost <站点配置> [--domain 域名]

只做两件事：
  1) 在 http{} 顶部插入 include <日志格式文件>;
  2) 在目标 server{} 结尾前插入 include <location 片段>;
每条插入都带 #honeypot-kit 标记，重复执行为空操作，detach 按标记精确删除。
"""
import os
import re
import shutil
import sys
import time

MARK = '#honeypot-kit'


def read(p):
    with open(p, encoding='utf-8', errors='replace') as f:
        return f.read().split('\n')


def write(p, lines):
    with open(p, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


BACKUP_DIR = os.environ.get('HP_BACKUP_DIR') or '/var/backups/honeypot-nginx'


def backup(p):
    """备份到独立目录：绝不能写在 vhost 同目录下。
    Debian/Ubuntu 的 sites-enabled 是 `include sites-enabled/*`，备份文件放在那儿会被 nginx 当成
    站点配置加载，直接报 duplicate default server 导致 nginx -t 失败。"""
    try:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    except Exception:
        pass
    safe = os.path.realpath(p).strip('/').replace('/', '_')
    dst = os.path.join(BACKUP_DIR, '%s.hp-bak-%s' % (safe, time.strftime('%Y%m%d%H%M%S')))
    shutil.copy2(p, dst)
    return dst


def _code_chars(line, state):
    """按 nginx 词法返回一行里“代码部分”的字符：跳过 # 注释、跳过引号内内容、处理转义。"""
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if state['s']:
            if ch == '\\':
                i += 2
                continue
            if ch == "'":
                state['s'] = False
            i += 1
            continue
        if state['d']:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                state['d'] = False
            i += 1
            continue
        if ch == '#':
            return
        if ch == "'":
            state['s'] = True
            i += 1
            continue
        if ch == '"':
            state['d'] = True
            i += 1
            continue
        i += 1
        yield ch


def block_range(lines, start):
    """从 start 行往后找到第一个 {，返回与之匹配的 } 所在行号 (open_line, close_line)。
    支持 `server {` 与宝塔的 `server` 换行再 `{` 两种写法，忽略注释与引号内的括号。"""
    state = {'s': False, 'd': False}
    depth = 0
    open_line = -1
    for i in range(start, len(lines)):
        for ch in _code_chars(lines[i], state):
            if ch == '{':
                depth += 1
                if open_line < 0:
                    open_line = i
            elif ch == '}':
                depth -= 1
                if open_line >= 0 and depth == 0:
                    return (open_line, i)
    return (-1, -1)


def _block_starts(lines, name):
    """找出 name 块（http/server）的起始行：兼容 `name {` 与 `name` 换行 `{`。"""
    pat = re.compile(r'^\s*' + name + r'\s*(\{|$)', re.I)
    return [i for i, ln in enumerate(lines) if pat.match(ln)]


def find_http_block(lines):
    starts = _block_starts(lines, 'http')
    if not starts:
        return -1
    return block_range(lines, starts[0])[0]


def insert_after(lines, idx, content):
    lines.insert(idx + 1, '    ' + content + ' ' + MARK)
    return lines


def find_server_blocks(lines, domain, ip_mode=False, ip_port='80'):
    """返回需要插入的目标 server 块 [(open_line, close_line), ...]

    - IP 模式：listen 里带该端口的所有 server 块（80 与 443 都挂），一个都没有就用第一个；
    - 域名模式：server_name 命中该域名的所有 server 块（宝塔会拆成 80 跳转 + 443 SSL 两个），
      一个都没命中就用第一个。
    """
    blocks = []
    for i in _block_starts(lines, 'server'):
        r = block_range(lines, i)
        if r[0] >= 0:
            blocks.append(r)
    if not blocks:
        return []
    if ip_mode:
        rp = re.compile(r'listen\s+[^;]*\b' + re.escape(str(ip_port)) + r'\b', re.I)
        hit = [b for b in blocks if rp.search('\n'.join(lines[b[0]:b[1] + 1]))]
        if hit:
            # 同一文件最多两个 server 且其中有 ssl 时，多半是同一站点的 80+443，一起挂，
            # 否则 http 跳到 https 之后控制台会 404。
            if len(blocks) <= 2:
                ssl_blocks = [b for b in blocks
                              if re.search(r'listen\s+[^;]*\bssl\b', '\n'.join(lines[b[0]:b[1] + 1]), re.I)]
                for b in ssl_blocks:
                    if b not in hit:
                        hit.append(b)
            return hit
        return [blocks[0]]
    if domain:
        hit = []
        for b in blocks:
            body = '\n'.join(lines[b[0]:b[1] + 1])
            for m in re.finditer(r'server_name\s+([^;]+);', body):
                names = [x.strip().strip('"').strip("'").lstrip('~') for x in m.group(1).split()]
                if domain in names:
                    hit.append(b)
                    break
        if hit:
            return hit
    return [blocks[0]]


def has_inc(lines, inc):
    for ln in lines:
        if MARK in ln and inc in ln:
            return True
    return False


def attach(main, vhost, http_inc, server_inc, domain, ip_mode=False, ip_port='80'):
    changed = []
    # 1) http 级：日志格式
    ml = read(main)
    if not has_inc(ml, http_inc):
        h = find_http_block(ml)
        if h < 0:
            print('FAIL: %s 里找不到 http{} 块' % main)
            return 1
        backup(main)
        insert_after(ml, h, 'include %s;' % http_inc)
        write(main, ml)
        changed.append(main)
        print('OK: 已在 %s 的 http{} 插入日志格式 include' % main)
    else:
        print('SKIP: %s 已包含日志格式 include' % main)

    # 2) server 级：location 片段（可能有多块：80 跳转 + 443 SSL 都要挂）
    vl = read(vhost)
    if not has_inc(vl, server_inc):
        targets = find_server_blocks(vl, domain, ip_mode, ip_port)
        if not targets:
            print('FAIL: %s 里找不到 server{} 块' % vhost)
            return 1
        backup(vhost)
        for open_line, close_line in sorted(targets, key=lambda x: x[1], reverse=True):
            vl.insert(close_line, '    include %s; %s' % (server_inc, MARK))
        write(vhost, vl)
        changed.append(vhost)
        print('OK: 已在 %s 的 %d 个 server{} 内插入蜜罐片段' % (vhost, len(targets)))
    else:
        print('SKIP: %s 已包含蜜罐片段' % vhost)
    return 0


def detach(main, vhost):
    for p in (main, vhost):
        if not p or not os.path.exists(p):
            continue
        ls = read(p)
        out = [ln for ln in ls if not (MARK in ln and 'include' in ln)]
        if len(out) != len(ls):
            backup(p)
            write(p, out)
            print('OK: 已从 %s 移除蜜罐 include' % p)
        else:
            print('SKIP: %s 没有蜜罐 include' % p)
    return 0


def arg(name, default=''):
    for i, a in enumerate(sys.argv):
        if a == '--' + name:
            return sys.argv[i + 1] if i + 1 < len(sys.argv) else default
        if a.startswith('--' + name + '='):
            return a.split('=', 1)[1]
    return default


def main_cli():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    main = arg('main')
    vhost = arg('vhost')
    if not main or not vhost:
        print('用法: nginx_attach.py attach|detach --main <nginx.conf> --vhost <站点配置> ...')
        return 2
    if cmd == 'attach':
        ip_mode = arg('ip-mode', '0') == '1'
        return attach(main, vhost, arg('http-inc'), arg('server-inc'), arg('domain'), ip_mode, arg('ip-port', '80'))
    if cmd == 'detach':
        return detach(main, vhost)
    print('未知命令: %s' % cmd)
    return 2


if __name__ == '__main__':
    sys.exit(main_cli())
