#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shimoi SSH 蜜罐 (port 2222)
- 接受任意用户名/密码/公钥，记录明文凭据
- 认证后给一个假 shell，记录攻击者敲的所有命令，绝不执行任何真实操作
- 只写日志，不落任何可执行代码
"""
import os
import socket
import sys
import threading
import time
import json
import binascii
import traceback

import paramiko

LOG = os.environ.get('SSHPOT_LOG', '/www/wwwlogs/sshpot.log')
PORT = int(os.environ.get('SSHPOT_PORT', '2222'))
HOSTKEY_PATH = os.environ.get('SSHPOT_KEY', '/opt/sshpot/host_rsa')
MAX_CONN = 48
MAX_PER_IP = 10
IDLE = 90
MAX_CMDS = 60

_lock = threading.Lock()
_active = {}
_fd = None


def logev(event, **kw):
    rec = {'ts': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'event': event}
    rec.update(kw)
    line = json.dumps(rec, ensure_ascii=False) + '\n'
    with _lock:
        try:
            global _fd
            if _fd is None:
                _fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            os.write(_fd, line.encode('utf-8', 'replace'))
        except Exception:
            pass


def load_hostkey():
    if not os.path.exists(HOSTKEY_PATH):
        k = paramiko.RSAKey.generate(2048)
        k.write_private_key_file(HOSTKEY_PATH)
        os.chmod(HOSTKEY_PATH, 0o600)
    return paramiko.RSAKey(filename=HOSTKEY_PATH)


HOSTKEY = None

DL_TOOLS = ('wget', 'curl', 'tftp', 'ftpget', 'ftp')


def new_sid():
    try:
        rnd = binascii.hexlify(os.urandom(3)).decode('ascii')
    except Exception:
        rnd = '%06x' % int(time.time() * 1000 % 1000000)
    return time.strftime('%m%d%H%M%S') + '-' + rnd


def extract_url(cmd):
    """从 wget/curl/tftp/ftpget 之类的命令里抠出下载地址，用于行为取证"""
    low = ' ' + cmd.lower() + ' '
    tool = ''
    for t in DL_TOOLS:
        if (' ' + t + ' ') in low:
            tool = t
            break
    if not tool:
        return None, None
    if tool == 'ftp' and ('ftpget' in low or low.startswith(' ftpget ')):
        tool = 'ftpget'
    url = ''
    for tok in cmd.split():
        t = tok.strip('"\'')
        if t.startswith(('http://', 'https://', 'ftp://', 'tftp://')):
            url = t
            break
    if not url:
        parts = [p for p in cmd.split()[1:] if not p.startswith('-')]
        if parts:
            url = parts[-1].strip('"\'')
    return tool, url[:300]


MOTD = (
    "\r\n"
    "Welcome to Alibaba Cloud Elastic Compute Service !\r\n"
    "\r\n"
    "Last failed login: {last} CST {year} from 0.0.0.0 on ssh:notty\r\n"
    "There were 0 failed login attempts since the last successful login.\r\n"
    "\r\n"
)

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\r\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\r\n"
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin\r\n"
    "www:x:1000:1000::/home/www:/sbin/nologin\r\n"
    "mysql:x:27:27:MySQL Server:/var/lib/mysql:/bin/false\r\n"
)

PS = (
    "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\n"
    "root         1  0.0  0.3 128192  6212 ?        Ss   09:12   0:04 /usr/lib/systemd/systemd\r\n"
    "root      1365  0.0  0.2  98244  4320 ?        Ss   09:12   0:00 /usr/sbin/sshd -D\r\n"
    "root      2025  3.1 12.4 2841532 182940 ?      Sl   09:13   2:41 java -Xmx1024M -jar app-api.jar\r\n"
    "mysql     2410  1.2  9.8 1249812 145220 ?      Sl   09:13   1:02 /usr/sbin/mysqld\r\n"
    "www       3011  0.0  0.4 452120  6208 ?        S    09:14   0:00 nginx: worker process\r\n"
)


def fake_ls(cwd):
    if cwd.endswith('/root'):
        return ("anaconda-ks.cfg  backup  wwwlogs\r\n"
                ".bash_history  .ssh  .bashrc\r\n")
    return ("backup  bin  data  logs  wwwlogs  wwwroot\r\n")


def respond(cmd, cwd):
    """返回 (输出, 新 cwd, 是否退出)"""
    c = cmd.strip()
    low = c.lower()
    if not c:
        return '', cwd, False
    if low in ('exit', 'logout', 'quit'):
        return 'logout\r\n', cwd, True
    if low == 'pwd':
        return cwd + '\r\n', cwd, False
    if low.startswith('cd'):
        arg = c[2:].strip() or '/root'
        if arg in ('/', '~', '/root'):
            return '', '/root', False
        if arg == '..':
            return '', '/', False
        return '', ('/' + arg.strip('/') if not arg.startswith('/') else arg), False
    if low == 'whoami':
        return 'root\r\n', cwd, False
    if low == 'id':
        return 'uid=0(root) gid=0(root) groups=0(root) context=unconfined_u:unconfined_r:unconfined_t:s0\r\n', cwd, False
        # ls/ll/dir 及其带参数形式（ls -l /tmp、ls /etc），统一给假目录
    if low.split()[0] in ('ls', 'll', 'dir') or low in ('dir',):
        return fake_ls(cwd), cwd, False
    if low.startswith('uname'):
        return ('Linux web-prod-01 3.10.0-1160.92.1.el7.x86_64 #1 SMP Tue Jun 20 11:48:01 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\r\n'), cwd, False
    if low.startswith('cat /etc/passwd'):
        return PASSWD, cwd, False
    if low.startswith('cat /etc/shadow'):
        return 'cat: /etc/shadow: Permission denied\r\n', cwd, False
    if low.startswith('cat /proc/cpuinfo'):
        return ('processor\t: 0\r\nvendor_id\t: GenuineIntel\r\nmodel name\t: Intel(R) Xeon(R) Platinum 8269CY CPU @ 2.50GHz\r\ncpu MHz\t\t: 2500.000\r\ncpu cores\t: 2\r\n\r\n'), cwd, False
    if low.startswith('free'):
        return ('              total        used        free      shared  buff/cache   available\r\n'
                'Mem:        3880236     2201184      231044       12456     1448008     1370476\r\n'
                'Swap:             0           0           0\r\n'), cwd, False
    if low.startswith('df'):
        return ('Filesystem     1K-blocks     Used Available Use% Mounted on\r\n'
                '/dev/vda3       41247488 36194208   2979120  93% /\r\n'
                'tmpfs             1940116        0   1940116   0% /dev/shm\r\n'), cwd, False
    if low.startswith('ps'):
        return PS, cwd, False
    if low.startswith('netstat') or low.startswith('ss '):
        return ('tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\r\n'
                'tcp        0      0 127.0.0.1:8091          0.0.0.0:*               LISTEN\r\n'
                'tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN\r\n'), cwd, False
    if low.startswith('ifconfig') or low == 'ip a' or low == 'ip addr':
        return ('eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n'
                '        inet 10.0.0.12  netmask 255.255.255.0  broadcast 10.0.0.255\r\n'
                '        ether 00:16:3e:0a:0b:0c  txqueuelen 1000  (Ethernet)\r\n'), cwd, False
    if low.startswith('wget') or low.startswith('curl'):
        tool, url = extract_url(c)
        url = url or 'http://127.0.0.1/x'
        name = url.rstrip('/').split('/')[-1] or 'index.html'
        host = url.split('/')[2] if url.count('/') > 2 else 'host'
        if tool == 'curl' or 'curl' in low:
            return ('  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\r\n'
                    '                                 Dload  Upload   Total   Spent    Left  Speed\r\n'
                    '100  1832  100  1832    0     0   9210      0 --:--:-- --:--:-- --:--:--  9210\r\n'), cwd, False
        return ('--2027-01-01 09:14:22--  %s\r\n'
                'Resolving %s... 104.21.33.18\r\n'
                'Connecting to %s|104.21.33.18|:80... connected.\r\n'
                'HTTP request sent, awaiting response... 200 OK\r\n'
                'Length: 1832 (1.8K) [application/octet-stream]\r\n'
                "Saving to: '%s'\r\n\r\n"
                '     0K ..........                                        100%%  1.79M=0.001s\r\n\r\n'
                "2027-01-01 09:14:22 (1.79 MB/s) - '%s' saved [1832/1832]\r\n"
                % (url, host, host, name, name)), cwd, False
    if low.startswith('crontab'):
        return 'no crontab for root\r\n', cwd, False
    if low.startswith('service') or low.startswith('systemctl'):
        return '', cwd, False
    if low.startswith('history'):
        return '    1  ls\r\n    2  cd /www/wwwroot\r\n    3  ps aux\r\n', cwd, False
    if low.startswith('echo'):
        return c[4:].strip().strip('"\'') + '\r\n', cwd, False
    if low in ('clear', 'reset'):
        return '\x1b[H\x1b[2J', cwd, False
    if low.startswith('sudo'):
        return 'bash: sudo: command not found\r\n', cwd, False
    return ('bash: %s: command not found\r\n' % c.split()[0]), cwd, False


def strip_ctrl(b):
    out = bytearray()
    skip = 0
    for ch in b:
        if skip:
            skip -= 1
            continue
        if ch == 0x1b:
            skip = 2
            continue
        if ch in (0x00, 0x07):
            continue
        out.append(ch)
    return bytes(out)


_inbuf = {}
_inbuf_lock = threading.Lock()


def _take(chan):
    key = id(chan)
    with _inbuf_lock:
        d = _inbuf.pop(key, b'')
    return d


def _push(chan, data):
    if not data:
        return
    key = id(chan)
    with _inbuf_lock:
        _inbuf[key] = _inbuf.get(key, b'') + data


def _cleanup_buf(chan):
    try:
        with _inbuf_lock:
            _inbuf.pop(id(chan), None)
    except Exception:
        pass


def read_line(chan, timeout=90, echo=True):
    """读一行输入（未消费的字节留在缓冲里给 shell 用）；None 表示断开/超时"""
    buf = b''
    last = time.time()
    while time.time() - last < timeout:
        chunk = _take(chan)
        if not chunk:
            if chan.closed:
                return None
            if not chan.recv_ready():
                time.sleep(0.05)
                continue
            chunk = chan.recv(4096)
            if not chunk:
                return None
        last = time.time()
        chunk = strip_ctrl(chunk)
        for i in range(len(chunk)):
            b = chunk[i]
            if b == 3:
                chan.send('^C\r\n')
                _push(chan, chunk[i + 1:])
                return ''
            if b in (127, 8):
                if buf:
                    buf = buf[:-1]
                    if echo:
                        chan.send('\b \b')
                continue
            if b in (10, 13):
                chan.send('\r\n')
                _push(chan, chunk[i + 1:])
                return buf.decode('utf-8', 'replace').strip()
            buf += bytes([b])
            if echo:
                try:
                    chan.send(bytes([b]))
                except Exception:
                    return None
    return None


def pwchange_dialog(chan, ip, user, sid):
    """假「密码已过期必须改密」：把攻击者自己想设置的新密码（含确认）完整记下来"""
    try:
        chan.send('\r\nWARNING: Your password has expired.\r\n'
                  'You must change your password now and login again!\r\n'
                  'Changing password for user %s.\r\n'
                  'New password: ' % (user or 'root'))
    except Exception:
        return
    for _ in range(3):
        newp = read_line(chan, echo=False)
        if newp is None:
            return
        if newp == '':
            chan.send('New password: ')
            continue
        logev('passwd', ip=ip, user=user, sid=sid, stage='new', passwd=newp[:120])
        chan.send('Retype new password: ')
        conf = read_line(chan, echo=False)
        if conf is None:
            return
        logev('passwd', ip=ip, user=user, sid=sid, stage='confirm', passwd=conf[:120])
        if conf != newp:
            chan.send('Sorry, passwords do not match.\r\nNew password: ')
            continue
        chan.send('passwd: all authentication tokens updated successfully.\r\n\r\n')
        return
    chan.send('passwd: Authentication token manipulation error\r\n')


def handle(sock, ip, ver):
    t = None
    sid = None
    uname = ''
    ncmd = 0
    t0 = time.time()
    try:
        sock.settimeout(35)
        t = paramiko.Transport(sock)
        try:
            t.local_version = 'SSH-2.0-OpenSSH_7.4'
        except Exception:
            pass
        t.add_server_key(HOSTKEY)
        si = HoneyServer(ip, ver)
        try:
            t.start_server(server=si)
            ver = t.remote_version or ''
            si.ver = ver
            logev('kex', ip=ip, client=ver)
        except Exception:
            logev('drop', ip=ip, client=ver, why='kex')
            return
        chan = t.accept(8)
        if chan is None:
            logev('drop', ip=ip, client=ver, why='no-session')
            return
        si.ready.wait(8)
        if si.exec_cmd is not None:
            sid = new_sid()
            uname = si.user
            logev('exec', ip=ip, user=si.user, sid=sid, cmd=si.exec_cmd[:400], client=ver)
            # 非交互（ssh host '命令'）与真机「密码已过期」表现一致：先记下它想执行的命令，
            # 再回一条过期告警并以 1 退出，不给命令输出——逼它改走交互登录改密。
            try:
                chan.send('WARNING: Your password has expired.\r\n'
                          'You must change your password now and login again!\r\n')
                logev('passwd', ip=ip, user=si.user, sid=sid, stage='expired', passwd='')
                chan.send_exit_status(1)
                # 先把告警和退出码送出去再关，否则客户端只看到 connection reset
                try:
                    chan.send_eof()
                except Exception:
                    pass
                time.sleep(0.4)
            except Exception:
                pass
            try:
                chan.close()
            except Exception:
                pass
            return
        if not si.shell:
            try:
                chan.close()
            except Exception:
                pass
            return
        sid = new_sid()
        uname = si.user
        logev('shell', ip=ip, user=si.user, sid=sid, client=ver)
        chan.send(MOTD.format(last=time.strftime('%a %b %d %H:%M:%S'), year=time.strftime('%Y')))
        try:
            pwchange_dialog(chan, ip, si.user, sid)
        except Exception:
            pass
        cwd = '/root'
        files = []
        chan.send('root@web-prod-01:~# ')
        buf = b''
        last = time.time()
        ncmd = 0
        while True:
            if time.time() - last > IDLE:
                chan.send('\r\nConnection to web-prod-01 closed by remote host.\r\n')
                break
            if not t.is_active() or chan.closed:
                break
            data = _take(chan)
            if not data and chan.recv_ready():
                data = chan.recv(4096)
                if not data:
                    break
            if data:
                last = time.time()
                data = strip_ctrl(data)
                for b in data:
                    if b in (10, 13):
                        line = buf.decode('utf-8', 'replace').strip()
                        buf = b''
                        chan.send('\r\n')
                        if line:
                            ncmd += 1
                            logev('cmd', ip=ip, user=si.user, sid=sid, n=ncmd, cmd=line[:500], client=ver)
                            tool, url = extract_url(line)
                            if tool and url:
                                logev('download', ip=ip, user=si.user, sid=sid, tool=tool, url=url)
                                fname = url.rstrip('/').split('/')[-1] or 'index.html'
                                if fname not in files:
                                    files.append(fname)
                            _first = line.strip().split()[0].lower()
                            quit_ = False
                            if _first in ('passwd', 'chpasswd'):
                                pwchange_dialog(chan, ip, si.user, sid)
                                out = ''
                            else:
                                out, cwd, quit_ = respond(line, cwd)
                            if files and _first in ('ls', 'll', 'dir'):
                                out = out + ''.join(f + '\r\n' for f in files)
                            if out:
                                chan.send(out)
                            if quit_:
                                raise SystemExit
                        if ncmd >= MAX_CMDS:
                            chan.send('Connection to web-prod-01 closed by remote host.\r\n')
                            return
                        chan.send('root@web-prod-01:%s# ' % ('~' if cwd == '/root' else cwd))
                    elif b == 3:
                        buf = b''
                        chan.send('^C\r\n')
                        chan.send('root@web-prod-01:%s# ' % ('~' if cwd == '/root' else cwd))
                    elif b == 127:
                        if buf:
                            buf = buf[:-1]
                            chan.send('\b \b')
                    else:
                        try:
                            buf += bytes([b])
                            chan.send(bytes([b]))
                        except Exception:
                            return
            else:
                time.sleep(0.05)
    except SystemExit:
        pass
    except Exception:
        logev('error', ip=ip, client=ver, err=traceback.format_exc()[-300:])
    finally:
        try:
            _cleanup_buf(chan)
        except Exception:
            pass
        if sid:
            try:
                logev('close', ip=ip, user=uname, sid=sid, cmds=ncmd, dur=int(time.time() - t0))
            except Exception:
                pass
        try:
            if t:
                t.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


class HoneyServer(paramiko.ServerInterface):
    def __init__(self, ip, ver):
        self.ip = ip
        self.ver = ver
        self.user = ''
        self.exec_cmd = None
        self.shell = False
        self.ready = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_none(self, username):
        self.user = username
        logev('auth', ip=self.ip, user=username, method='none', client=self.ver)
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.user = username
        logev('auth', ip=self.ip, user=username, password=password, method='password', client=self.ver)
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        self.user = username
        try:
            blob = key.get_base64()[:80]
        except Exception:
            blob = ''
        logev('auth', ip=self.ip, user=username, method='publickey', key=blob, client=self.ver)
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_interactive(self, username, submethods):
        self.user = username
        logev('auth', ip=self.ip, user=username, method='kbd-interactive', client=self.ver)
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return 'publickey,password,keyboard-interactive'

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.shell = True
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        try:
            cmd = command.decode('utf-8', 'replace')
        except Exception:
            cmd = str(command)
        self.exec_cmd = cmd
        self.ready.set()
        return True


def serve():
    global HOSTKEY
    HOSTKEY = load_hostkey()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', PORT))
    srv.listen(64)
    logev('start', port=PORT)
    while True:
        try:
            sock, addr = srv.accept()
        except Exception:
            time.sleep(0.2)
            continue
        ip = addr[0]
        with _lock:
            if sum(_active.values()) >= MAX_CONN or _active.get(ip, 0) >= MAX_PER_IP:
                try:
                    sock.close()
                except Exception:
                    pass
                continue
            _active[ip] = _active.get(ip, 0) + 1
        ver = ''
        try:
            sock.settimeout(20)
            sock.settimeout(35)
        except Exception:
            pass
        logev('connect', ip=ip)

        def wrap(s=sock, i=ip):
            try:
                handle(s, i, '')
            finally:
                with _lock:
                    _active[i] = max(0, _active.get(i, 1) - 1)

        th = threading.Thread(target=wrap)
        th.daemon = True
        th.start()


if __name__ == '__main__':
    serve()
