<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit — a one-command honeypot for any Linux site

Drops an invisible honeypot next to a website you already run: a fake sshd that harvests brute-force credentials, HTTP decoys that log admin-panel scans, automatic IP banning, and a standalone web console with its own login.

One command, no files to download first. Works on Debian/Ubuntu and CentOS/RHEL families, with BT Panel (宝塔) or plain nginx.

Current version `1.0.25`.  [中文](README.md) · **English**

## Supported platforms

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![Linux Mint](https://img.shields.io/badge/Linux_Mint-87CF3E?style=flat-square&logo=linuxmint&logoColor=white) ![Raspberry Pi OS](https://img.shields.io/badge/Raspberry_Pi_OS-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white) ![Deepin](https://img.shields.io/badge/Deepin-333333?style=flat-square&logo=deepin&logoColor=white)

![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![Rocky Linux](https://img.shields.io/badge/Rocky_Linux-10B981?style=flat-square&logo=rockylinux&logoColor=white) ![AlmaLinux](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![Fedora](https://img.shields.io/badge/Fedora-51A2DA?style=flat-square&logo=fedora&logoColor=white) ![RHEL](https://img.shields.io/badge/RHEL-EE0000?style=flat-square&logo=redhat&logoColor=white) ![Alibaba Cloud Linux](https://img.shields.io/badge/Alibaba_Cloud_Linux-FF6A00?style=flat-square&logo=alibabacloud&logoColor=white)

![openEuler](https://img.shields.io/badge/openEuler-555555?style=flat-square) ![Anolis](https://img.shields.io/badge/Anolis-555555?style=flat-square) ![Kylin](https://img.shields.io/badge/Kylin-555555?style=flat-square) ![UOS](https://img.shields.io/badge/UOS-555555?style=flat-square) ![TencentOS](https://img.shields.io/badge/TencentOS-555555?style=flat-square) ![EulerOS](https://img.shields.io/badge/EulerOS-555555?style=flat-square) ![Kali](https://img.shields.io/badge/Kali-555555?style=flat-square) ![Armbian](https://img.shields.io/badge/Armbian-555555?style=flat-square)

![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT Panel](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

Same payload everywhere, no per-distro branches: the installer reads `ID` from `/etc/os-release`, falls back to whichever of `apt-get` / `dnf` / `yum` exists, and finds the right vhost whether nginx came from BT Panel or from the distro. Add `--no-nginx` to leave nginx untouched.

## Screenshots

![Console dashboard](docs/dashboard-dark.png)

![Login page](docs/login-dark.png)

Dashboard shown with demo data. Tables collapse into cards on phones.

- Eight KPIs: HTTP hits, SSH connections, credential attempts, shell sessions, commands, downloads, password-change traps, currently banned
- World map of source IPs: dotted world base, cities scale with hit count, `24H / 7D / 30D` switch, plus hourly bars and top countries/cities
- Event table annotated with IP geolocation; the `▾` menu offers copy IP, same-IP domains, and a Shodan lookup

## What gets installed

| Component | Behaviour | Default |
|---|---|---|
| SSH honeypot | Fake sshd (OpenSSH banner), accepts every login, logs username/password/commands/download URLs, then fakes a "password expired" prompt to bait a new password (interactive logins are walked through it; non-interactive one-shot clients are refused with exit status 1, like the real thing) | `0.0.0.0:2222` |
| HTTP decoys | nginx snippet: `.env`, `wp-login.php`, `phpmyadmin`, backup-file probes all hit a fake login page and get logged | inside site 80/443 |
| Auto-ban | Same IP 3 hits in 7 days → ipset ban for 6 hours, own iptables jump, loopback and private ranges never banned | every 2 min |
| Console | Standalone page + API, PBKDF2 login, events / geolocation / behaviour / password traps, world map, manual ban and unban, switches, log purge | `127.0.0.1:8092` |

## Requirements

- Linux with systemd (Debian/Ubuntu, CentOS/RHEL/Alma/Rocky all fine)
- Python 3.6+ — the panel uses only the standard library; the SSH honeypot needs `paramiko`, installed by the script
- Optional: ipset + iptables (auto-ban), nginx (HTTP decoys and console entry)

## Repo layout

```
install.sh          installer (flags, deps, systemd units, nginx attach, self-check)
uninstall.sh        removes only what it wrote, matching #honeypot-kit markers
upgrade.sh          swap the program, keep config
bin/sshpot.py       fake sshd
bin/panel.py        console backend (stdlib HTTP server)
conf/guard.sh       ban sweeper, run by a systemd timer every 2 minutes
conf/*.tpl          nginx snippet templates (http{} and server{})
lib/nginx_attach.py parses server{} blocks and inserts the snippet (BT Panel and plain nginx)
web/                console page and decoy pages
AGENTS.md           install contract for AI agents: what to run, what to verify, what not to touch, how to roll back
README.en.md        this file
LICENSE             AGPL-3.0
```

## Install

### Option 1 — one command (recommended, nothing to download first)

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash
```

Attach it to a site (console then lives at `https://your-domain/honeypot/`):

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- \
  --domain www.example.com --ssh-port 2222 --panel-port 8092
```

The `.sh` is a self-extracting single file: the whole package (program, pages, decoys, templates) is base64-embedded, unpacked to a temp dir and deleted after install. It downloads nothing at runtime, so a flaky CDN can't leave you half-installed.

> Piping into bash consumes stdin, so the interactive prompts fall back to defaults. Use option 2 if you want to confirm each value.
> Integrity: the sha256 of the embedded package is in the script header comment, and `SHA256SUMS.txt` sits next to the release files — `curl -fsSLO <package url> && sha256sum -c SHA256SUMS.txt`.

### Option 2 — offline tarball (interactive, all flags available)

```bash
# versioned tarball (~96 KB), verify first
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.25.tar.gz
curl -fsSLO https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar xzf honeypot-kit-1.0.25.tar.gz && cd honeypot-kit
sudo bash install.sh                       # interactive
# or
sudo bash install.sh --yes --domain www.example.com --ssh-port 2222 --panel-port 8092
```

Interactive mode asks, in order: instance name → SSH port → panel port → console path → **which site to attach to** → console user.

The domain prompt just takes Enter: the default `auto` detects the public IP, trying cloud metadata (Aliyun/Tencent/`169.254.169.254`) → the public IP bound directly to a NIC → a public echo service → the source address of the default route. It prints the detected IP **with its source and a candidate list** (e.g. `candidates: NIC 10.0.0.8 | egress 203.0.113.7` — if those differ, outbound traffic leaves through another machine). All probes use `--noproxy`, so a machine-wide `http_proxy` can't make it detect the proxy's IP instead of its own. A machine with the public IP on the NIC skips the echo service entirely. It then attaches by IP and asks which listening port holds the `default_server` (usually 80), making the console `http://IP/honeypot/`.

Type `-` to install only the SSH honeypot and never touch nginx; type a domain to attach by domain, or an IP to attach by that IP. Flag equivalent: `--domain auto`.

Install ends by printing **console URL, username, password** (printed once), then runs a self-check: service state, port listening, SSH banner, panel page, login and authz, unauthenticated rejection, **the console entry through nginx**, ipset/iptables rules. The entry check requests `127.0.0.1:<ip-port>/honeypot/` with `Host: <domain/IP>` — a local 200 does not prove the public entry works; if it fails the installer says "the public entry will be 404" and why (nothing in front, no `default_server` on that port, should be https). Any failure exits non-zero with the commands to investigate.

The self-check also covers **port reachability**: it reads firewalld / ufw / iptables state, and if the honeypot port is blocked locally it prints the exact rule to add (`firewall-cmd --permanent --add-port=2222/tcp && firewall-cmd --reload`, `ufw allow 2222/tcp`, or `iptables -I INPUT -p tcp --dport 2222 -j ACCEPT`). **It never changes your firewall and never touches cloud security groups** — doing so tends to collide with rules BT Panel or the cloud vendor already maintain. If it's open locally but still unreachable, the cloud security group is missing an inbound rule for that TCP port.

### Option 3 — hand it to your AI agent, one sentence

Paste this one line to an agent that can run commands (Claude Code, Cursor, Codex, …). It installs, verifies, and hands back the URL and password:

> Install honeypot-kit on this server (a one-command honeypot, https://github.com/littleGabriel/honeypot-kit), verify it yourself once it's up, and give me the console URL, username and password.

Want only the SSH honeypot and nothing touching nginx? Add "don't touch nginx" to the end.

How to install, what must be verified, what must not be touched (production ports, firewalls, cloud security groups) and how to roll back all live in [`AGENTS.md`](AGENTS.md) at the repo root — the agent reads it, so the prompt doesn't have to repeat any of that.

## Parameters

Every flag `install.sh` takes (when piping, pass them as `sudo bash -s -- <flags>`):

| Flag | Default | Meaning |
|---|---|---|
| `--name <instance>` | `default` | Instance name when running several; directories, units and logs get a `-<instance>` suffix |
| `--ssh-port <port>` | `2222` | Port the fake sshd listens on; your real sshd stays where it is |
| `--panel-port <port>` | `8092` | Panel backend port, bound to `127.0.0.1` only |
| `--panel-path <path>` | `/honeypot` | Public console path (nginx proxies this prefix) |
| `--domain <domain/IP/auto/->` | asked interactively | Which existing site to attach to. A domain matches `server_name`; an IP attaches by IP; `auto` detects the public IP and attaches by it; `-` means no HTTP at all |
| `--ip-port <port>` | `80` | Which port's site should catch bare-IP requests (used with IP attachment) |
| `--vhost <file>` | auto-matched | Point at the nginx site file to edit instead of auto-detecting |
| `--nginx-main <file>` | auto-detected | nginx main config; when it differs from the system default, `nginx -t` / reload are skipped |
| `--admin-user <user>` | `admin` | Console username |
| `--admin-pass <pass>` | random | Console password; empty means random, printed once, never stored in clear text |
| `--no-nginx` | — | Never touch nginx: SSH honeypot + panel only (panel is local-only, reverse-proxy or tunnel it yourself) |
| `--no-firewall` | — | Skip ipset/iptables auto-banning |
| `--yes` / `-y` | — | Non-interactive, all defaults; required when piping or it waits for input |

One trap: `--domain auto` still edits nginx — it means "no domain, attach by IP", not "no website". To leave nginx completely alone, pass `-` or `--no-nginx`.

## Attaching to an existing site

`install.sh` looks for a vhost whose `server_name` matches `--domain` under BT Panel's `/www/server/panel/vhost/nginx` and under plain nginx's `/etc/nginx/sites-enabled`, `/etc/nginx/conf.d`, `/etc/nginx/sites-available` (Debian/Ubuntu sites are symlinked into `sites-enabled`; symlinks are followed). It inserts two includes:

- at the top of `http{}`: a log format named `honey_<instance>` (no name clash when you run several instances)
- inside the target `server{}`: the decoy locations plus the `/honeypot/` reverse proxy

It backs up first (`*.hp-bak-<timestamp>`), runs `nginx -t`, and rolls back automatically if the test fails. Under BT Panel it uses `/www/server/nginx/sbin/nginx`; otherwise the configured conf-path.

`--domain` also accepts **a server IP** (or `auto`): then it doesn't match `server_name` but attaches to the `default_server` on that port — the server block answering bare-IP requests — with the console at `http://IP/honeypot/`. IPs have no certificate, so that path is HTTP only; pick the listening port with `--ip-port`, default 80.

Two preconditions, checked and warned about on the spot:

- **nginx must be what receives requests on that port.** If envoy / a cloud load balancer / another reverse proxy sits in front, editing nginx configs changes nothing and `/honeypot/` stays 404. Install with `--no-nginx` and proxy it yourself, or point `--ip-port` at the port nginx actually listens on.
- **That port needs a `default_server`** (or at least a server block catching bare-IP requests). Without one, bare-IP requests land in the first server block, which may be a different file than the one edited — use `--vhost` to name the file that really receives them, or attach by domain instead.

No `--domain`, or `--no-nginx`: you get the SSH honeypot plus a `127.0.0.1:8092` backend, so reach the console over an SSH tunnel: `ssh -L 8092:127.0.0.1:8092 root@server`, then open `http://127.0.0.1:8092/`. The console path defaults to `/honeypot/`, change it with `--panel-path`.

## Several instances side by side

```bash
sudo bash install.sh --name shop --ssh-port 2223 --panel-port 8093 --domain shop.example.com
```

A different instance name means separate directories, ports, ipset sets, iptables chains, systemd units and logs.

## Upgrade / uninstall

If you installed with the one-liner, the management scripts are already in the instance directory — call them directly, no download:

```bash
sudo /opt/honeypot/uninstall.sh --yes                        # default instance
sudo /opt/honeypot-shop/uninstall.sh --name shop --yes        # named instance
sudo /opt/honeypot-shop/uninstall.sh --name shop --keep-data  # keep logs and state
```

Or let the installer run them for you:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- uninstall --name shop --yes
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.25.sh | sudo bash -s -- upgrade --name shop
```

From the tarball, run inside the unpacked directory:

```bash
sudo bash upgrade.sh --name shop                 # swap program, keep config/account/logs (auto backup)
sudo bash uninstall.sh --name shop               # clean removal: stop units, drop nginx includes, delete rules and dirs
sudo bash uninstall.sh --name shop --keep-data   # keep logs and state
```

Uninstall removes only what it wrote; nginx edits are cut out precisely by their `#honeypot-kit` markers.

## Security boundaries

- The SSH honeypot **executes nothing**: `sshpot.py` contains no `subprocess` / `os.system` / `popen` / `eval`; every response is a fixed string from a table. The only file it opens is the log, the only socket is the listener.
- The honeypot runs inside a systemd sandbox: `NoNewPrivileges` / `PrivateTmp` / `ProtectSystem=full` / `ProtectHome` / `MemoryLimit=256M`, restart on failure after 3s.
- The panel binds `127.0.0.1` only and must be reached through nginx. Accounts use PBKDF2-HMAC-SHA256 (200k iterations), sessions slide for 8 hours, 8 failures in 5 minutes locks the account.
- Logs contain **plaintext passwords typed by attackers**, mode `0600/0640`. Keep them out of any web-readable directory.
- Auto-ban installs its own iptables jump; uninstall removes it precisely and leaves your existing rules alone.

## FAQ

**Console 404.** The "console entry reachable through nginx" self-check line names the cause. The three usual ones: ① the auto-detected IP isn't the one you browse from (the machine egresses through a NAT gateway or proxy, so detection returns the egress address) — rerun with `--domain <your public IP>`; ② nginx isn't what listens on port 80 (envoy, cloud LB…) so nginx edits do nothing; ③ no `default_server` on that port, so bare-IP requests land on another site — attach by domain or use `--vhost`.

**Console 502.** Separate who returned it. ① The panel is restarting or on a different port than nginx expects (changed `--panel-port` without rerunning install): `systemctl status honeypot-panel`, `ss -lntp | grep 8092`. ② A proxy in your own network returned it: check `/var/log/nginx/access.log` on the server — if your request isn't there, it never reached the machine; bypass the proxy or add a direct-connect rule. ③ The panel really died: `journalctl -u honeypot-panel -n 50`.

**Can't reach 2222 from outside.** The self-check line about the local firewall prints the exact command; if it's open locally, the cloud security group needs an inbound rule.

**Honeypot log stops growing.** Check permissions and disk space on `/var/log/honeypot*/sshpot.log`. To clear it, use the console's "purge SSH log" (it restarts the honeypot, which holds an open fd — truncating the file directly loses new entries).

**Temporarily disable banning.** Console switch, or `touch /opt/honeypot/DISABLE`.

## Changelog

Real-machine issues found across installs, fixed between 1.0.15 and 1.0.25:

| Version | Fix |
|---|---|
| 1.0.15 | Sites living only in `/etc/nginx/sites-enabled` (common on Ubuntu/Debian) were reported as "site config not found"; backup files got picked up by `include sites-enabled/*` and caused `duplicate default server` |
| 1.0.16 | BT Panel writes `server` then a newline then `{`, which the old matcher missed; a file holding both an 80 redirect and a 443 SSL block needs both `server{}` blocks attached |
| 1.0.17 | If the site already sets `client_body_buffer_size`, repeating it in the snippet made `nginx -t` fail with `directive is duplicate` and roll everything back |
| 1.0.18 | `log_format honey` had a fixed name and clashed with a second instance on the same host; now suffixed per instance (`honey_default`, `honey_shop`) |
| 1.0.19 | The internal decoy `location = /hp-kit-decoy.html` hit `duplicate location` when a second instance was added to the same site; path now carries the instance suffix |
| 1.0.25 | README gains a full parameter table (all 13 flags with defaults), and spells out that `--domain auto` still edits nginx — use `-` or `--no-nginx` to leave nginx alone |
| 1.0.24 | The "hand it to your AI agent" prompt is now literally one sentence: say what to install, verify it, report URL and password — the rest lives in `AGENTS.md` |
| 1.0.23 | Non-interactive logins (`ssh host 'cmd'`) now get the expired-password refusal too: the attempted command is still recorded, then the client is told to change its password and the session exits 1; the console labels those events as an expired-password notice |
| 1.0.22 | Repo relicensed AGPL-3.0 with `LICENSE`, English README, social preview; tarball ships the license and the English readme |
| 1.0.21 | Console logo (minimal jar + shield + lock mark, inlined into the page so it costs no request), shared by login page and header, favicon replaced |
| 1.0.20 | Console rebuilt as a black-background, phosphor-green terminal UI; added the world map of source IPs (country/city/count, 24H·7D·30D, hourly bars); geolocation now carries country code and lat/lon with fallbacks from ip-api to ipwho.is to ipinfo.io; fixed a missing `ThreadPoolExecutor` import that left geolocation stuck on `-` |

Combinations not yet verified on real machines: non-Ubuntu Debian family such as Debian 12, CentOS 7 (yum with Python 3.6), Apache or Caddy in front as a reverse proxy, and IPv6-only sites. When something fails there, check the same way: first whether the self-check picked the right "site config directory", then the exact `nginx -t` error.

## License

AGPL-3.0. If you modify it and offer it as a network service, you must publish your modified source — that's the difference between AGPL and GPL. Don't use it if that bothers you.
