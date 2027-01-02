<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit

A honeypot that sits next to the site you already run: a fake sshd to harvest brute-force credentials, HTTP decoys for admin-panel scanners, automatic banning, and a dark web console with its own login.
No Docker, no extra box, no touching your existing vhosts.

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![AlmaLinux](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT Panel](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

Current version `1.0.31`  ·  [中文](README.md) · **English**

## Install

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash
```

One line, all defaults (SSH honeypot 2222, panel 127.0.0.1:8092, mounted at `/honeypot/` of the current site). A self-extracting single file: code, pages and decoys are embedded, nothing else is downloaded.

To set ports/domain one by one (it asks), use the tarball — also one line:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.31.tar.gz | tar xz && sudo bash honeypot-kit/install.sh
```

**Reachability depends on which one you run:**

- The two commands above (no `--no-nginx`): the console is mounted through nginx and is **reachable from the internet** — `http://IP/honeypot/` or `https://domain/honeypot/`.
- With `--no-nginx` (or `-` at the domain prompt): **local only** — the panel binds `127.0.0.1:8092`; from outside, tunnel in with `ssh -L 8092:127.0.0.1:8092 root@server` and open `http://127.0.0.1:8092/`.
- The SSH honeypot (2222 by default) listens publicly either way — that is the point of it.

It ends by printing the console URL, username and password (shown once) and running an 18-item self-check.

## Parameters

| Flag | Default | Meaning |
|---|---|---|
| `--name <instance>` | `default` | Instance name when running several; dirs, units and logs get a `-<instance>` suffix |
| `--ssh-port <port>` | `2222` | Port the fake sshd listens on; your real sshd stays put |
| `--panel-port <port>` | `8092` | Panel backend, bound to `127.0.0.1` only |
| `--panel-path <path>` | `/honeypot` | Public console path |
| `--domain <domain/IP/auto/->` | asked interactively | Which existing site to attach to. Domain matches `server_name`, IP attaches by IP, `auto` detects the public IP, `-` means no HTTP |
| `--ip-port <port>` | `80` | Which port's site catches bare-IP requests |
| `--vhost <file>` | auto-matched | Point at the nginx site file to edit |
| `--nginx-main <file>` | auto-detected | When it differs from the system default, `nginx -t` / reload are skipped |
| `--admin-user` | `admin` | Console username |
| `--admin-pass` | random | Empty means random; printed once, never stored in clear text |
| `--no-nginx` | — | Never touch nginx (panel becomes local-only) |
| `--no-firewall` | — | Skip ipset/iptables auto-banning |
| `--yes` / `-y` | — | Non-interactive, all defaults; required when piping |

`--domain auto` still edits nginx — it means "no domain, attach by IP", not "no website". Use `-` or `--no-nginx` to leave nginx alone.

## Screens

![Console dashboard](docs/dashboard-dark.png)

Demo data in the screenshot. Eight KPIs, a world map of sources (24H/7D/30D), top countries/cities, an event table with IP geolocation (`▾` copies the IP or looks up its domains); tables become cards on phones.

## Attaching to a site

With `--domain`, it looks for a vhost whose `server_name` matches under BT Panel's `/www/server/panel/vhost/nginx` or plain nginx's `sites-enabled` / `conf.d`, then inserts two includes: a log format inside `http{}` (suffixed per instance) and the decoy locations plus the `/honeypot/` proxy inside the target `server{}`. It backs up to `*.hp-bak-*`, runs `nginx -t`, and rolls back on failure.

Attaching by IP has two preconditions the installer checks: nginx must be what receives that port (envoy or a load balancer in front → use `--no-nginx` and proxy yourself), and that port needs a `default_server` (otherwise bare-IP requests land elsewhere — point `--vhost` at the right file).

With no HTTP at all, reach the console through a tunnel: `ssh -L 8092:127.0.0.1:8092 root@server`, then open `http://127.0.0.1:8092/`.

## Upgrade / uninstall

Same entry point for all three; no instance name needed — if you have several, they get listed for you:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- uninstall --yes                # uninstall
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- uninstall --keep-data --yes    # uninstall, keep logs and state
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.31.sh | sudo bash -s -- upgrade                        # upgrade, config and logs untouched
```

The local script does exactly the same: `sudo bash /opt/honeypot/uninstall.sh --yes`.

## Safety boundaries

- The fake sshd executes nothing: no `subprocess/os.system/eval`, every output is a lookup table, the only file it opens is the log.
- systemd sandbox: `NoNewPrivileges` / `PrivateTmp` / `ProtectSystem=full` / `MemoryLimit=256M`, restart after 3 seconds.
- The panel binds `127.0.0.1` only; PBKDF2 with 200k rounds, 8-hour sessions, 8 failures in 5 minutes locks the account.
- Logs contain attacker-supplied plaintext passwords, mode `0600` — keep them out of public directories.
- The installer never edits your firewall and never touches cloud security groups; when a port is blocked it only prints the rule to add.

## FAQ

**Console 404**: the self-check names the cause — usually the detected IP isn't the one you browse from (NAT/proxy); rerun with `--domain <your public IP>`.
**Console 502**: find who returned it — `systemctl status honeypot-panel`, and whether `/var/log/nginx/access.log` has your request at all.
**Port 2222 unreachable**: after the local firewall is opened, the cloud security group is still missing an inbound rule.
**Logs stop growing**: check permissions and disk on `/var/log/honeypot*/sshpot.log`; to clear, use the console button — it restarts the honeypot for you.

## Hand it to an AI agent

Copy this whole block to the agent:

```
Install honeypot-kit on this server (one-command honeypot, https://github.com/littleGabriel/honeypot-kit), verify it yourself once it's up, and give me the console URL, username and password.
```

Append "don't touch nginx" for the SSH honeypot alone. How to install, what to verify, what not to touch and how to roll back all live in [`AGENTS.md`](AGENTS.md).

## Version

`1.0.31` trims this README (long paragraphs and the historical fix table moved to [Releases](https://github.com/littleGabriel/honeypot-kit/releases)). Real-machine nginx issues (BT Panel's newline brace style, backup files matched by `include`, duplicate `client_body_buffer_size`, clashing `log_format`) were fixed across 1.0.15–1.0.19.

## License

AGPL-3.0. If you run a modified version as a network service, you have to publish your changes — that's the part that differs from GPL.
