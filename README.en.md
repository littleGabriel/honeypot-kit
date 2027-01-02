<img src="docs/logo/logo-256.png" width="88" alt="honeypot-kit logo">

# honeypot-kit

A honeypot that sits next to the site you already run: a fake sshd to harvest brute-force credentials, HTTP decoys for admin-panel scanners, automatic banning, and a dark web console with its own login.
No Docker, no extra box, no touching your existing vhosts.

![Debian](https://img.shields.io/badge/Debian-A81D33?style=flat-square&logo=debian&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=flat-square&logo=ubuntu&logoColor=white) ![Mint](https://img.shields.io/badge/Linux_Mint-87CF3E?style=flat-square&logo=linuxmint&logoColor=white) ![RPi](https://img.shields.io/badge/Raspberry_Pi_OS-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white) ![Deepin](https://img.shields.io/badge/Deepin-333333?style=flat-square&logo=deepin&logoColor=white)

![CentOS](https://img.shields.io/badge/CentOS-262577?style=flat-square&logo=centos&logoColor=white) ![Rocky](https://img.shields.io/badge/Rocky_Linux-10B981?style=flat-square&logo=rockylinux&logoColor=white) ![Alma](https://img.shields.io/badge/AlmaLinux-0F4266?style=flat-square&logo=almalinux&logoColor=white) ![Fedora](https://img.shields.io/badge/Fedora-51A2DA?style=flat-square&logo=fedora&logoColor=white) ![RHEL](https://img.shields.io/badge/RHEL-EE0000?style=flat-square&logo=redhat&logoColor=white) ![AliyunLinux](https://img.shields.io/badge/Alibaba_Cloud_Linux-FF6A00?style=flat-square&logo=alibabacloud&logoColor=white)

![openEuler](https://img.shields.io/badge/openEuler-555555?style=flat-square) ![Anolis](https://img.shields.io/badge/Anolis-555555?style=flat-square) ![Kylin](https://img.shields.io/badge/Kylin-555555?style=flat-square) ![UOS](https://img.shields.io/badge/UOS-555555?style=flat-square) ![TencentOS](https://img.shields.io/badge/TencentOS-555555?style=flat-square) ![EulerOS](https://img.shields.io/badge/EulerOS-555555?style=flat-square) ![Kali](https://img.shields.io/badge/Kali-555555?style=flat-square) ![Armbian](https://img.shields.io/badge/Armbian-555555?style=flat-square)

![nginx](https://img.shields.io/badge/nginx-009639?style=flat-square&logo=nginx&logoColor=white) ![BT](https://img.shields.io/badge/BT_Panel-555555?style=flat-square)

Current version `1.0.32`  ·  [中文](README.md) · **English**

## Install

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/honeypot-kit-1.0.32.tar.gz | tar xz && sudo bash honeypot-kit/install.sh
```

One line, fully interactive: instance name, SSH port, console port and path, and where to mount it.

**Reachability, before you hit a dead URL:**

- Mounted on a site (default, Enter mounts by IP): the console is **reachable from the internet** — `http://IP/honeypot/` or `https://domain/honeypot/`
- Domain set to `-`: **local only** — the panel binds `127.0.0.1:8092`; tunnel in with `ssh -L 8092:127.0.0.1:8092 root@server`

It ends by printing the console URL, username and password (shown once) and running an 18-item self-check: services, ports, banner, panel, login, unauthenticated rejection, the entry through nginx, ipset/iptables rules.

## Screens

![Console dashboard](docs/dashboard-dark.png)

Demo data in the screenshot. Eight KPIs, a world map of sources (24H/7D/30D), top countries/cities, an event table with IP geolocation (`▾` copies the IP or looks up its domains); tables become cards on phones.

## Upgrade / uninstall

One entry point for all three; no instance name needed — if you have several, they get listed:

Uninstall:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- uninstall --yes
```

Uninstall but keep logs and state:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- uninstall --keep-data --yes
```

Upgrade the program, config and logs untouched:

```bash
curl -fsSL https://honeypot-kit-dist.oss-cn-hongkong.aliyuncs.com/hp-install-1.0.32.sh | sudo bash -s -- upgrade
```

The local script does exactly the same: `sudo bash /opt/honeypot/uninstall.sh --yes`.

## Safety boundaries

- The fake sshd executes nothing: no `subprocess/os.system/eval`, every output is a lookup table, the only file it opens is the log.
- systemd sandbox: `NoNewPrivileges` / `PrivateTmp` / `ProtectSystem=full` / `MemoryLimit=256M`, restart after 3 seconds.
- The panel binds `127.0.0.1` only; PBKDF2 with 200k rounds, 8-hour sessions, 8 failures in 5 minutes locks the account.
- Logs contain attacker-supplied plaintext passwords, mode `0600` — keep them out of public directories.
- The installer never edits your firewall and never touches cloud security groups; when a port is blocked it only prints the rule to add.

## FAQ

1. **Console 404**: the self-check names the cause — usually the detected IP isn't the one you browse from (NAT/proxy); rerun with `--domain <your public IP>`.
2. **Console 502**: find who returned it — `systemctl status honeypot-panel`, and whether `/var/log/nginx/access.log` has your request at all.
3. **Port 2222 unreachable**: after the local firewall is opened, the cloud security group is still missing an inbound rule.
4. **Logs stop growing**: check permissions and disk on `/var/log/honeypot*/sshpot.log`; to clear, use the console button — it restarts the honeypot for you.

## Hand it to an AI agent

**Install**:

```
Install honeypot-kit on this server (one-command honeypot, https://github.com/littleGabriel/honeypot-kit), use the default ports and mount point, verify it yourself once it's up, and give me the console URL, username and password.
```

**Upgrade**:

```
Upgrade honeypot-kit on this server (https://github.com/littleGabriel/honeypot-kit) to the latest release; leave config, logs and the account untouched; verify it yourself afterwards.
```

**Uninstall**:

```
Uninstall honeypot-kit from this server (https://github.com/littleGabriel/honeypot-kit), keep the logs and ban records, and check for leftovers when you are done.
```

Want the fake sshd only — no HTTP decoy, nginx left alone — append "don't touch my nginx" to the install block. How to install, what to verify, what not to touch and how to roll back all live in [`AGENTS.md`](AGENTS.md).

## Version

See [Releases](https://github.com/littleGabriel/honeypot-kit/releases). Since 1.0.32 the interactive installer is the only install path, and its text follows your locale (zh/en).

## License

AGPL-3.0. If you run a modified version as a network service, you have to publish your changes — that's the part that differs from GPL.
