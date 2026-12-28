# audit-host

A single-file, read-only Linux host and Docker security posture audit by
[Argus Metis](https://argus-metis.com). It prints a colour-coded report of the
things that most often expose a self-hosted VPS: public listeners, weak SSH
settings, unexpected UID 0 accounts, cron and systemd persistence, linker
preload hooks, missing automatic updates, a silently broken fail2ban jail, and
Docker ports that ignore the host firewall.

It modifies nothing, installs nothing, makes no outbound connections and sends
no telemetry. Read it before you run it: the whole tool is one shell script.

## Quick start

Download, read, then run:

```bash
curl -fsSLO https://argus-metis.com/downloads/audit-host.sh
less audit-host.sh
bash audit-host.sh
```

Or clone this repository:

```bash
git clone https://github.com/argus-metis/audit-host.git
cd audit-host
less audit-host.sh
bash audit-host.sh
```

Run it as root for the complete set of checks. As an ordinary user it still
runs, and checks that need privilege are reported as `[INFO]` instead of
failing.

Requirements: Bash 4+, and the usual coreutils, plus `procps` and `iproute2`
for socket checks. `ssh`, `systemctl`, `fail2ban-client` and `docker` are used
when present and skipped with an `[INFO]` line when absent. It was tested on
Ubuntu 24.04; it should work on other systemd distributions, with the Ubuntu
specific fail2ban notes applying only where that packaging is present.

## Usage

```
audit-host.sh [--no-color] [-h|--help]
```

| Option | Meaning |
| --- | --- |
| `--no-color` | Disable ANSI colour. Colour is also disabled when stdout is not a TTY or `NO_COLOR` is set. |
| `-h`, `--help` | Show help and exit. |

Exit status:

| Code | Meaning |
| --- | --- |
| `0` | No `[FAIL]` findings (warnings and info only) |
| `1` | At least one `[FAIL]` finding |
| `2` | Invalid arguments |

## What it checks

- Listening TCP and UDP sockets, flagging non-loopback and public listeners.
- Effective SSH configuration from `sshd -T`: `PermitRootLogin`,
  `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PubkeyAuthentication`
  and port. Skips cleanly when no OpenSSH server config is present.
- Any UID 0 account other than `root`.
- `authorized_keys` files under `/root` and `/home/*`, including
  count, key lines and permissions.
- Cron sources: `/etc/crontab`, `/etc/cron.d`, `/etc/cron.*` and user crontabs.
- Custom and enabled systemd units and timers.
- `/etc/ld.so.preload` and `LD_PRELOAD` references in environment and shell
  startup files.
- `unattended-upgrades` package, APT configuration and service state.
- fail2ban service state and the `sshd` jail, including the Ubuntu 24.04
  `ssh.service` versus `sshd.service` journalmatch problem.
- Docker posture: `daemon.json` hardening, `docker` group membership, and
  running containers for root user, privileged mode, host networking and
  public port bindings.

## Sample output

Taken from a real run inside a clean Ubuntu 24.04 container with no SSH server,
fail2ban or Docker installed (warnings are expected there):

```
Argus Metis - host & Docker security posture audit (kit v1.0.0)
Read-only audit. Nothing is modified.
Host: 63f017c6d524 | User: root (UID 0) | Time: 2026-12-28T02:37:56Z

== Listening TCP/UDP sockets ==
[PASS] No TCP/UDP listeners on public addresses (loopback: 0, Tailscale-only: 0)

== SSH effective configuration ==
[INFO] No OpenSSH server configuration found; SSH checks skipped

== UID 0 accounts ==
[PASS] Only 'root' has UID 0
[INFO] UID 0 entries in /etc/passwd: 1 (local file; directory accounts checked above)

== SSH authorized_keys (/root and /home/*) ==
[INFO] No authorized_keys files found under /root or /home/* (keys may live in a different location, e.g. SSH CA)

== Scheduled jobs (cron) ==
[PASS] /etc/cron.d/e2scrub_all: 2 active line(s)
[INFO] Periodic-script entries inspected in /etc/cron.*: 3
[INFO] No /etc/crontab present

== Systemd units and timers ==
[INFO] systemctl not available; systemd checks skipped

== Dynamic linker preload ==
[PASS] No /etc/ld.so.preload (no system-wide library preload)
[PASS] No LD_PRELOAD references in /etc/environment or system shell startup files

== Automatic security updates (unattended-upgrades) ==
[WARN] unattended-upgrades package is not installed (security updates are not automatic)
[WARN] Automatic upgrades are not enabled in /etc/apt/apt.conf.d/20auto-upgrades
[INFO] /etc/apt/apt.conf.d/50unattended-upgrades not present or unreadable

== fail2ban (SSH brute-force protection) ==
[WARN] fail2ban is not installed (no automatic SSH brute-force banning)

== Docker posture ==
[WARN] /etc/docker/daemon.json is missing or unreadable; Docker runs with defaults (icc on, no log cap, no default no-new-privileges)
[INFO] docker group exists with no members
[INFO] Cannot query the Docker daemon as root (daemon not running, or user is not root and not in the docker group); container checks skipped

== Summary ==
RESULT   COUNT
PASS     5
WARN     4
FAIL     0
INFO     9

Verdict: WARN - 4 warning(s) to review before go-live.
```

With OpenSSH and fail2ban installed, the same run reports induced weak
settings explicitly:

```
== SSH effective configuration ==
[INFO] Effective values source: sshd -T
[FAIL] PermitRootLogin=yes: root password login is permitted
[FAIL] PasswordAuthentication=yes: SSH password login is enabled
[PASS] KbdInteractiveAuthentication no
[PASS] PubkeyAuthentication yes
[WARN] SSH port is 22 (OpenSSH default): move it to a non-default port (kit default 2222) to cut scanner noise
```

## Safety

- Read-only. The script writes no files, changes no service and runs no
  firewall command. It only reads configuration and queries status commands.
- No network calls. Everything is inspected locally.
- No secrets printed. Key material, environment values and file contents are
  not echoed; only counts, paths, permissions and effective settings.
- Root is needed only to read privileged paths and ask Docker about containers.
  Review the script, then run it as root if you want the full report.
- It is a snapshot, not a hardening tool. Use its findings to decide what to
  change, and keep a rollback path before you change anything.

## Full kits

The free script is the read-only front door to the paid, tested kits at
<https://argus-metis.com>: the VPS & Docker Hardening Kit (dry-run-by-default
hardening, fail2ban fix, Docker daemon and loopback-only Compose templates with
`UNDO.md`) and the Complete Operator Bundle. Nothing here is gated; the script
is complete as published.

## License

MIT. See [LICENSE](LICENSE).
