# audit-host

A single-file, read-only Linux host and Docker security posture audit by
[Argus Metis](https://argus-metis.com). It prints a colour-coded report of the
things that most often expose a self-hosted VPS: public listeners, weak SSH
settings, unexpected UID 0 accounts, cron and systemd persistence, linker
preload hooks, missing automatic updates, a silently broken fail2ban jail,
Docker ports that ignore the host firewall, Docker Engine and containerd
versions with outstanding fixes, and OpenSSH judged by the Ubuntu package
version (USN) rather than its upstream version number.

It modifies nothing, installs nothing, makes no outbound connections and sends
no telemetry. Read it before you run it: the whole tool is one shell script.

Version 1.1.0 (2027-01-01) adds the Docker Engine 29.8.2 floor for
CVE-2026-92543, an `insecure-registries` warning, containerd checks against
GHSA-mg9q-2m7w-vv47 and an Ubuntu 24.04 OpenSSH package/USN check.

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
for socket checks and `dpkg` on Debian/Ubuntu for OpenSSH package version
comparison. `ssh`, `systemctl`, `fail2ban-client`, `docker`, `containerd` and
`ctr` are used when present and skipped with an `[INFO]` line when absent. It was tested on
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
- Docker posture: `daemon.json` hardening (including a warning when
  `insecure-registries` has entries), `docker` group membership, and running
  containers for root user, privileged mode, host networking and public port
  bindings.
- Docker Engine version against the 29.8.2 floor for CVE-2026-92543 (a
  registry TLS bypass that can leak `X-Registry-Auth`). With only the CLI
  reachable, an old client is reported as a warning, since the engine may
  differ.
- containerd version against GHSA-mg9q-2m7w-vv47 (CVE-2026-156993; fixed in
  2.4.4, 2.3.9 and 2.0.15 on their lines; checkpoint restore can run a host
  binary). Reads `containerd --version`, `ctr --version`, Docker's
  `containerd.io` package and distro package versions; other release lines are
  reported as outside the advisory's ranges. Advises against checkpoint/restore.
- OpenSSH server package version on Ubuntu 24.04 against the USN-8928-1
  reference `1:9.6p1-3ubuntu13.20`, using `dpkg --compare-versions` so Ubuntu
  backports are counted and the upstream `9.6p1` number is not misread as old.
  Uses local package metadata and changelog only; no network calls.

## Sample output

Taken from a real run inside a clean Ubuntu 24.04 container with no SSH server,
fail2ban or Docker installed (warnings are expected there):

```
Argus Metis - host & Docker security posture audit (kit v1.1.0)
Read-only audit. Nothing is modified.
Host: 10b336d20c9a | User: root (UID 0) | Time: 2027-01-01T18:08:46Z

== Listening TCP/UDP sockets ==
[INFO] Neither ss nor netstat is available; listening-socket check skipped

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
[INFO] Docker is not installed; Docker checks skipped

== containerd (GHSA-mg9q-2m7w-vv47) ==
[INFO] containerd not detected (no containerd or ctr binary and no containerd package); containerd checks skipped
[INFO] Advice: do not use checkpoint/restore (ctr checkpoint / ctr restore) with untrusted checkpoint images (GHSA-mg9q-2m7w-vv47)

== Summary ==
RESULT   COUNT
PASS     4
WARN     3
FAIL     0
INFO     11

Verdict: WARN - 3 warning(s) to review before go-live.
```

With OpenSSH installed and weak settings induced, the same run reports them
explicitly. The OpenSSH package line stays a PASS because the Ubuntu package
has the backported fix; Docker and containerd lines come from the version
checks added in 1.1.0 (this container has only the Docker CLI, version 29.1.3,
and containerd 2.2.1):

```
== SSH effective configuration ==
[INFO] Effective values source: sshd -T
[FAIL] PermitRootLogin=yes: root password login is permitted
[FAIL] PasswordAuthentication=yes: SSH password login is enabled
[PASS] KbdInteractiveAuthentication no
[PASS] PubkeyAuthentication yes
[WARN] SSH port is 22 (OpenSSH default): move it to a non-default port (kit default 2222) to cut scanner noise
[PASS] OpenSSH Ubuntu 24.04 package 1:9.6p1-3ubuntu13.20 is at or above the USN reference 1:9.6p1-3ubuntu13.20 (USN-8928-1; Ubuntu backports counted, upstream OpenSSH_9.6p1 is not compared directly)
[INFO] Local package changelog (/usr/share/doc/openssh-server/changelog.Debian.gz) records the USN-8928-1 fixes (CVE-2026-106552 family)

== Docker posture ==
[WARN] Docker client version 29.1.3 is older than 29.8.2 (CVE-2026-92543). With no reachable daemon this may be the client only; run 'docker version' as root and upgrade the engine to 29.8.2 or newer

== containerd (GHSA-mg9q-2m7w-vv47) ==
[INFO] containerd 2.2.1 is outside the affected ranges of GHSA-mg9q-2m7w-vv47 (2.0 <2.0.15, 2.3 <2.3.9, 2.4 <2.4.4); confirm with your vendor before relying on it (source: containerd --version)
```

## Safety

- Read-only. The script writes no files, changes no service and runs no
  firewall command. It only reads configuration and queries status commands.
- No network calls. Everything is inspected locally; the OpenSSH check
  compares the local package version with `dpkg` and reads the local package
  changelog, and says when status needs checking against Ubuntu USNs.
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
