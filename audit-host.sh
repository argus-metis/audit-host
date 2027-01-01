#!/usr/bin/env bash
# =============================================================================
# Argus Metis - host & Docker security posture audit (read-only)
# Part of the Argus Metis Ubuntu 24.04 + Docker + Cloudflare Tunnel Hardening Kit
# Kit version: 1.1.0   Website: https://argus-metis.com   Contact: support@argus-metis.com
#
# This script only reads system state. It never writes files, reloads services
# or changes firewall rules. It is safe to run as a non-root user; checks that
# need root are marked [INFO] and skipped. Docker and fail2ban may be absent.
#
# New in 1.1.0: Docker Engine 29.8.2 floor (CVE-2026-92543) and an
# insecure-registries warning, containerd version checks against
# GHSA-mg9q-2m7w-vv47 (2.4.4 / 2.3.9 / 2.0.15), and OpenSSH judged by the
# Ubuntu 24.04 package version / USN status using dpkg --compare-versions
# instead of the upstream version number.
#
# Output lines: [PASS] [WARN] [FAIL] [INFO], then a summary table.
# Exit status: 0 clean or warnings only, 1 when any [FAIL] is reported,
#              2 on usage errors.
# =============================================================================
set -euo pipefail

readonly SCRIPT_NAME="${0##*/}"
readonly KIT_VERSION="1.1.0"

USE_COLOR=1
while (($# > 0)); do
  case "$1" in
    --no-color)
      USE_COLOR=0
      shift
      ;;
    -h|--help)
      cat <<EOF
${SCRIPT_NAME} - Argus Metis host & Docker security posture audit (kit v${KIT_VERSION})

Usage:
  ${SCRIPT_NAME} [--no-color] [-h|--help]

Options:
  --no-color   Disable ANSI colour (also disabled automatically when stdout is not a TTY
               or when the NO_COLOR environment variable is set).
  -h, --help   Show this help and exit.

Read-only: this script modifies nothing. Run as root for the complete set of checks;
as a non-root user it still runs and marks privileged checks as [INFO].

Checks performed:
  * Listening TCP/UDP sockets (flags non-loopback/public listeners)
  * Effective SSH configuration (PermitRootLogin, PasswordAuthentication, Port, pubkey)
  * UID 0 accounts (flags any account besides root with UID 0)
  * authorized_keys files under /root and /home/* (count, key lines, permissions)
  * cron sources (/etc/crontab, /etc/cron.d, /etc/cron.*, user crontabs)
  * Custom and enabled systemd units and timers
  * /etc/ld.so.preload and LD_PRELOAD references
  * unattended-upgrades package, APT configuration and service state
  * fail2ban service, sshd jail, and the Ubuntu 24.04 ssh.service vs sshd.service
    journalmatch issue
  * Docker daemon.json hardening, insecure-registries, docker-group
    membership, and running containers (root user, privileged mode, host
    networking, public port bindings)
  * Docker Engine version against the 29.8.2 floor for CVE-2026-92543
    (registry TLS bypass that can leak X-Registry-Auth)
  * containerd version against GHSA-mg9q-2m7w-vv47 (fixed in 2.4.4, 2.3.9,
    2.0.15; checkpoint restore can run a host binary)
  * OpenSSH judged by the Ubuntu 24.04 package version and USN status
    (dpkg --compare-versions), not by the upstream version number

Exit status:
  0  no [FAIL] findings (warnings and info only)
  1  at least one [FAIL] finding
  2  invalid arguments
EOF
      exit 0
      ;;
    *)
      printf '[FAIL] Unknown argument: %s (use --help)\n' "$1" >&2
      exit 2
      ;;
  esac
done

# -----------------------------------------------------------------------------
# Colour and counters
# -----------------------------------------------------------------------------
if (( USE_COLOR )) && [[ -t 1 ]] && [[ -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_BLUE=$'\033[34m'
else
  C_RESET=""
  C_BOLD=""
  C_GREEN=""
  C_YELLOW=""
  C_RED=""
  C_BLUE=""
fi

PASSED=0
WARNED=0
FAILED=0
INFOED=0

emit() {
  local level="$1"
  shift
  local color="$C_RESET"
  case "$level" in
    PASS) color="$C_GREEN"; PASSED=$((PASSED + 1)) ;;
    WARN) color="$C_YELLOW"; WARNED=$((WARNED + 1)) ;;
    FAIL) color="$C_RED"; FAILED=$((FAILED + 1)) ;;
    INFO) color="$C_BLUE"; INFOED=$((INFOED + 1)) ;;
  esac
  printf '%s[%s]%s %s\n' "$color" "$level" "$C_RESET" "$*"
}

pass() { emit PASS "$@"; }
warn() { emit WARN "$@"; }
fail() { emit FAIL "$@"; }
info() { emit INFO "$@"; }

section() { printf '\n%s== %s ==%s\n' "$C_BOLD" "$*" "$C_RESET"; }

have() { command -v "$1" >/dev/null 2>&1; }

# =============================================================================
# Version comparison helpers (kit 1.1.0)
# =============================================================================
# Fixed versions used by the checks below. Update these constants (and the docs
# in README.md and CHECKLIST.md) when a newer advisory raises them.
readonly DOCKER_ENGINE_FIXED="29.8.2"                  # CVE-2026-92543 / GHSA-7cfq-22r6-qp73
readonly CONTAINERD_FIXED_24="2.4.4"                   # GHSA-mg9q-2m7w-vv47 / CVE-2026-156993
readonly CONTAINERD_FIXED_23="2.3.9"
readonly CONTAINERD_FIXED_20="2.0.15"
readonly OPENSSH_NOBLE_FIXED="1:9.6p1-3ubuntu13.20"    # USN-8928-1 (2026-10-14), Ubuntu 24.04 noble

# normalize_semver <raw>: print MAJOR.MINOR.PATCH for the first version token
# in a string. Handles "v2.4.4", "29.8.2", "2.4.4-1~ubuntu.24.04~noble" and
# full tool output such as
# "containerd github.com/containerd/containerd/v2 v2.4.4 7c3aca7a...".
# Returns 1 when no dotted numeric triple is present.
normalize_semver() {
  local raw="${1:-}"
  if [[ "$raw" =~ (^|[[:space:]])v?([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
    printf '%s.%s.%s\n' "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"
    return 0
  fi
  return 1
}

# semver_ge <a> <b>: true when dotted numeric version a >= b.
semver_ge() {
  local a="${1:-}" b="${2:-}"
  local IFS=.
  local -a av=() bv=()
  local i
  read -r -a av <<< "$a"
  read -r -a bv <<< "$b"
  for i in 0 1 2; do
    if (( 10#${av[i]:-0} > 10#${bv[i]:-0} )); then
      return 0
    fi
    if (( 10#${av[i]:-0} < 10#${bv[i]:-0} )); then
      return 1
    fi
  done
  return 0
}

# assess_docker_version <raw>: STATUS|VERSION|FIXED
#   OLD     below the fixed version (CVE-2026-92543)
#   FIXED   exactly the fixed version
#   NEWER   above the fixed version
#   UNKNOWN missing or unparseable
assess_docker_version() {
  local raw="${1:-}" norm
  norm="$(normalize_semver "$raw" 2>/dev/null || true)"
  if [[ -z "$norm" ]]; then
    printf 'UNKNOWN|%s|%s\n' "${raw:-missing}" "$DOCKER_ENGINE_FIXED"
    return 0
  fi
  if ! semver_ge "$norm" "$DOCKER_ENGINE_FIXED"; then
    printf 'OLD|%s|%s\n' "$norm" "$DOCKER_ENGINE_FIXED"
  elif [[ "$norm" == "$DOCKER_ENGINE_FIXED" ]]; then
    printf 'FIXED|%s|%s\n' "$norm" "$DOCKER_ENGINE_FIXED"
  else
    printf 'NEWER|%s|%s\n' "$norm" "$DOCKER_ENGINE_FIXED"
  fi
}

# assess_containerd_version <raw>: STATUS|VERSION|FIXED
# GHSA-mg9q-2m7w-vv47 affected ranges: >=2.0.0 <2.0.15, >=2.3.0 <2.3.9,
# >=2.4.0 <2.4.4. Fixed: 2.4.4, 2.3.9, 2.0.15. Any other line (1.x, 2.1.x,
# 2.2.x, 2.5+) is outside the advisory's ranges and is reported as OTHER.
assess_containerd_version() {
  local raw="${1:-}" norm major minor fixed
  norm="$(normalize_semver "$raw" 2>/dev/null || true)"
  if [[ -z "$norm" ]]; then
    printf 'UNKNOWN|%s|-\n' "${raw:-missing}"
    return 0
  fi
  major="${norm%%.*}"
  minor="${norm#*.}"
  minor="${minor%%.*}"
  case "${major}.${minor}" in
    2.4) fixed="$CONTAINERD_FIXED_24" ;;
    2.3) fixed="$CONTAINERD_FIXED_23" ;;
    2.0) fixed="$CONTAINERD_FIXED_20" ;;
    *)
      printf 'OTHER|%s|-\n' "$norm"
      return 0
      ;;
  esac
  if ! semver_ge "$norm" "$fixed"; then
    printf 'OLD|%s|%s\n' "$norm" "$fixed"
  elif [[ "$norm" == "$fixed" ]]; then
    printf 'FIXED|%s|%s\n' "$norm" "$fixed"
  else
    printf 'NEWER|%s|%s\n' "$norm" "$fixed"
  fi
}

# assess_openssh_package <os_id> <os_version> <pkg_version> <sshd_version>
# Prints STATUS|INSTALLED|FIXED. OpenSSH is judged by the Ubuntu 24.04 package
# version (which carries Ubuntu's backported fixes), never by the upstream
# 9.6p1 number that sshd -V prints.
#   PATCHED       Ubuntu 24.04 package at or above OPENSSH_NOBLE_FIXED
#   OLD           Ubuntu 24.04 package below OPENSSH_NOBLE_FIXED
#   NON_UBUNTU    openssh-server version is not an Ubuntu package build
#   OTHER_RELEASE Ubuntu, but not 24.04: this kit's USN reference does not apply
#   NO_PACKAGE    sshd binary present without an openssh-server package
#   ABSENT        nothing installed
#   UNKNOWN       dpkg comparison failed
assess_openssh_package() {
  local os_id="${1:-}" os_ver="${2:-}" pkg="${3:-}" sshd_ver="${4:-}"
  pkg="${pkg//[[:space:]]/}"
  if [[ -z "$pkg" ]]; then
    if [[ -n "$sshd_ver" ]]; then
      printf 'NO_PACKAGE|%s|%s\n' "$sshd_ver" "$OPENSSH_NOBLE_FIXED"
    else
      printf 'ABSENT|-|%s\n' "$OPENSSH_NOBLE_FIXED"
    fi
    return 0
  fi
  if [[ "$pkg" != *ubuntu* ]]; then
    printf 'NON_UBUNTU|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
    return 0
  fi
  if [[ "$os_id" != "ubuntu" || "$os_ver" != "24.04" ]]; then
    printf 'OTHER_RELEASE|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
    return 0
  fi
  # Reject strings that are not a version at all; dpkg would otherwise
  # compare a malformed version and return a meaningless result.
  if [[ ! "$pkg" =~ ^([0-9]+:)?[0-9] ]]; then
    printf 'UNKNOWN|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
    return 0
  fi
  if have dpkg; then
    if dpkg --compare-versions "$pkg" ge "$OPENSSH_NOBLE_FIXED" 2>/dev/null; then
      printf 'PATCHED|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
      return 0
    fi
    if dpkg --compare-versions "$pkg" lt "$OPENSSH_NOBLE_FIXED" 2>/dev/null; then
      printf 'OLD|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
      return 0
    fi
  fi
  printf 'UNKNOWN|%s|%s\n' "$pkg" "$OPENSSH_NOBLE_FIXED"
}

# docker_engine_version: print "version|source". The source is "server" when
# the daemon answered, "client" for the CLI client version, "cli" when only
# `docker --version` could be read. Returns 1 when no Docker binary exists.
docker_engine_version() {
  local v=""
  if ! have docker; then
    return 1
  fi
  v="$(docker version --format '{{.Server.Version}}' 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  if [[ -n "$v" && "$v" != "<no value>" && "$v" != "null" ]]; then
    printf '%s|server\n' "$v"
    return 0
  fi
  v="$(docker version --format '{{.Client.Version}}' 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  if [[ -n "$v" && "$v" != "<no value>" && "$v" != "null" ]]; then
    printf '%s|client\n' "$v"
    return 0
  fi
  v="$(docker --version 2>/dev/null | head -n 1 || true)"
  if [[ -n "$v" ]]; then
    printf '%s|cli\n' "$v"
    return 0
  fi
  return 1
}

# daemon_insecure_registries <daemon.json>: print each configured
# insecure-registries entry on its own line. No output when the key is absent,
# the array is empty, or the file is unreadable. Dependency-free (sed/grep).
daemon_insecure_registries() {
  local f="$1"
  [[ -r "$f" ]] || return 0
  # Printing from the key onwards handles both one-line arrays and arrays
  # spread over several lines, and ignores other keys on the same line.
  awk '
    /"insecure-registries"/ {
      line = $0
      sub(/^.*"insecure-registries"[ \t]*:[ \t]*/, "", line)
      print line
      inblock = 1
      if (line ~ /\]/) inblock = 0
      next
    }
    inblock {
      print
      if ($0 ~ /\]/) inblock = 0
    }
  ' "$f" 2>/dev/null \
    | grep -o '"[^"]*"' \
    | sed -e 's/^"//' -e 's/"$//' \
    | grep -vx 'insecure-registries' || true
}

# =============================================================================
# 1. Listening sockets
# =============================================================================
check_listeners() {
  section "Listening TCP/UDP sockets"
  local raw proto local_addr raw_local addr key
  local loop=0 tailscale=0
  local -a public_display=()
  local -A seen_public=()

  if have ss; then
    raw="$(ss -H -lntu 2>/dev/null | awk '{ print $1 "|" $5 }' || true)"
  elif have netstat; then
    raw="$(netstat -lntu 2>/dev/null | awk 'NR > 2 && NF >= 4 { print $1 "|" $4 }' || true)"
  else
    info "Neither ss nor netstat is available; listening-socket check skipped"
    return 0
  fi

  while IFS='|' read -r proto local_addr; do
    [[ -n "${proto:-}" && -n "${local_addr:-}" ]] || continue
    [[ "$local_addr" == *:* ]] || continue
    raw_local="$local_addr"
    addr="${local_addr%%\%*}"
    addr="${addr#[}"
    addr="${addr%]}"

    if [[ "$raw_local" == *"%tailscale0"* ]]; then
      tailscale=$((tailscale + 1))
      continue
    fi
    if [[ "$proto" == "udp" && "$local_addr" == *":68" ]]; then
      info "DHCP client socket (UDP source port 68) on ${local_addr}; not a service listener"
      continue
    fi

    case "$addr" in
      127.*|::1|::ffff:127.*)
        loop=$((loop + 1))
        continue
        ;;
      100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*)
        tailscale=$((tailscale + 1))
        continue
        ;;
      0.0.0.0|::|"*"|"")
        : # wildcard bind: public on every interface
        ;;
    esac

    key="${proto}|${local_addr}"
    if [[ -z "${seen_public[$key]:-}" ]]; then
      seen_public["$key"]=1
      public_display+=("${proto} ${local_addr}")
    fi
  done <<< "$raw"

  if ((${#public_display[@]} == 0)); then
    pass "No TCP/UDP listeners on public addresses (loopback: ${loop}, Tailscale-only: ${tailscale})"
  else
    for key in "${public_display[@]}"; do
      warn "Non-loopback listener: ${key} (reachable on every interface; confirm firewall and bind address)"
    done
    info "Public listeners: ${#public_display[@]} distinct socket(s); loopback: ${loop}; Tailscale-only: ${tailscale}"
  fi
}

# =============================================================================
# 2. SSH effective configuration
# =============================================================================
declare -A SSHD_EFF=()
SSHD_SOURCE=""

load_sshd_effective() {
  local out line token rest key val f
  local -a files=()
  SSHD_EFF=()

  if have sshd; then
    if out="$(sshd -T 2>/dev/null)" && [[ -n "$out" ]]; then
      SSHD_SOURCE="sshd -T"
      while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        token="${line%%[[:space:]]*}"
        rest="${line#"$token"}"
        rest="${rest#"${rest%%[![:space:]]*}"}"
        key="${token,,}"
        val="${rest%%[[:space:]]*}"
        if [[ -z "${SSHD_EFF[$key]:-}" ]]; then
          SSHD_EFF["$key"]="${val,,}"
        fi
      done <<< "$out"
      return 0
    fi
  fi

  # Non-root fallback (sshd -T needs host keys): parse drop-ins first, then the
  # main configuration, keeping the first value seen per keyword. This mirrors
  # OpenSSH first-obtained-value semantics for Ubuntu's Include-at-top layout.
  SSHD_SOURCE="config files (sshd -T unavailable)"
  shopt -s nullglob
  files=(/etc/ssh/sshd_config.d/*.conf)
  shopt -u nullglob
  files+=("/etc/ssh/sshd_config")

  for f in "${files[@]}"; do
    [[ -r "$f" ]] || continue
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line#"${line%%[![:space:]]*}"}"
      [[ -n "$line" ]] || continue
      [[ "$line" == \#* ]] && continue
      token="${line%%[[:space:]]*}"
      rest="${line#"$token"}"
      rest="${rest#"${rest%%[![:space:]]*}"}"
      key="${token,,}"
      val="${rest%%[[:space:]]*}"
      [[ -n "$val" ]] || continue
      key="${key//[[:space:]]/}"
      if [[ -z "${SSHD_EFF[$key]:-}" ]]; then
        SSHD_EFF["$key"]="${val,,}"
      fi
    done < "$f"
  done
}

get_sshd() {
  local key="${1,,}"
  printf '%s' "${SSHD_EFF[$key]:-}"
}

# OpenSSH version check: Ubuntu 24.04 package version and USN status, not the
# upstream version number. Ubuntu backports fixes into 1:9.6p1-3ubuntu13.x, so
# comparing sshd -V's "9.6p1" with upstream releases gives false alarms.
check_openssh_version() {
  local pkg_line pkg_version sshd_bin sshd_version os_id os_version
  local status installed fixed changelog

  os_id=""
  os_version=""
  if [[ -r /etc/os-release ]]; then
    os_id="$(awk -F= '$1 == "ID" { gsub(/"/, "", $2); print $2 }' /etc/os-release || true)"
    os_version="$(awk -F= '$1 == "VERSION_ID" { gsub(/"/, "", $2); print $2 }' /etc/os-release || true)"
  fi

  sshd_bin=""
  if have sshd; then
    sshd_bin="$(command -v sshd)"
  elif [[ -x /usr/sbin/sshd ]]; then
    sshd_bin="/usr/sbin/sshd"
  fi
  sshd_version=""
  if [[ -n "$sshd_bin" ]]; then
    sshd_version="$("$sshd_bin" -V 2>&1 | head -n 1 | tr -d '\r' || true)"
    sshd_version="${sshd_version%% *}"
  fi

  pkg_version=""
  if have dpkg-query; then
    pkg_line="$(dpkg-query -W -f='${Status}|${Version}' openssh-server 2>/dev/null | head -n 1 || true)"
    if [[ "$pkg_line" == "install ok installed|"* ]]; then
      pkg_version="${pkg_line#*|}"
    fi
  fi

  IFS='|' read -r status installed fixed <<< "$(assess_openssh_package "$os_id" "$os_version" "$pkg_version" "$sshd_version")"

  case "$status" in
    PATCHED)
      pass "OpenSSH Ubuntu 24.04 package ${installed} is at or above the USN reference ${fixed} (USN-8928-1; Ubuntu backports counted, upstream ${sshd_version:-version} is not compared directly)"
      ;;
    OLD)
      fail "OpenSSH Ubuntu 24.04 package ${installed} is older than the USN reference ${fixed} (USN-8928-1, 2026-10-14): apply Ubuntu security updates. Ubuntu backports fixes into the package version; do not judge by the upstream 9.6p1 number"
      ;;
    NON_UBUNTU)
      warn "openssh-server package version ${installed} is not an Ubuntu build; the Ubuntu 24.04 USN reference (${fixed}) does not apply - check your vendor advisories or install the Ubuntu package"
      ;;
    OTHER_RELEASE)
      info "Ubuntu ${os_version} is not 24.04; the kit's OpenSSH USN reference (${fixed}, USN-8928-1) is for noble only - check https://ubuntu.com/security/notices for this release"
      ;;
    NO_PACKAGE)
      warn "OpenSSH binary '${installed:-unknown}' is present without an openssh-server package; cannot map it to Ubuntu USNs - check your vendor advisories or install Ubuntu's openssh-server"
      ;;
    ABSENT)
      info "openssh-server package is not installed; OpenSSH version check skipped"
      ;;
    *)
      info "Could not determine the openssh-server package version (${installed:-unknown}); check 'apt-cache policy openssh-server' and https://ubuntu.com/security/notices"
      ;;
  esac

  # Local, offline evidence: Ubuntu's changelog.Debian.gz records the CVEs
  # fixed by the package on disk (USN IDs are not written into it). No network
  # call is made.
  changelog="/usr/share/doc/openssh-server/changelog.Debian.gz"
  if [[ -r "$changelog" ]] && have zgrep; then
    if zgrep -q 'CVE-2026-106552' "$changelog" 2>/dev/null; then
      info "Local package changelog (${changelog}) records the USN-8928-1 fixes (CVE-2026-106552 family)"
    else
      info "Local package changelog (${changelog}) does not record the USN-8928-1 CVE fixes; if Ubuntu has published a newer USN, apply it and check 'apt-cache policy openssh-server'"
    fi
  fi
}

check_ssh() {
  section "SSH effective configuration"

  if [[ ! -r /etc/ssh/sshd_config ]] && ! have sshd; then
    info "No OpenSSH server configuration found; SSH checks skipped"
    return 0
  fi

  load_sshd_effective
  if ((${#SSHD_EFF[@]} == 0)); then
    warn "Could not resolve effective sshd settings; inspect /etc/ssh/sshd_config and sshd_config.d manually"
    return 0
  fi
  info "Effective values source: ${SSHD_SOURCE}"

  local v
  v="$(get_sshd permitrootlogin)"
  case "$v" in
    no) pass "PermitRootLogin no" ;;
    prohibit-password|without-password)
      warn "PermitRootLogin=${v}: root may log in with a key; set 'no' if root login is not required"
      ;;
    yes)
      fail "PermitRootLogin=yes: root password login is permitted"
      ;;
    *)
      warn "PermitRootLogin is not set explicitly (OpenSSH default: prohibit-password)"
      ;;
  esac

  v="$(get_sshd passwordauthentication)"
  case "$v" in
    no) pass "PasswordAuthentication no" ;;
    yes) fail "PasswordAuthentication=yes: SSH password login is enabled" ;;
    *) warn "PasswordAuthentication is not set explicitly (OpenSSH default: yes)" ;;
  esac

  v="$(get_sshd kbdinteractiveauthentication)"
  case "$v" in
    no) pass "KbdInteractiveAuthentication no" ;;
    yes) warn "KbdInteractiveAuthentication=yes: keyboard-interactive (PAM) login is enabled" ;;
    *) info "KbdInteractiveAuthentication not set explicitly (OpenSSH default: yes)" ;;
  esac

  v="$(get_sshd pubkeyauthentication)"
  case "$v" in
    yes) pass "PubkeyAuthentication yes" ;;
    no) warn "PubkeyAuthentication=no: key-based login is disabled, check you can still access the host" ;;
    *) info "PubkeyAuthentication not set explicitly (OpenSSH default: yes)" ;;
  esac

  v="$(get_sshd port)"
  v="${v:-22}"
  if [[ "$v" == "22" ]]; then
    warn "SSH port is 22 (OpenSSH default): move it to a non-default port (kit default 2222) to cut scanner noise"
  else
    pass "SSH port is ${v} (non-default)"
  fi

  if have systemctl && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    info "ssh.socket is active (Ubuntu 24.04 socket activation): the socket unit decides the listen port. Check: ss -ltn and systemctl status ssh.socket"
  fi

  check_openssh_version
}

# =============================================================================
# 3. UID 0 accounts
# =============================================================================
check_uid0() {
  section "UID 0 accounts"
  local extra
  if have getent; then
    extra="$(getent passwd 2>/dev/null | awk -F: '$3 == 0 && $1 != "root" { printf "%s ", $1 }' || true)"
  else
    extra="$(awk -F: '$3 == 0 && $1 != "root" { printf "%s ", $1 }' /etc/passwd || true)"
  fi
  if [[ -n "${extra// /}" ]]; then
    fail "Non-root account(s) with UID 0: ${extra}"
  else
    pass "Only 'root' has UID 0"
  fi

  if [[ -r /etc/passwd ]]; then
    local n
    n="$(awk -F: '$3 == 0 { c++ } END { print c + 0 }' /etc/passwd)"
    info "UID 0 entries in /etc/passwd: ${n} (local file; directory accounts checked above)"
  fi
}

# =============================================================================
# 4. authorized_keys
# =============================================================================
check_authorized_keys() {
  section "SSH authorized_keys (/root and /home/*)"
  local d ak mode dmode n found=0
  local -a homes=()

  shopt -s nullglob
  homes=(/root /home/*)
  shopt -u nullglob

  for d in "${homes[@]}"; do
    [[ -d "$d" ]] || continue
    ak="${d}/.ssh/authorized_keys"
    [[ -e "$ak" ]] || continue
    found=$((found + 1))

    if [[ ! -r "$ak" ]]; then
      info "Cannot read ${ak} as UID ${EUID}; inspect it with sudo"
      continue
    fi

    mode="$(stat -c '%a' "$ak" 2>/dev/null || printf 'unknown')"
    n="$(grep -cvE '^[[:space:]]*(#|$)' "$ak" || true)"
    if [[ "$mode" =~ ^[0-7]+$ ]] && (( (8#$mode & 8#022) != 0 )); then
      warn "${ak}: ${n} key line(s), mode ${mode} is group/other writable (expected 600)"
    else
      pass "${ak}: ${n} key line(s), mode ${mode}"
    fi

    dmode="$(stat -c '%a' "${d}/.ssh" 2>/dev/null || printf 'unknown')"
    if [[ "$dmode" =~ ^[0-7]+$ ]] && (( (8#$dmode & 8#022) != 0 )); then
      warn "${d}/.ssh: mode ${dmode} is group/other writable (expected 700)"
    fi
  done

  if [[ -d /root && ! -r /root ]]; then
    info "/root is not readable as UID ${EUID}; root's keys were not inspected (run with sudo for full coverage)"
  fi
  if (( found == 0 )); then
    info "No authorized_keys files found under /root or /home/* (keys may live in a different location, e.g. SSH CA)"
  fi
}

# =============================================================================
# 5. Cron sources
# =============================================================================
cron_suspicious() {
  grep -Eq '(curl|wget)[^#|;]*\|[[:space:]]*(ba|z|da|k)?sh|base64[^#]*\|[[:space:]]*(ba|z|da|k)?sh|/dev/tcp/|nc[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*(-e|--exec)' "$1"
}

mode_writable_by_group_or_other() {
  local mode="$1"
  [[ "$mode" =~ ^[0-7]+$ ]] && (( (8#$mode & 8#022) != 0 ))
}

scan_cron_file() {
  local path="$1" label="$2" count mode
  [[ -r "$path" ]] || return 0
  count="$(grep -cvE '^[[:space:]]*(#|$)' "$path" || true)"
  mode="$(stat -c '%a' "$path" 2>/dev/null || printf 'unknown')"

  if mode_writable_by_group_or_other "$mode"; then
    fail "${label}: mode ${mode} is group/other writable - any local user can schedule jobs"
  fi

  if (( count == 0 )); then
    return 0
  fi
  if cron_suspicious "$path"; then
    warn "${label}: ${count} active line(s), contains a download-and-execute style pattern - review ${path}"
  else
    pass "${label}: ${count} active line(s)"
  fi
}

check_cron() {
  section "Scheduled jobs (cron)"
  local dir f label total=0
  local -a entries=()

  if [[ -r /etc/crontab ]]; then
    scan_cron_file /etc/crontab "/etc/crontab"
  fi

  for dir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [[ -d "$dir" ]] || continue
    shopt -s nullglob
    entries=("$dir"/*)
    shopt -u nullglob
    (( ${#entries[@]} > 0 )) || continue
    for f in "${entries[@]}"; do
      [[ -f "$f" ]] || continue
      total=$((total + 1))
      if [[ "$dir" == "/etc/cron.d" ]]; then
        scan_cron_file "$f" "${f}"
      else
        # Scripts dropped in cron.{hourly,daily,...}: count them, flag obvious pipes.
        local mode
        mode="$(stat -c '%a' "$f" 2>/dev/null || printf 'unknown')"
        if mode_writable_by_group_or_other "$mode"; then
          fail "${f}: mode ${mode} is group/other writable"
        fi
        if cron_suspicious "$f"; then
          warn "${f}: contains a download-and-execute style pattern - review"
        fi
      fi
    done
  done
  if (( total > 0 )); then
    info "Periodic-script entries inspected in /etc/cron.*: ${total}"
  fi

  if [[ -d /var/spool/cron/crontabs ]]; then
    if (( EUID != 0 )); then
      info "User crontabs (/var/spool/cron/crontabs/*) require root to read; skipped"
    else
      shopt -s nullglob
      entries=(/var/spool/cron/crontabs/*)
      shopt -u nullglob
      for f in "${entries[@]}"; do
        [[ -f "$f" ]] || continue
        scan_cron_file "$f" "crontab for ${f##*/}"
      done
    fi
  fi

  if [[ ! -e /etc/crontab ]]; then
    info "No /etc/crontab present"
  fi
}

# =============================================================================
# 6. systemd units and timers
# =============================================================================
check_systemd() {
  section "Systemd units and timers"
  local u base state tm line count=0 names=""
  local -a custom=()

  if ! have systemctl; then
    info "systemctl not available; systemd checks skipped"
    return 0
  fi
  if ! systemctl list-unit-files --no-legend --no-pager >/dev/null 2>&1; then
    info "systemd is not running or unit metadata is unreadable; systemd checks skipped"
    return 0
  fi

  shopt -s nullglob
  custom=(/etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*.socket /etc/systemd/system/*.path)
  shopt -u nullglob

  if ((${#custom[@]} == 0)); then
    pass "No custom unit files directly under /etc/systemd/system"
  else
    for u in "${custom[@]}"; do
      [[ -f "$u" && ! -L "$u" ]] || continue
      base="${u##*/}"
      state="$(systemctl is-enabled "$base" 2>/dev/null || true)"
      if [[ "$state" == "enabled" || "$state" == "enabled-runtime" ]]; then
        warn "Custom unit enabled at boot: ${base} (${u})"
      else
        info "Custom unit present (${state:-disabled}): ${base}"
      fi
    done
  fi

  if tm="$(systemctl list-timers --all --no-legend --no-pager 2>/dev/null)"; then
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      count=$((count + 1))
    done <<< "$tm"
    if (( count > 0 )); then
      names="$(printf '%s\n' "$tm" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /\.timer$/) printf "%s ", $i }')"
      info "Systemd timers scheduled (${count}): ${names}"
    else
      pass "No active systemd timers"
    fi
  else
    info "Could not list systemd timers"
  fi
}

# =============================================================================
# 7. Dynamic linker preload
# =============================================================================
check_preload() {
  section "Dynamic linker preload"
  local f
  local -a hits=()

  if [[ -e /etc/ld.so.preload ]]; then
    if [[ -s /etc/ld.so.preload ]] && grep -qvE '^[[:space:]]*(#|$)' /etc/ld.so.preload; then
      fail "/etc/ld.so.preload has active entries: $(tr '\n' ' ' < /etc/ld.so.preload) - a library injection vector"
    else
      pass "/etc/ld.so.preload exists but has no active entries"
    fi
  else
    pass "No /etc/ld.so.preload (no system-wide library preload)"
  fi

  for f in /etc/environment /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh; do
    [[ -f "$f" && -r "$f" ]] || continue
    if grep -q 'LD_PRELOAD' "$f" 2>/dev/null; then
      hits+=("$f")
    fi
  done
  if ((${#hits[@]} > 0)); then
    warn "LD_PRELOAD referenced in: ${hits[*]} - review these startup files"
  else
    pass "No LD_PRELOAD references in /etc/environment or system shell startup files"
  fi
}

# =============================================================================
# 8. unattended-upgrades
# =============================================================================
check_unattended() {
  section "Automatic security updates (unattended-upgrades)"
  local pkg state

  pkg="$(dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null || true)"
  if [[ "$pkg" == "install ok installed" ]]; then
    pass "unattended-upgrades package is installed"
  else
    warn "unattended-upgrades package is not installed (security updates are not automatic)"
  fi

  if [[ -r /etc/apt/apt.conf.d/20auto-upgrades ]] && grep -Eq 'APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' /etc/apt/apt.conf.d/20auto-upgrades; then
    pass "APT::Periodic::Unattended-Upgrade is enabled in 20auto-upgrades"
  else
    warn "Automatic upgrades are not enabled in /etc/apt/apt.conf.d/20auto-upgrades"
  fi

  if [[ -r /etc/apt/apt.conf.d/50unattended-upgrades ]]; then
    if grep -Eq 'Allowed-Origins' /etc/apt/apt.conf.d/50unattended-upgrades &&
      grep -Eq -- '-security"' /etc/apt/apt.conf.d/50unattended-upgrades; then
      pass "50unattended-upgrades lists a -security origin"
    else
      warn "50unattended-upgrades does not clearly include the -security origin"
    fi
  else
    info "/etc/apt/apt.conf.d/50unattended-upgrades not present or unreadable"
  fi

  if have systemctl; then
    state="$(systemctl is-enabled unattended-upgrades.service 2>/dev/null || true)"
    if [[ "$state" == "enabled" ]]; then
      pass "unattended-upgrades.service is enabled"
    else
      info "unattended-upgrades.service state: ${state:-unit absent}; APT timers still drive upgrades when the package is installed"
    fi
  fi
}

# =============================================================================
# 9. fail2ban (including the Ubuntu 24.04 ssh.service vs sshd.service issue)
# =============================================================================
jail_sshd_enabled() {
  local f
  local -a files=()
  shopt -s nullglob
  files=(/etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.conf)
  shopt -u nullglob
  for f in "${files[@]}"; do
    [[ -r "$f" ]] || continue
    if awk '
      /^[[:space:]]*\[/ { in_sshd = ($0 ~ /^[[:space:]]*\[sshd\][[:space:]]*$/) }
      in_sshd && tolower($0) ~ /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*(true|yes|1)/ { found = 1 }
      END { exit(found ? 0 : 1) }
    ' "$f"; then
      return 0
    fi
  done
  return 1
}

check_fail2ban() {
  section "fail2ban (SSH brute-force protection)"
  local filter_local filter_conf jail_local jm shipped

  if ! have fail2ban-client; then
    warn "fail2ban is not installed (no automatic SSH brute-force banning)"
    return 0
  fi

  if have systemctl; then
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
      pass "fail2ban service is active"
    else
      fail "fail2ban service is not active (systemctl status fail2ban)"
    fi
    if systemctl list-unit-files ssh.service >/dev/null 2>&1 && ! systemctl cat sshd.service >/dev/null 2>&1; then
      info "OpenSSH runs as ssh.service (Ubuntu unit name), not sshd.service"
    fi
  fi

  filter_local="/etc/fail2ban/filter.d/sshd.local"
  filter_conf="/etc/fail2ban/filter.d/sshd.conf"
  jail_local="/etc/fail2ban/jail.local"

  jm=""
  if [[ -r "$filter_local" ]]; then
    jm="$(grep -E '^[[:space:]]*journalmatch[[:space:]]*=' "$filter_local" | tail -n 1 | sed -E 's/^[^=]*=[[:space:]]*//' || true)"
  fi
  if [[ -z "$jm" && -r "$jail_local" ]]; then
    jm="$(awk '
      /^[[:space:]]*\[/ { in_sshd = ($0 ~ /^[[:space:]]*\[sshd\][[:space:]]*$/) }
      in_sshd && /^[[:space:]]*journalmatch[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print; exit }
    ' "$jail_local" || true)"
  fi

  if [[ -n "$jm" ]]; then
    if [[ "$jm" == *"_COMM=sshd"* ]]; then
      pass "sshd journalmatch override includes _COMM=sshd: ${jm}"
    else
      warn "sshd journalmatch override does not include _COMM=sshd: ${jm} - sshd-session workers may be missed"
    fi
    if [[ "$jm" != *"ssh.service"* ]]; then
      warn "journalmatch does not name _SYSTEMD_UNIT=ssh.service; Ubuntu's sshd unit is ssh.service and the default filter's sshd.service term never matches"
    fi
  else
    shipped=""
    if [[ -r "$filter_conf" ]]; then
      shipped="$(grep -E '^[[:space:]]*journalmatch[[:space:]]*=' "$filter_conf" | tail -n 1 | sed -E 's/^[^=]*=[[:space:]]*//' || true)"
    fi
    if [[ -n "$shipped" && "$shipped" != *"_COMM=sshd"* ]]; then
      fail "No /etc/fail2ban/filter.d/sshd.local and the shipped filter has no _COMM=sshd fallback; SSH bans will not land"
    else
      warn "No /etc/fail2ban/filter.d/sshd.local override; stock journalmatch (${shipped:-unknown}) relies on _COMM=sshd and misses sshd-session on newer OpenSSH. Install the kit's fail2ban/sshd.local"
    fi
  fi

  if jail_sshd_enabled; then
    pass "sshd jail is enabled in fail2ban"
  else
    warn "No fail2ban configuration enables the [sshd] jail"
  fi

  if [[ -n "$jm" && "$jm" != *"_COMM=sshd-session"* ]]; then
    info "journalmatch does not list _COMM=sshd-session (needed when the OpenSSH worker is renamed on 9.8+)"
  fi

  if (( EUID != 0 )); then
    info "fail2ban-client status sshd needs root; run with sudo for live ban counts"
  fi
}

# =============================================================================
# 10. Docker posture
# =============================================================================
check_docker() {
  section "Docker posture"
  local dj members cid cname cuser cpriv cnet bindings user_note
  local dver dsrc dclass dnorm dfixed insecure

  if ! have docker; then
    info "Docker is not installed; Docker checks skipped"
    return 0
  fi

  # Docker Engine version floor: CVE-2026-92543 / GHSA-7cfq-22r6-qp73 fixes a
  # registry TLS bypass that can leak X-Registry-Auth. Fixed in 29.8.2.
  if dver="$(docker_engine_version)"; then
    dsrc="${dver##*|}"
    dver="${dver%|*}"
    IFS='|' read -r dclass dnorm dfixed <<< "$(assess_docker_version "$dver")"
    case "$dclass" in
      OLD)
        if [[ "$dsrc" == "server" ]]; then
          fail "Docker Engine ${dnorm} is older than ${dfixed} (CVE-2026-92543, GHSA-7cfq-22r6-qp73): a malicious DNS answer set can disable registry TLS verification and leak X-Registry-Auth; upgrade Docker Engine to ${dfixed} or newer"
        else
          warn "Docker ${dsrc} version ${dnorm} is older than ${dfixed} (CVE-2026-92543). With no reachable daemon this may be the client only; run 'docker version' as root and upgrade the engine to ${dfixed} or newer"
        fi
        ;;
      FIXED|NEWER)
        pass "Docker Engine ${dnorm} (${dsrc}) is ${dfixed} or newer: not affected by CVE-2026-92543"
        ;;
      *)
        info "Could not parse the Docker version string from ${dsrc} ('${dnorm}'); compare 'docker version' with the ${dfixed} floor for CVE-2026-92543"
        ;;
    esac
  else
    info "Docker CLI present but its version could not be read; compare 'docker version' with the ${DOCKER_ENGINE_FIXED} floor for CVE-2026-92543"
  fi

  # ARGUS_AUDIT_DAEMON_JSON is an optional override used by the test suite;
  # production runs read the real path.
  dj="${ARGUS_AUDIT_DAEMON_JSON:-/etc/docker/daemon.json}"
  if [[ -r "$dj" ]]; then
    if grep -Eq '"no-new-privileges"[[:space:]]*:[[:space:]]*true' "$dj"; then
      pass "daemon.json enables no-new-privileges by default"
    else
      warn "daemon.json does not enable no-new-privileges"
    fi
    if grep -Eq '"icc"[[:space:]]*:[[:space:]]*false' "$dj"; then
      pass "daemon.json disables inter-container communication (icc=false)"
    else
      warn "daemon.json does not set icc=false (containers can talk on the default bridge)"
    fi
    if grep -Eq '"live-restore"[[:space:]]*:[[:space:]]*true' "$dj"; then
      pass "daemon.json enables live-restore"
    else
      info "daemon.json does not enable live-restore (containers stop on daemon restart)"
    fi
    if grep -Eq '"userland-proxy"[[:space:]]*:[[:space:]]*false' "$dj"; then
      pass "daemon.json disables the userland proxy (userland-proxy=false)"
    else
      info "userland-proxy is not explicitly disabled"
    fi
    if grep -Eq '"max-size"' "$dj" && grep -Eq '"max-file"' "$dj"; then
      pass "daemon.json caps container log size (max-size/max-file)"
    else
      warn "daemon.json does not cap container logs (max-size/max-file); disks can fill silently"
    fi
    insecure="$(daemon_insecure_registries "$dj")"
    if [[ -n "$insecure" ]]; then
      warn "daemon.json configures insecure-registries (${insecure//$'\n'/, }): those registries are contacted without certificate verification and plaintext HTTP is allowed; remove them and use TLS registries"
    elif grep -Eq '"insecure-registries"' "$dj"; then
      pass "daemon.json has an insecure-registries key with no entries"
    else
      pass "daemon.json sets no insecure-registries"
    fi
  else
    warn "${dj} is missing or unreadable; Docker runs with defaults (icc on, no log cap, no default no-new-privileges)"
  fi

  if have getent && getent group docker >/dev/null 2>&1; then
    members="$(getent group docker | awk -F: '{ print $4 }')"
    if [[ -n "$members" ]]; then
      warn "Members of the docker group are root-equivalent on this host: ${members//,/ }"
    else
      info "docker group exists with no members"
    fi
  fi

  if ! docker info >/dev/null 2>&1; then
    info "Cannot query the Docker daemon as $(id -un 2>/dev/null || printf 'this user') (daemon not running, or user is not root and not in the docker group); container checks skipped"
    return 0
  fi

  local -a cids=()
  mapfile -t cids < <(docker ps -q 2>/dev/null || true)
  if ((${#cids[@]} == 0)); then
    pass "No running containers"
    return 0
  fi

  for cid in "${cids[@]}"; do
    user_note="$(docker inspect -f '{{.Name}}|{{.Config.User}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}' "$cid" 2>/dev/null || true)"
    [[ -n "$user_note" ]] || continue
    IFS='|' read -r cname cuser cpriv cnet <<< "$user_note"
    cname="${cname#/}"

    if [[ "$cpriv" == "true" ]]; then
      fail "container ${cname}: privileged mode is enabled (effectively host root)"
    fi
    if [[ "$cnet" == "host" ]]; then
      fail "container ${cname}: uses host networking (exposes all host interfaces, bypasses port isolation)"
    fi
    case "${cuser:-<empty>}" in
      ""|"0"|root|0:*|root:*)
        warn "container ${cname}: runs as root (no non-root user configured)"
        ;;
      *)
        pass "container ${cname}: runs as non-root user ${cuser}"
        ;;
    esac

    bindings="$(docker port "$cid" 2>/dev/null || true)"
    if [[ -n "$bindings" ]]; then
      if printf '%s\n' "$bindings" | grep -Evq -- '-> (127\.0\.0\.1|\[::1\]):'; then
        fail "container ${cname}: published on non-loopback host address(es) - Docker DNAT bypasses UFW: $(printf '%s' "$bindings" | tr '\n' ';' )"
      else
        pass "container ${cname}: published ports are bound to loopback only"
      fi
    else
      info "container ${cname}: no host ports published"
    fi
  done
  info "Running containers inspected: ${#cids[@]}"
}

# =============================================================================
# 11. containerd (GHSA-mg9q-2m7w-vv47 / CVE-2026-156993)
# =============================================================================
# Prints "raw version string|source", or returns 1 when containerd is absent.
# Handles containerd --version ("containerd github.com/... v2.4.4 <sha>"),
# ctr --version, Docker's containerd.io binary ("containerd containerd.io
# 2.4.4 <sha>") and dpkg's containerd.io / containerd package versions
# ("2.4.4-1~ubuntu.24.04~noble").
containerd_version_raw() {
  local out="" pkg_line pkg
  if have containerd; then
    out="$(containerd --version 2>/dev/null | head -n 1 || true)"
    if [[ -n "$out" ]]; then
      printf '%s|containerd --version\n' "$out"
      return 0
    fi
  fi
  if have ctr; then
    out="$(ctr --version 2>/dev/null | head -n 1 || true)"
    if [[ -n "$out" ]]; then
      printf '%s|ctr --version\n' "$out"
      return 0
    fi
  fi
  if have dpkg-query; then
    for pkg in containerd.io containerd; do
      pkg_line="$(dpkg-query -W -f='${Status}|${Version}' "$pkg" 2>/dev/null | head -n 1 || true)"
      if [[ "$pkg_line" == "install ok installed|"* ]]; then
        printf '%s|dpkg %s\n' "${pkg_line#*|}" "$pkg"
        return 0
      fi
    done
  fi
  return 1
}

check_containerd() {
  section "containerd (GHSA-mg9q-2m7w-vv47)"
  local raw_info raw src cclass cnorm cfixed

  if ! raw_info="$(containerd_version_raw)"; then
    info "containerd not detected (no containerd or ctr binary and no containerd package); containerd checks skipped"
    info "Advice: do not use checkpoint/restore (ctr checkpoint / ctr restore) with untrusted checkpoint images (GHSA-mg9q-2m7w-vv47)"
    return 0
  fi
  src="${raw_info##*|}"
  raw="${raw_info%|*}"
  IFS='|' read -r cclass cnorm cfixed <<< "$(assess_containerd_version "$raw")"
  case "$cclass" in
    OLD)
      fail "containerd ${cnorm} is older than ${cfixed} for its release line (GHSA-mg9q-2m7w-vv47 / CVE-2026-156993: restoring a container from an untrusted checkpoint image can execute an arbitrary host binary as the daemon); upgrade to 2.4.4, 2.3.9 or 2.0.15 on your line (source: ${src})"
      ;;
    FIXED|NEWER)
      pass "containerd ${cnorm} meets the fixed version ${cfixed} for its release line (GHSA-mg9q-2m7w-vv47; source: ${src})"
      ;;
    OTHER)
      info "containerd ${cnorm} is outside the affected ranges of GHSA-mg9q-2m7w-vv47 (2.0 <2.0.15, 2.3 <2.3.9, 2.4 <2.4.4); confirm with your vendor before relying on it (source: ${src})"
      ;;
    *)
      warn "Could not parse the containerd version from '${raw}' (source: ${src}); compare it with the fixed versions 2.4.4, 2.3.9 and 2.0.15 for GHSA-mg9q-2m7w-vv47"
      ;;
  esac
  info "Advice: do not use checkpoint/restore (ctr checkpoint / ctr restore) with untrusted checkpoint images; the CRI plugin used by Kubernetes is not affected by GHSA-mg9q-2m7w-vv47"
}

# =============================================================================
# Main (only runs when executed directly, so the helpers above can be sourced
# by the test suite without running the audit)
# =============================================================================
main() {
  local host_label user_label

  host_label="$(hostname 2>/dev/null || printf 'unknown')"
  user_label="$(id -un 2>/dev/null || printf 'unknown')"
  printf '%sArgus Metis - host & Docker security posture audit (kit v%s)%s\n' "$C_BOLD" "$KIT_VERSION" "$C_RESET"
  printf 'Read-only audit. Nothing is modified.\n'
  printf 'Host: %s | User: %s (UID %s) | Time: %s\n' "$host_label" "$user_label" "$EUID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  if (( EUID != 0 )); then
    info "Running as non-root (UID ${EUID}); checks that need root are marked [INFO] and skipped"
  fi

  check_listeners
  check_ssh
  check_uid0
  check_authorized_keys
  check_cron
  check_systemd
  check_preload
  check_unattended
  check_fail2ban
  check_docker
  check_containerd

  section "Summary"
  printf '%s%-8s %s%s\n' "$C_BOLD" "RESULT" "COUNT" "$C_RESET"
  printf '%-8s %s\n' "PASS" "$PASSED"
  printf '%-8s %s\n' "WARN" "$WARNED"
  printf '%-8s %s\n' "FAIL" "$FAILED"
  printf '%-8s %s\n' "INFO" "$INFOED"

  if (( FAILED > 0 )); then
    printf '\n%sVerdict: FAIL - %d finding(s) must be fixed before this host is exposed.%s\n' "$C_RED" "$FAILED" "$C_RESET"
  elif (( WARNED > 0 )); then
    printf '\n%sVerdict: WARN - %d warning(s) to review before go-live.%s\n' "$C_YELLOW" "$WARNED" "$C_RESET"
  else
    printf '\n%sVerdict: PASS - no failures or warnings.%s\n' "$C_GREEN" "$C_RESET"
  fi

  if (( FAILED > 0 )); then
    exit 1
  fi
  exit 0
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
