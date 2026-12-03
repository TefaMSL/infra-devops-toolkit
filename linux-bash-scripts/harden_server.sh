#!/usr/bin/env bash
# =============================================================================
# harden_server.sh - Baseline hardening for Ubuntu/Debian and RHEL-family servers
#
# What it does (each step is idempotent and backs up files it changes):
#   1. Applies security updates and enables automatic security patching
#   2. Hardens SSH via a drop-in file (validated with `sshd -t` before reload)
#   3. Applies kernel/network sysctl hardening
#   4. Configures a default-deny host firewall (UFW or firewalld)
#   5. Installs and enables fail2ban for SSH brute-force protection
#   6. Enables auditd, restricts cron/at, tightens sensitive file permissions
#   7. Disables legacy/unneeded services if present
#
# Usage:
#   sudo ./harden_server.sh [--dry-run] [--ssh-port 22] [--allow-password-auth]
#                           [--allow-port 443/tcp ...] [--skip-updates]
#
# IMPORTANT: Make sure you have a working SSH key login BEFORE disabling
#            password authentication, and keep a second session open.
# =============================================================================
set -Eeuo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
readonly BACKUP_DIR="/var/backups/hardening/${TIMESTAMP}"
readonly LOG_FILE="/var/log/hardening.log"

DRY_RUN=false
SSH_PORT=22
ALLOW_PASSWORD_AUTH=false
SKIP_UPDATES=false
EXTRA_PORTS=()

# ------------------------------------------------------------------ helpers
log()  { printf '%s [%s] %s\n' "$(date '+%F %T')" "$1" "$2" | tee -a "$LOG_FILE"; }
info() { log INFO "$*"; }
warn() { log WARN "$*"; }
die()  { log ERROR "$*"; exit 1; }

run() {
  if [[ "$DRY_RUN" == true ]]; then
    info "[dry-run] $*"
  else
    "$@"
  fi
}

backup_file() {
  local f="$1"
  [[ -e "$f" ]] || return 0
  run mkdir -p "${BACKUP_DIR}$(dirname "$f")"
  run cp -a "$f" "${BACKUP_DIR}${f}"
}

write_file() {      # write_file <path> <mode> ; content from stdin
  local path="$1" mode="$2" content
  content="$(cat)"
  if [[ -f "$path" ]] && [[ "$(cat "$path")" == "$content" ]]; then
    info "Unchanged: $path"
    return 0
  fi
  backup_file "$path"
  if [[ "$DRY_RUN" == true ]]; then
    info "[dry-run] would write $path"
  else
    printf '%s\n' "$content" > "$path"
    chmod "$mode" "$path"
    info "Wrote $path"
  fi
}

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

trap 'die "Failed at line $LINENO: $BASH_COMMAND"' ERR

# ------------------------------------------------------------------ args
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)             DRY_RUN=true ;;
    --ssh-port)            SSH_PORT="${2:?missing port}"; shift ;;
    --allow-password-auth) ALLOW_PASSWORD_AUTH=true ;;
    --allow-port)          EXTRA_PORTS+=("${2:?missing port/proto}"); shift ;;
    --skip-updates)        SKIP_UPDATES=true ;;
    -h|--help)             usage ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "$SCRIPT_NAME must be run as root"
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT > 0 && SSH_PORT < 65536 )) || die "Invalid SSH port: $SSH_PORT"

# shellcheck disable=SC1091
. /etc/os-release
case "${ID_LIKE:-$ID}" in
  *debian*|*ubuntu*|debian|ubuntu) FAMILY=debian ;;
  *rhel*|*fedora*|*centos*)        FAMILY=rhel ;;
  *) die "Unsupported distribution: ${PRETTY_NAME:-unknown}" ;;
esac
info "Starting hardening on ${PRETTY_NAME} (family=$FAMILY, dry-run=$DRY_RUN)"

pkg_install() {
  if [[ "$FAMILY" == debian ]]; then
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  else
    run dnf install -y -q "$@"
  fi
}

# ------------------------------------------------------------------ 1. updates
step_updates() {
  info "== 1. System updates & automatic security patching"
  if [[ "$SKIP_UPDATES" == true ]]; then
    warn "Skipping package updates (--skip-updates)"
  elif [[ "$FAMILY" == debian ]]; then
    run apt-get update -qq
    run env DEBIAN_FRONTEND=noninteractive apt-get -y -qq upgrade
  else
    run dnf -y -q upgrade --security
  fi

  if [[ "$FAMILY" == debian ]]; then
    pkg_install unattended-upgrades apt-listchanges
    write_file /etc/apt/apt.conf.d/20auto-upgrades 0644 <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  else
    pkg_install dnf-automatic
    if [[ -f /etc/dnf/automatic.conf ]]; then
      backup_file /etc/dnf/automatic.conf
      run sed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
    fi
    run systemctl enable --now dnf-automatic.timer
  fi
}

# ------------------------------------------------------------------ 2. ssh
step_ssh() {
  info "== 2. SSH hardening"
  local pw_auth="no"
  [[ "$ALLOW_PASSWORD_AUTH" == true ]] && pw_auth="yes"

  if [[ "$pw_auth" == "no" ]]; then
    local has_keys=false
    for d in /root/.ssh /home/*/.ssh; do
      if [[ -s "$d/authorized_keys" ]]; then has_keys=true; fi
    done
    if [[ "$has_keys" == false ]]; then
      warn "No authorized_keys found for any user - keeping PasswordAuthentication enabled to avoid lock-out"
      pw_auth="yes"
    fi
  fi

  mkdir -p /etc/ssh/sshd_config.d
  if ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
    backup_file /etc/ssh/sshd_config
    run sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  fi

  write_file /etc/ssh/sshd_config.d/99-hardening.conf 0600 <<EOF
# Managed by ${SCRIPT_NAME} - $(date +%F)
Port ${SSH_PORT}
Protocol 2
PermitRootLogin no
PasswordAuthentication ${pw_auth}
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
MaxAuthTries 3
MaxSessions 5
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitUserEnvironment no
Banner /etc/issue.net
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF

  write_file /etc/issue.net 0644 <<'EOF'
Authorized access only. All activity on this system is logged and monitored.
Disconnect immediately if you are not an authorized user.
EOF

  if [[ "$DRY_RUN" == false ]]; then
    if sshd -t; then
      systemctl reload sshd 2>/dev/null || systemctl reload ssh
      info "sshd configuration validated and reloaded"
    else
      warn "sshd -t failed - restoring previous configuration"
      rm -f /etc/ssh/sshd_config.d/99-hardening.conf
      [[ -f "${BACKUP_DIR}/etc/ssh/sshd_config.d/99-hardening.conf" ]] && \
        cp -a "${BACKUP_DIR}/etc/ssh/sshd_config.d/99-hardening.conf" /etc/ssh/sshd_config.d/
      die "Invalid sshd configuration"
    fi
  fi
}

# ------------------------------------------------------------------ 3. sysctl
step_sysctl() {
  info "== 3. Kernel & network sysctl hardening"
  write_file /etc/sysctl.d/99-hardening.conf 0644 <<'EOF'
# --- Network: anti-spoofing, no redirects/source-routing, SYN flood protection
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
# --- Kernel
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
  run sysctl --system -q
}

# ------------------------------------------------------------------ 4. firewall
step_firewall() {
  info "== 4. Host firewall (default deny inbound)"
  if [[ "$FAMILY" == debian ]]; then
    pkg_install ufw
    run ufw --force default deny incoming
    run ufw --force default allow outgoing
    run ufw limit "${SSH_PORT}/tcp" comment 'SSH (rate limited)'
    for p in "${EXTRA_PORTS[@]}"; do run ufw allow "$p"; done
    run ufw logging medium
    run ufw --force enable
  else
    pkg_install firewalld
    run systemctl enable --now firewalld
    run firewall-cmd --permanent --set-default-zone=public
    run firewall-cmd --permanent --add-port="${SSH_PORT}/tcp"
    [[ "$SSH_PORT" != 22 ]] && run firewall-cmd --permanent --remove-service=ssh || true
    for p in "${EXTRA_PORTS[@]}"; do run firewall-cmd --permanent --add-port="$p"; done
    run firewall-cmd --reload
  fi
}

# ------------------------------------------------------------------ 5. fail2ban
step_fail2ban() {
  info "== 5. fail2ban"
  [[ "$FAMILY" == rhel ]] && pkg_install epel-release
  pkg_install fail2ban
  write_file /etc/fail2ban/jail.d/sshd.local 0644 <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true
port    = ${SSH_PORT}
EOF
  run systemctl enable --now fail2ban
  run systemctl restart fail2ban
}

# ------------------------------------------------------------------ 6. audit & permissions
step_audit_permissions() {
  info "== 6. auditd, cron restrictions, file permissions"
  if [[ "$FAMILY" == debian ]]; then pkg_install auditd; else pkg_install audit; fi
  write_file /etc/audit/rules.d/99-hardening.rules 0640 <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /var/log/lastlog -p wa -k logins
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmds
EOF
  run systemctl enable --now auditd
  if command -v augenrules >/dev/null 2>&1; then run augenrules --load; fi

  for f in /etc/cron.allow /etc/at.allow; do
    [[ -f "$f" ]] || write_file "$f" 0600 <<<'root'
  done
  run rm -f /etc/cron.deny /etc/at.deny

  local -A perms=(
    [/etc/passwd]=644 [/etc/group]=644 [/etc/shadow]=640 [/etc/gshadow]=640
    [/etc/crontab]=600 [/etc/ssh/sshd_config]=600 [/boot/grub/grub.cfg]=600 [/boot/grub2/grub.cfg]=600
  )
  for f in "${!perms[@]}"; do
    if [[ -e "$f" ]]; then run chmod "${perms[$f]}" "$f"; fi
  done
}

# ------------------------------------------------------------------ 7. services
step_services() {
  info "== 7. Disable legacy / unneeded services"
  local services=(telnet.socket rsh.socket rlogin.socket vsftpd tftp.socket avahi-daemon cups rpcbind nfs-server snmpd)
  for svc in "${services[@]}"; do
    if systemctl list-unit-files "$svc"* 2>/dev/null | grep -q "^${svc}"; then
      if systemctl is-enabled --quiet "$svc" 2>/dev/null; then
        run systemctl disable --now "$svc"
        info "Disabled $svc"
      fi
    fi
  done
}

# ------------------------------------------------------------------ main
mkdir -p "$(dirname "$LOG_FILE")"
[[ "$DRY_RUN" == true ]] || mkdir -p "$BACKUP_DIR"

step_updates
step_ssh
step_sysctl
step_firewall
step_fail2ban
step_audit_permissions
step_services

info "Hardening complete. Backups of modified files: ${BACKUP_DIR}"
info "Verify SSH access in a NEW session before closing this one (port ${SSH_PORT})."
