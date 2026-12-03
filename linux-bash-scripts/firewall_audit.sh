#!/usr/bin/env bash
# =============================================================================
# firewall_audit.sh - Audit host firewall state and exposed services
#
# Detects UFW, firewalld, nftables or raw iptables and reports:
#   * whether a firewall is active and its default inbound policy
#   * the active rule set
#   * every listening TCP/UDP socket and whether it is reachable from outside
#     (bound to 0.0.0.0 / :: rather than loopback)
#   * risky well-known ports that are listening (telnet, ftp, smb, rdp, db ports ...)
#
# Usage:
#   sudo ./firewall_audit.sh [-o /path/report.txt] [-q]
#
# Exit codes: 0 = OK, 1 = warnings, 2 = critical (no active firewall / risky exposure)
# =============================================================================
set -Euo pipefail

REPORT=""
QUIET=false
WARNINGS=0
CRITICAL=0

# port -> description (ports that should rarely be exposed on a server)
declare -A RISKY_PORTS=(
  [21]="FTP" [23]="Telnet" [69]="TFTP" [111]="RPCbind" [135]="MS-RPC" [139]="NetBIOS"
  [445]="SMB" [512]="rexec" [513]="rlogin" [514]="rsh/syslog" [1433]="MSSQL" [2049]="NFS"
  [2375]="Docker API (no TLS)" [3306]="MySQL" [3389]="RDP" [5432]="PostgreSQL"
  [5900]="VNC" [6379]="Redis" [9200]="Elasticsearch" [11211]="Memcached" [27017]="MongoDB"
)

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while getopts ":o:qh" opt; do
  case "$opt" in
    o) REPORT="$OPTARG" ;;
    q) QUIET=true ;;
    h) usage ;;
    *) echo "Unknown option -$OPTARG" >&2; exit 2 ;;
  esac
done

if [[ -t 1 && "$QUIET" == false ]]; then
  RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; BLD=$'\e[1m'; RST=$'\e[0m'
else
  RED=""; YEL=""; GRN=""; BLD=""; RST=""
fi

out()     { [[ "$QUIET" == true ]] || printf '%s\n' "$*"; [[ -n "$REPORT" ]] && printf '%s\n' "$*" | sed 's/\x1b\[[0-9;]*m//g' >> "$REPORT"; return 0; }
section() { out ""; out "${BLD}=== $* ===${RST}"; }
ok()      { out "  ${GRN}[OK]${RST}   $*"; }
warn()    { out "  ${YEL}[WARN]${RST} $*"; WARNINGS=$((WARNINGS + 1)); }
crit()    { out "  ${RED}[CRIT]${RST} $*"; CRITICAL=$((CRITICAL + 1)); }

[[ $EUID -eq 0 ]] || { echo "Run as root to read firewall rules and socket owners." >&2; exit 2; }
[[ -n "$REPORT" ]] && : > "$REPORT"

out "${BLD}Firewall & Exposure Audit${RST} - $(hostname -f 2>/dev/null || hostname) - $(date '+%F %T %Z')"

# ------------------------------------------------------------------ detect firewall
section "Firewall engine"
FW="none"
ALLOWED_PORTS=""

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  FW="ufw"
  ok "UFW is active"
  policy="$(ufw status verbose | awk -F': ' '/^Default:/ {print $2}')"
  out "  Default policy: ${policy}"
  [[ "$policy" == *"deny (incoming)"* || "$policy" == *"reject (incoming)"* ]] \
    || crit "UFW default inbound policy is not deny/reject"
  section "UFW rules"
  while IFS= read -r line; do out "  $line"; done < <(ufw status numbered | sed '1,4d')
  ALLOWED_PORTS="$(ufw status | awk 'NR>4 && /ALLOW|LIMIT/ {split($1,a,"/"); print a[1]}' | sort -u | tr '\n' ' ')"

elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  FW="firewalld"
  ok "firewalld is running"
  zone="$(firewall-cmd --get-default-zone)"
  target="$(firewall-cmd --zone="$zone" --get-target --permanent 2>/dev/null || echo default)"
  out "  Default zone: ${zone} (target: ${target})"
  [[ "$target" == "ACCEPT" ]] && crit "Default zone target is ACCEPT (allows all inbound)"
  section "firewalld active zones"
  while IFS= read -r line; do out "  $line"; done < <(firewall-cmd --list-all-zones 2>/dev/null | awk '/\(active\)/,/^$/')
  ALLOWED_PORTS="$(firewall-cmd --zone="$zone" --list-ports | tr ' ' '\n' | cut -d/ -f1 | sort -u | tr '\n' ' ')"
  for svc in $(firewall-cmd --zone="$zone" --list-services); do
    ALLOWED_PORTS+=" $(firewall-cmd --permanent --service="$svc" --get-ports 2>/dev/null | tr ' ' '\n' | cut -d/ -f1 | tr '\n' ' ')"
  done

elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q "hook input"; then
  FW="nftables"
  ok "nftables ruleset with an input hook is loaded"
  if nft list ruleset | grep -E "hook input" | grep -q "policy drop"; then
    ok "Input chain policy is drop"
  else
    warn "Input chain policy is not drop - verify explicit drop rule exists"
  fi
  section "nftables input chain(s)"
  while IFS= read -r line; do out "  $line"; done < <(nft list ruleset | awk '/hook input/,/^\t}/')

elif command -v iptables >/dev/null 2>&1 && [[ "$(iptables -S INPUT | wc -l)" -gt 1 || "$(iptables -S INPUT | head -1)" == "-P INPUT DROP" ]]; then
  FW="iptables"
  ok "iptables INPUT chain has rules"
  policy="$(iptables -S INPUT | awk '/^-P INPUT/ {print $3}')"
  out "  INPUT policy: ${policy}"
  [[ "$policy" == "DROP" || "$policy" == "REJECT" ]] || warn "INPUT policy is ${policy}"
  section "iptables INPUT rules"
  while IFS= read -r line; do out "  $line"; done < <(iptables -L INPUT -n -v --line-numbers)
fi

[[ "$FW" == "none" ]] && crit "No active host firewall detected (ufw/firewalld/nftables/iptables)"

# ------------------------------------------------------------------ listening sockets
section "Listening sockets"
out "  $(printf '%-6s %-28s %-8s %-22s %s' PROTO LOCAL_ADDRESS PORT PROCESS EXPOSURE)"

while read -r proto local proc; do
  addr="${local%:*}"
  port="${local##*:}"
  process="$(sed -n 's/.*(("\([^"]*\)".*/\1/p' <<<"$proc")"
  process="${process:--}"

  case "$addr" in
    127.*|"[::1]"|::1|localhost) exposure="loopback" ;;
    *) exposure="EXTERNAL" ;;
  esac

  out "  $(printf '%-6s %-28s %-8s %-22s %s' "$proto" "$addr" "$port" "$process" "$exposure")"

  if [[ "$exposure" == "EXTERNAL" ]]; then
    if [[ -n "${RISKY_PORTS[$port]:-}" ]]; then
      if [[ " $ALLOWED_PORTS " == *" $port "* || "$FW" == "none" ]]; then
        crit "Risky service ${RISKY_PORTS[$port]} (${proto}/${port}, ${process}) is exposed and allowed"
      else
        warn "Risky service ${RISKY_PORTS[$port]} (${proto}/${port}) listens externally (blocked by firewall?)"
      fi
    fi
  fi
done < <(ss -H -tulpn 2>/dev/null | awk '{print $1, $5, $7}' | sort -u -k2)

# ------------------------------------------------------------------ fail2ban
section "Brute-force protection"
if command -v fail2ban-client >/dev/null 2>&1 && systemctl is-active --quiet fail2ban; then
  jails="$(fail2ban-client status | awk -F':\t' '/Jail list/ {print $2}')"
  ok "fail2ban active - jails: ${jails:-none}"
else
  warn "fail2ban is not installed or not running"
fi

# ------------------------------------------------------------------ summary
section "Summary"
out "  Firewall engine : ${FW}"
out "  Warnings        : ${WARNINGS}"
out "  Critical        : ${CRITICAL}"
[[ -n "$REPORT" ]] && out "  Report saved to : ${REPORT}"

if (( CRITICAL > 0 )); then exit 2; elif (( WARNINGS > 0 )); then exit 1; else exit 0; fi
