#!/usr/bin/env bash
# =============================================================================
# health_monitor.sh - Lightweight disk / memory / load / service health check
#
# Designed for cron or as a Nagios/Icinga-style check:
#   * Disk space and inode usage per real filesystem (warn/crit thresholds)
#   * Memory and swap utilisation
#   * Load average normalised per CPU core
#   * Required systemd services are active + any failed units
#   * Optional alerting to a webhook (Slack/Teams/Mattermost compatible JSON)
#     and/or e-mail when status is WARNING or CRITICAL
#
# Usage:
#   ./health_monitor.sh [-s "nginx sshd docker"] [-w 80] [-c 90]
#                       [--webhook https://hooks.example.com/xyz] [--mail ops@example.com]
#
# Config can also come from /etc/default/health_monitor (same variable names).
# Exit codes: 0 = OK, 1 = WARNING, 2 = CRITICAL
# =============================================================================
set -Euo pipefail

# ------------------------------------------------------------------ defaults
DISK_WARN=80
DISK_CRIT=90
INODE_WARN=80
INODE_CRIT=90
MEM_WARN=85
MEM_CRIT=95
SWAP_WARN=50
LOAD_WARN=1.5          # load average (5 min) per core
LOAD_CRIT=3.0
SERVICES="sshd cron"
WEBHOOK_URL=""
MAIL_TO=""
EXCLUDE_FS="tmpfs|devtmpfs|overlay|squashfs|efivarfs|nsfs|tracefs"
LOG_FILE="/var/log/health_monitor.log"

# shellcheck disable=SC1091
[[ -r /etc/default/health_monitor ]] && . /etc/default/health_monitor

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--services) SERVICES="$2"; shift ;;
    -w|--warn)     DISK_WARN="$2"; INODE_WARN="$2"; shift ;;
    -c|--crit)     DISK_CRIT="$2"; INODE_CRIT="$2"; shift ;;
    --webhook)     WEBHOOK_URL="$2"; shift ;;
    --mail)        MAIL_TO="$2"; shift ;;
    -h|--help)     sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 3 ;;
  esac
  shift
done

HOST="$(hostname -f 2>/dev/null || hostname)"
STATUS=0                 # 0 OK, 1 WARN, 2 CRIT
MESSAGES=()

raise() {                # raise <level 1|2> <message>
  local level="$1"; shift
  (( level > STATUS )) && STATUS=$level
  MESSAGES+=("$([[ $level -eq 2 ]] && echo CRITICAL || echo WARNING): $*")
}

# float comparison without bc
gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a > b) }'; }

# ------------------------------------------------------------------ disk & inodes
check_disks() {
  while read -r fs size used avail pct mount; do
    local p="${pct%\%}"
    if   (( p >= DISK_CRIT )); then raise 2 "disk ${mount} at ${pct} (${avail} free of ${size})"
    elif (( p >= DISK_WARN )); then raise 1 "disk ${mount} at ${pct} (${avail} free of ${size})"
    fi
    : "$fs" "$used"
  done < <(df -hP -x tmpfs -x devtmpfs 2>/dev/null | awk 'NR>1' | grep -Ev "^(${EXCLUDE_FS})")

  while read -r _ _ _ _ ipct mount; do
    [[ "$ipct" == "-" ]] && continue
    local p="${ipct%\%}"
    if   (( p >= INODE_CRIT )); then raise 2 "inodes ${mount} at ${ipct}"
    elif (( p >= INODE_WARN )); then raise 1 "inodes ${mount} at ${ipct}"
    fi
  done < <(df -iP -x tmpfs -x devtmpfs 2>/dev/null | awk 'NR>1' | grep -Ev "^(${EXCLUDE_FS})")
}

# ------------------------------------------------------------------ memory
check_memory() {
  local total avail swap_total swap_free mem_pct swap_pct
  total=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
  avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
  swap_total=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
  swap_free=$(awk '/^SwapFree:/ {print $2}' /proc/meminfo)

  mem_pct=$(( (total - avail) * 100 / total ))
  if   (( mem_pct >= MEM_CRIT )); then raise 2 "memory usage ${mem_pct}%"
  elif (( mem_pct >= MEM_WARN )); then raise 1 "memory usage ${mem_pct}%"
  fi

  if (( swap_total > 0 )); then
    swap_pct=$(( (swap_total - swap_free) * 100 / swap_total ))
    (( swap_pct >= SWAP_WARN )) && raise 1 "swap usage ${swap_pct}%"
  fi
  MEM_SUMMARY="mem ${mem_pct}%"
}

# ------------------------------------------------------------------ load
check_load() {
  local cores load5 per_core
  cores=$(nproc)
  load5=$(awk '{print $2}' /proc/loadavg)
  per_core=$(awk -v l="$load5" -v c="$cores" 'BEGIN { printf "%.2f", l / c }')
  if   gt "$per_core" "$LOAD_CRIT"; then raise 2 "load ${load5} (${per_core}/core on ${cores} cores)"
  elif gt "$per_core" "$LOAD_WARN"; then raise 1 "load ${load5} (${per_core}/core on ${cores} cores)"
  fi
  LOAD_SUMMARY="load ${load5}/${cores}c"
}

# ------------------------------------------------------------------ services
check_services() {
  local svc
  for svc in $SERVICES; do
    # accept both "sshd" and "ssh" naming across distros
    if ! systemctl is-active --quiet "$svc" 2>/dev/null; then
      if [[ "$svc" == "sshd" ]] && systemctl is-active --quiet ssh 2>/dev/null; then continue; fi
      if [[ "$svc" == "cron" ]] && systemctl is-active --quiet crond 2>/dev/null; then continue; fi
      raise 2 "service ${svc} is not active ($(systemctl is-active "$svc" 2>/dev/null || echo unknown))"
    fi
  done

  local failed
  failed=$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
  [[ -n "${failed// }" ]] && raise 1 "failed systemd units: ${failed}"
  return 0
}

# ------------------------------------------------------------------ alerting
json_escape() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN{ORS="\\n"} {print}'; }

send_alerts() {
  local label="$1" body="$2"
  if [[ -n "$WEBHOOK_URL" ]] && command -v curl >/dev/null 2>&1; then
    local payload
    payload=$(printf '{"text":"*[%s] %s*\\n%s"}' "$label" "$HOST" "$(printf '%s' "$body" | json_escape)")
    curl -fsS -m 10 -H 'Content-Type: application/json' -d "$payload" "$WEBHOOK_URL" >/dev/null \
      || echo "webhook delivery failed" >&2
  fi
  if [[ -n "$MAIL_TO" ]] && command -v mail >/dev/null 2>&1; then
    printf '%s\n' "$body" | mail -s "[${label}] health check on ${HOST}" "$MAIL_TO"
  fi
}

# ------------------------------------------------------------------ main
MEM_SUMMARY=""; LOAD_SUMMARY=""
check_disks
check_memory
check_load
check_services

case $STATUS in
  0) LABEL="OK" ;;
  1) LABEL="WARNING" ;;
  *) LABEL="CRITICAL" ;;
esac

SUMMARY="${LABEL} - ${HOST} - ${MEM_SUMMARY}, ${LOAD_SUMMARY}"
if (( ${#MESSAGES[@]} )); then
  BODY="$(printf '%s\n' "${MESSAGES[@]}")"
else
  BODY="All checks passed."
fi

echo "$SUMMARY"
echo "$BODY"

if [[ -w "$(dirname "$LOG_FILE")" ]]; then
  printf '%s %s | %s\n' "$(date '+%F %T')" "$SUMMARY" "$(tr '\n' ';' <<<"$BODY")" >> "$LOG_FILE"
fi

(( STATUS > 0 )) && send_alerts "$LABEL" "$BODY"
exit "$STATUS"
