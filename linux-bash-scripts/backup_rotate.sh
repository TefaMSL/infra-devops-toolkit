#!/usr/bin/env bash
# =============================================================================
# backup_rotate.sh - Compressed backups with GFS (daily/weekly/monthly) rotation
#
#   * Archives one or more source paths into a timestamped .tar.gz (or .tar.zst)
#   * Optional database dumps (PostgreSQL / MySQL) included in the archive
#   * SHA-256 checksum per archive + integrity test after creation
#   * Grandfather-Father-Son retention: keep N daily, N weekly, N monthly
#   * Optional off-site copy with rsync over SSH
#   * flock-based locking so overlapping cron runs never collide
#
# Usage:
#   sudo ./backup_rotate.sh -s "/etc /var/www /home" -d /backup/local \
#        [--daily 7] [--weekly 4] [--monthly 12] [--exclude '*.log'] \
#        [--pg-dump all] [--mysql-dump all] [--remote backup@backup.example.com:/srv/backups]
#
# Cron example (02:30 every night):
#   30 2 * * * /opt/infra-devops-toolkit/linux-bash-scripts/backup_rotate.sh -s "/etc /var/www" -d /backup >> /var/log/backup_rotate.log 2>&1
# =============================================================================
set -Eeuo pipefail

SOURCES=""
DEST=""
KEEP_DAILY=7
KEEP_WEEKLY=4
KEEP_MONTHLY=12
REMOTE=""
PG_DUMP=""
MYSQL_DUMP=""
EXCLUDES=()
COMPRESS="gzip"
WEEKLY_DAY=7           # ISO weekday (7 = Sunday)
MONTHLY_DAY=01

log() { printf '%s [%s] %s\n' "$(date '+%F %T')" "$1" "$2"; }
die() { log ERROR "$*"; exit 1; }

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--sources)  SOURCES="$2"; shift ;;
    -d|--dest)     DEST="$2"; shift ;;
    --daily)       KEEP_DAILY="$2"; shift ;;
    --weekly)      KEEP_WEEKLY="$2"; shift ;;
    --monthly)     KEEP_MONTHLY="$2"; shift ;;
    --exclude)     EXCLUDES+=("--exclude=$2"); shift ;;
    --remote)      REMOTE="$2"; shift ;;
    --pg-dump)     PG_DUMP="$2"; shift ;;
    --mysql-dump)  MYSQL_DUMP="$2"; shift ;;
    --zstd)        COMPRESS="zstd" ;;
    -h|--help)     usage ;;
    *) die "Unknown option: $1" ;;
  esac
  shift
done

[[ -n "$SOURCES" && -n "$DEST" ]] || die "Both --sources and --dest are required (see --help)"
for n in "$KEEP_DAILY" "$KEEP_WEEKLY" "$KEEP_MONTHLY"; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "Retention values must be integers"
done

# ------------------------------------------------------------------ locking
mkdir -p "$DEST"/{daily,weekly,monthly}
exec 9>"$DEST/.backup.lock"
flock -n 9 || die "Another backup is already running (lock: $DEST/.backup.lock)"

HOST="$(hostname -s)"
STAMP="$(date +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/backup.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
trap 'die "Failed at line $LINENO: $BASH_COMMAND"' ERR

if [[ "$COMPRESS" == "zstd" ]]; then
  command -v zstd >/dev/null || die "zstd not installed"
  EXT="tar.zst"; TAR_COMPRESS=(--use-compress-program "zstd -T0 -10")
else
  EXT="tar.gz";  TAR_COMPRESS=(--use-compress-program "gzip -6")
  command -v pigz >/dev/null && TAR_COMPRESS=(--use-compress-program "pigz -6")
fi

ARCHIVE_NAME="${HOST}_${STAMP}.${EXT}"
ARCHIVE="$DEST/daily/$ARCHIVE_NAME"

log INFO "Backup started: sources=[$SOURCES] dest=$DEST"

# ------------------------------------------------------------------ database dumps
if [[ -n "$PG_DUMP" ]]; then
  command -v pg_dumpall >/dev/null || die "pg_dumpall not found"
  log INFO "Dumping PostgreSQL ($PG_DUMP)"
  if [[ "$PG_DUMP" == "all" ]]; then
    sudo -u postgres pg_dumpall --clean > "$WORK/postgres_all.sql"
  else
    sudo -u postgres pg_dump -Fc "$PG_DUMP" > "$WORK/postgres_${PG_DUMP}.dump"
  fi
fi

if [[ -n "$MYSQL_DUMP" ]]; then
  command -v mysqldump >/dev/null || die "mysqldump not found"
  # Credentials are read from /root/.my.cnf (chmod 600) - never pass passwords on the CLI.
  log INFO "Dumping MySQL/MariaDB ($MYSQL_DUMP)"
  if [[ "$MYSQL_DUMP" == "all" ]]; then
    mysqldump --single-transaction --routines --events --all-databases > "$WORK/mysql_all.sql"
  else
    mysqldump --single-transaction --routines --events "$MYSQL_DUMP" > "$WORK/mysql_${MYSQL_DUMP}.sql"
  fi
fi

# ------------------------------------------------------------------ archive
read -r -a SRC_ARR <<<"$SOURCES"
for s in "${SRC_ARR[@]}"; do [[ -e "$s" ]] || die "Source not found: $s"; done

DB_ARGS=()
compgen -G "$WORK/*" >/dev/null && DB_ARGS=(-C "$WORK" .)

tar "${TAR_COMPRESS[@]}" -cpf "$ARCHIVE" \
    --warning=no-file-changed --one-file-system "${EXCLUDES[@]}" \
    --exclude="$DEST" \
    "${SRC_ARR[@]}" "${DB_ARGS[@]}" 2> >(grep -v 'Removing leading' >&2) || {
  rc=$?
  # tar exit 1 = "some files changed while reading" - acceptable for live systems
  (( rc == 1 )) || die "tar failed with exit code $rc"
}
chmod 600 "$ARCHIVE"

# ------------------------------------------------------------------ verify
( cd "$DEST/daily" && sha256sum "$ARCHIVE_NAME" > "$ARCHIVE_NAME.sha256" )
tar "${TAR_COMPRESS[@]}" -tf "$ARCHIVE" >/dev/null || die "Archive integrity test failed: $ARCHIVE"
SIZE="$(du -h "$ARCHIVE" | cut -f1)"
log INFO "Archive created and verified: $ARCHIVE ($SIZE)"

# ------------------------------------------------------------------ promote (GFS)
promote() {   # promote <tier>
  cp -al "$ARCHIVE" "$DEST/$1/" 2>/dev/null || cp -a "$ARCHIVE" "$DEST/$1/"
  cp -a "$ARCHIVE.sha256" "$DEST/$1/"
  log INFO "Promoted to $1"
}
[[ "$(date +%u)" == "$WEEKLY_DAY" ]]  && promote weekly
[[ "$(date +%d)" == "$MONTHLY_DAY" ]] && promote monthly

# ------------------------------------------------------------------ rotate
rotate() {    # rotate <tier> <keep>
  local tier="$1" keep="$2" old
  mapfile -t old < <(ls -1t "$DEST/$tier"/*."$EXT" 2>/dev/null | tail -n +"$((keep + 1))")
  for f in "${old[@]}"; do
    rm -f -- "$f" "$f.sha256"
    log INFO "Rotated out ($tier): $(basename "$f")"
  done
}
rotate daily   "$KEEP_DAILY"
rotate weekly  "$KEEP_WEEKLY"
rotate monthly "$KEEP_MONTHLY"

# ------------------------------------------------------------------ off-site
if [[ -n "$REMOTE" ]]; then
  log INFO "Syncing to off-site target $REMOTE"
  rsync -a --delete --partial --timeout=300 \
        -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes" \
        "$DEST"/daily "$DEST"/weekly "$DEST"/monthly "$REMOTE/$HOST/" \
    || die "rsync to $REMOTE failed"
fi

log INFO "Backup finished successfully"
