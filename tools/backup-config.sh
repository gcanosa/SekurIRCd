#!/bin/sh
# Back up everything you need to carry over to a new SekurIRCd version:
# live configs, accounts (and their rotating backups), K-lines, MOTDs, TLS keys, ChanServ registrations and the
# stats panel (stats.toml, its history database). Certificates that are links (to /etc/letsencrypt...) go in as files.
# Usage: tools/backup-config.sh [DEST_DIR]               back up (prompts if omitted)
#        tools/backup-config.sh --restore [ARCHIVE|DIR]  restore a backup (picks from DIR, default /tmp)
# Exit: 0 done, 1 failed, 3 nothing to back up (no live config yet).
# A restore first backs up the current files, then validates the result with tools/confcheck.py
# (which runs the daemons' own --check) and rolls back if it fails.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/tools/lib.sh"
banner

if [ -t 1 ]; then
  E=$(printf '\033'); B="$E[1m" R="$E[31m" G="$E[32m" Y="$E[33m" C="$E[36m" D="$E[2m" N="$E[0m"
else
  B= R= G= Y= C= D= N=
fi
ok()   { printf '  %s✔%s %s\n' "$G" "$N" "$1"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$1"; }
die()  { printf '%s✘ %s%s\n' "$R" "$1" "$N" >&2; exit 1; }
ask()  { printf '%s' "$1" >&2; read -r "$2"; }  # ask PROMPT VAR
tilde() { case "$1" in "~"*) printf '%s' "$HOME${1#?}";; *) printf '%s' "$1";; esac; }

mode=backup
[ "${1:-}" = "--restore" ] && { mode=restore; shift; }
printf '%s\n  SekurIRCd config %s%s\n%s\n' "$B$C" "$mode" "$N" "$D$ROOT$N"

# --- destination / source dir ---
pick_dir() {  # $1 = prompt; sets $dest
  if [ -z "$dest" ]; then
    ask "${B}$1${N} [/tmp]: " dest
    dest="${dest:-/tmp}"
  fi
  dest=$(tilde "$dest")
}

checkpoint() {  # the stats panel's database runs in WAL mode: fold pending writes into stats.db so that file is whole
  [ -f stats/stats.db ] && command -v python3 >/dev/null || return 0
  python3 -c 'import sqlite3; sqlite3.connect("stats/stats.db", timeout=10).execute("PRAGMA wal_checkpoint(TRUNCATE)")' 2>/dev/null ||
    warn "could not checkpoint stats/stats.db -- the last minutes of the stats may be missing"
}

# --- backup: sets $out, empty when there is nothing to back up ---
# tar gets the files as arguments, and restore compares extracted copies: OpenBSD's tar has no -T, and its -O isn't stdout.
backup() {
  out=
  [ -d "$dest" ] || { ask "$dest doesn't exist. Create it? [Y/n] " a
    case "$a" in [nN]*) die "aborted";; esac; mkdir -p "$dest" || die "can't create $dest"; }
  [ -w "$dest" ] || die "$dest is not writable"
  dest="$(cd "$dest" && pwd)" || die "can't enter $dest"  # absolute: tar runs from the repo root

  # collect files (relative to repo root; templates ship with the release, so skipped)
  cd "$ROOT" || die "cd failed"
  checkpoint
  local f total i=0 size filled bar
  set --
  for f in config/*.toml config/*/*.toml config/*.json config/*.motd config/*.smotd config/*.rules config/*.conf \
           config/tls/* services/tls/* \
           services/*.toml services/*.toml.disabled services/*.json \
           config/*.json.bak* services/*.json.bak* \
           stats/stats.toml stats/stats.toml.disabled stats/stats.db; do
    [ -f "$f" ] || continue  # also drops a glob that matched nothing
    case "$f" in *.template.*|*/tls/*.bak) continue;; esac
    set -- "$@" "$f"
  done
  total=$#
  [ $total -gt 0 ] || { warn "no live config under $ROOT yet: nothing to back up"; return 0; }

  printf '\n%sBacking up %d files:%s\n' "$B" "$total" "$N"
  for f in "$@"; do
    i=$((i+1)); size=$(wc -c <"$f" | tr -d ' ')
    filled=$((i*20/total)); bar="$(printf '%*s' "$filled" '' | tr ' ' '#')$(printf '%*s' "$((20-filled))" '' | tr ' ' '-')"
    printf '  %s[%s]%s %2d/%d %s%s%s %s(%s bytes)%s\n' "$C" "$bar" "$N" "$i" "$total" "$B" "$f" "$N" "$D" "$size" "$N"
  done
  warn "it holds passwords and keys: keep the archive private"

  out="$dest/sekurircd-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
  printf '\n%sCreating archive...%s\n' "$B" "$N"
  (umask 077; tar -chzf "$out" "$@") || die "tar failed"
  tar -tzf "$out" >/dev/null || die "archive verification failed"
  printf '\n%s✔ Done.%s %d files, %s\n  %s%s%s\n' "$B$G" "$N" "$total" "$(du -h "$out" | cut -f1)" "$B" "$out" "$N"
}

if [ "$mode" = backup ]; then
  dest="${1:-}"; pick_dir "Where should the backup be saved?"
  backup; [ -n "$out" ] || exit 3
  printf '%sRestore with:%s %s --restore "%s"\n' "$D" "$N" "$0" "$out"
  exit 0
fi

# ===================== restore =====================
arc=$(tilde "${1:-}")
if [ ! -f "$arc" ]; then
  dest="$arc"; pick_dir "Where are the backups?"
  [ -d "$dest" ] || die "$dest is not a directory"
  # names carry YYYYmmdd-HHMMSS, so a reverse name sort is newest first
  list=$(ls -1 "$dest"/sekurircd-backup-*.tar.gz 2>/dev/null | sort -r)
  [ -n "$list" ] || die "no sekurircd-backup-*.tar.gz in $dest"
  printf '\n%sBackups in %s:%s\n' "$B" "$dest" "$N"
  count=0
  while IFS= read -r f; do
    count=$((count+1))
    printf '  %s%2d)%s %s %s(%s)%s\n' "$C" $count "$N" "$(basename "$f")" "$D" "$(du -h "$f" | cut -f1)" "$N"
  done <<EOF
$list
EOF
  ask "${B}Restore which?${N} [1]: " n; n="${n:-1}"
  case "$n" in *[!0-9]*|'') die "not a number: $n";; esac
  [ "$n" -ge 1 ] && [ "$n" -le $count ] || die "no backup #$n"
  arc=$(printf '%s\n' "$list" | sed -n "${n}p")
fi
arc="$(cd "$(dirname "$arc")" && pwd)/$(basename "$arc")"
members=$(tar -tzf "$arc") || die "can't read $arc"
[ -n "$members" ] || die "$arc is empty"

# Only what backup() writes: refuse absolute paths, .. and anything outside config/, services/ and stats/.
while IFS= read -r f; do
  case "$f" in /*|*..*) die "unsafe path in archive: $f";; config/*|services/*|stats/*) ;; *) die "unexpected path in archive: $f";; esac
done <<EOF
$members
EOF

cd "$ROOT" || die "cd failed"
printf '\n%sRestoring %s:%s\n' "$B" "$(basename "$arc")" "$N"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sekurircd-restore.XXXXXX") && mkdir "$tmp/new" "$tmp/old" || die "can't make a temporary directory"
trap 'rm -rf "$tmp"' EXIT; trap 'exit 130' INT TERM
tar -xzf "$arc" -C "$tmp/new" || die "can't extract $arc"
checkpoint
new= changed=  # one path per line
while IFS= read -r f; do
  [ -f "$tmp/new/$f" ] && [ ! -L "$tmp/new/$f" ] || continue  # directory entries (hand-made archives); links are never followed
  case "$f" in *.template.*) printf '  %sskipped%s  %s (ships with the release)\n' "$D" "$N" "$f"; continue;; esac
  if cmp -s "$tmp/new/$f" "$f"; then printf '  %ssame%s     %s\n' "$D" "$N" "$f"
  elif [ -L "$f" ]; then printf '  %sskipped%s  %s (a link here: the file it points to is managed elsewhere)\n' "$Y" "$N" "$f"
  elif [ ! -e "$f" ]; then printf '  %snew%s      %s\n' "$G" "$N" "$f"; new="$new$f
"
  else printf '  %schanged%s  %s\n' "$Y" "$N" "$f"; changed="$changed$f
"; fi
done <<EOF
$members
EOF
[ -n "$new$changed" ] || { ok "every file already matches the backup; nothing to do"; exit 0; }

if ./sekurircd status 2>/dev/null | grep -q ': *running'; then
  warn "the ircd/services are running: they read the .json data (accounts, K-lines, ChanServ) at start"
  warn "and rewrite it on the next change, so restart them right after this restore (./sekurircd restart)"
fi
case "$changed" in *stats/stats.db*)
  if [ -f stats/netstats.pid ] && kill -0 "$(cat stats/netstats.pid)" 2>/dev/null; then
    die "the stats panel is running and writes to stats/stats.db: stop it first (./sekurircd stop-stats), then restore"
  fi;;
esac
ask "${B}Overwrite the files marked changed?${N} [y/N] " a
case "$a" in [yY]*) ;; *) die "aborted";; esac

# Safety net: back up what is live now, next to the archive being restored.
dest="$(dirname "$arc")"; backup; safety="$out"; cd "$ROOT" || die "cd failed"

copy_files() {  # FROM TO LIST: each file in LIST, with its mode; stops at the first that fails
  local f
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    mkdir -p "$(dirname "$2/$f")" && cp -p "$1/$f" "$2/$f" || return 1
  done <<EOF
$3
EOF
}

rollback() {
  warn "rolling back"
  local f
  while IFS= read -r f; do [ -z "$f" ] || rm -f "$f"; done <<EOF
$new
EOF
  copy_files "$tmp/old" . "$changed" || die "ROLLBACK FAILED: restore by hand with: tar -xzf \"$safety\" -C \"$ROOT\""
  die "restore undone; your files are as they were"
}

printf '\n%sRestoring...%s\n' "$B" "$N"
copy_files . "$tmp/old" "$changed" || die "can't keep a copy of the current files; nothing was changed"
copy_files "$tmp/new" . "$new$changed" || rollback
# a write-ahead log left by the old database would be replayed into the restored one
case "$new$changed" in *stats/stats.db*) rm -f stats/stats.db-wal stats/stats.db-shm;; esac
ok "restored $(printf '%s' "$new$changed" | wc -l | tr -d ' ') files"

if command -v python3 >/dev/null 2>&1; then
  printf '\n%sChecking the restored config...%s\n' "$B" "$N"
  python3 tools/confcheck.py -q --no-banner || {
    printf '%sThe restored config has errors.%s Old keys from an older version can often be fixed with tools/confcheck.py --fix --write.\n' "$R" "$N"
    ask "${B}Keep it anyway (and fix it yourself)?${N} [y/N] " a
    case "$a" in [yY]*) warn "kept; fix it before the next REHASH/restart";; *) rollback;; esac
  }
else
  warn "python3 not found: config not validated (run bin/sekurircd --check yourself)"
fi

printf '\n%s✔ Restored%s from %s\n' "$B$G" "$N" "$arc"
[ -z "$safety" ] || printf '%sUndo with:%s %s --restore "%s"\n' "$D" "$N" "$0" "$safety"
printf '%sApply with /REHASH (configs, MOTDs) or ./sekurircd restart (accounts, K-lines, ChanServ, TLS keys).%s\n' "$D" "$N"
