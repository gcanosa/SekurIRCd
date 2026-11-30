#!/bin/sh
# Back up everything you need to carry over to a new SekurIRCd version:
# live configs, accounts (and their rotating backups), K-lines, MOTDs, TLS keys, ChanServ registrations and the
# stats panel (stats.toml, its history database).
# Usage: tools/backup-config.sh [DEST_DIR]               back up (prompts if omitted)
#        tools/backup-config.sh --restore [ARCHIVE|DIR]  restore a backup (picks from DIR, default /tmp)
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

# --- backup: sets $out ---
backup() {
  [ -d "$dest" ] || { ask "$dest doesn't exist. Create it? [Y/n] " a
    case "$a" in [nN]*) die "aborted";; esac; mkdir -p "$dest" || die "can't create $dest"; }
  [ -w "$dest" ] || die "$dest is not writable"

  # collect files (relative to repo root; templates ship with the release, so skipped)
  cd "$ROOT" || die "cd failed"
  # the stats panel's database runs in WAL mode: fold pending writes into stats.db so the copy is whole
  if [ -f stats/stats.db ] && command -v python3 >/dev/null; then
    python3 -c 'import sqlite3; sqlite3.connect("stats/stats.db", timeout=10).execute("PRAGMA wal_checkpoint(TRUNCATE)")' 2>/dev/null ||
      warn "could not checkpoint stats/stats.db -- the copy may miss the last minute"
  fi
  local f total=0 i=0 size filled bar listfile
  listfile="$(mktemp)"
  for f in config/*.toml config/*.json config/*.motd config/*.rules config/*.conf \
           config/tls/*.pem \
           services/*.toml services/*.json \
           config/*.json.bak* services/*.json.bak* \
           stats/stats.toml stats/stats.toml.disabled stats/stats.db; do
    [ -f "$f" ] || continue  # also drops a glob that matched nothing
    case "$f" in *.template.toml) continue;; esac
    printf '%s\n' "$f" >>"$listfile"; total=$((total+1))
  done
  [ $total -gt 0 ] || { rm -f "$listfile"; die "no config files found under $ROOT"; }

  printf '\n%sBacking up %d files:%s\n' "$B" "$total" "$N"
  while IFS= read -r f; do
    i=$((i+1)); size=$(wc -c <"$f" | tr -d ' ')
    filled=$((i*20/total)); bar="$(printf '%*s' "$filled" '' | tr ' ' '#')$(printf '%*s' "$((20-filled))" '' | tr ' ' '-')"
    printf '  %s[%s]%s %2d/%d %s%s%s %s(%s bytes)%s\n' "$C" "$bar" "$N" "$i" "$total" "$B" "$f" "$N" "$D" "$size" "$N"
    case "$f" in config/tls/*|config/accounts.json|stats/stats.toml) warn "contains secrets: keep the archive private";; esac
  done <"$listfile"

  out="$dest/sekurircd-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
  printf '\n%sCreating archive...%s\n' "$B" "$N"
  (umask 077; tar -czf "$out" -T "$listfile") || { rm -f "$listfile"; die "tar failed"; }
  rm -f "$listfile"
  tar -tzf "$out" >/dev/null || die "archive verification failed"
  printf '\n%s✔ Done.%s %d files, %s\n  %s%s%s\n' "$B$G" "$N" "$total" "$(du -h "$out" | cut -f1)" "$B" "$out" "$N"
}

if [ "$mode" = backup ]; then
  dest="${1:-}"; pick_dir "Where should the backup be saved?"
  backup
  printf '%sRestore with:%s %s --restore %s\n' "$D" "$N" "$0" "$out"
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
new= changed=0  # new: one path per line
while IFS= read -r f; do
  case "$f" in */) continue;; esac  # directory entries (hand-made archives)
  if [ ! -e "$f" ]; then printf '  %snew%s      %s\n' "$G" "$N" "$f"; new="$new$f
"; changed=1
  elif tar -xOzf "$arc" "$f" | cmp -s - "$f"; then printf '  %ssame%s     %s\n' "$D" "$N" "$f"
  else printf '  %schanged%s  %s\n' "$Y" "$N" "$f"; changed=1; fi
done <<EOF
$members
EOF
[ $changed = 1 ] || { ok "every file already matches the backup; nothing to do"; exit 0; }

if ./sekurircd status 2>/dev/null | grep -q ': *running'; then
  warn "the ircd/services are running: they read the .json data (accounts, K-lines, ChanServ) at start"
  warn "and rewrite it on the next change, so restart them right after this restore (./sekurircd restart)"
fi
ask "${B}Overwrite the files marked changed?${N} [y/N] " a
case "$a" in [yY]*) ;; *) die "aborted";; esac

# Safety net: back up what is live now, next to the archive being restored.
dest="$(dirname "$arc")"; backup; safety="$out"; cd "$ROOT" || die "cd failed"

rollback() {
  warn "rolling back to $safety"
  local f
  while IFS= read -r f; do [ -z "$f" ] || rm -f "$f"; done <<EOF
$new
EOF
  tar -xzf "$safety" || die "ROLLBACK FAILED: restore by hand with: tar -xzf $safety -C $ROOT"
  die "restore undone; your files are as they were"
}

printf '\n%sExtracting...%s\n' "$B" "$N"
tar -xzf "$arc" || rollback
ok "extracted $(printf '%s\n' "$members" | wc -l | tr -d ' ') files"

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
printf '%sUndo with:%s %s --restore %s\n' "$D" "$N" "$0" "$safety"
printf '%sApply with /REHASH (configs, MOTDs) or ./sekurircd restart (accounts, K-lines, ChanServ, TLS keys).%s\n' "$D" "$N"
