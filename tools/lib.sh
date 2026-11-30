# Shared helpers for tools/*.sh (POSIX sh). Set ROOT to the repo root, source this, then call `banner` first thing:
#   ROOT="$(cd "$(dirname "$0")/.." && pwd)"; . "$ROOT/tools/lib.sh"; banner
# The version in the banner is read from src/version.h (falls back to the "powered by" line of config/ircd.template.motd).
# Clear the screen and show the SekurIRCd banner, centered to the terminal width (colour only on a tty).
banner() {
  local ver url="https://gcanosa.github.io/SekurIRCd/" root="${ROOT:-.}"
  # src/version.h is the source of truth; the MOTD line is only a fallback (it is hand-edited, so it can drift).
  ver=$(sed -n 's/.*SEKURIRCD_VERSION[[:space:]]*"\([^"]*\)".*/SekurIRCd v\1/p' "$root/src/version.h" 2>/dev/null | head -1)
  [ -n "$ver" ] || ver=$(sed -n 's/.*powered by \(SekurIRCd v[0-9.]*\).*/\1/p' "$root/config/ircd.template.motd" 2>/dev/null | head -1)
  local w=${COLUMNS:-$(tput cols 2>/dev/null || echo 80)} tty=0 pad line col
  [ -t 1 ] && { tty=1; printf '\033[H\033[2J\033[3J'; }
  echo
  # each art line is prefixed with its colour
  while IFS= read -r line; do
    col=${line%%:*} line=${line#*:}
    pad=$(( (w - ${#line}) / 2 )); [ $pad -lt 0 ] && pad=0
    if [ $tty = 1 ]; then printf '%*s\033[%sm%s\033[0m\n' $pad '' "$col" "$line"
    else printf '%*s%s\n' $pad '' "$line"; fi
  done <<'ART'
96:  ____          _                  ___  ____    ____      _ 
96: / ___|   ___  | | __ _   _  _ __ |_ _||  _ \  / ___|  __| |
94: \___ \  / _ \ | |/ /| | | || '__| | | | |_) || |     / _` |
94:  ___) ||  __/ |   < | |_| || |    | | |  _ < | |___ | (_| |
34: |____/  \___| |_|\_\ \__,_||_|   |___||_| \_\ \____| \__,_|
ART
  echo
  for line in "small tools  -  secure by default  -  no nonsense" "${ver:-SekurIRCd}" "$url"; do
    pad=$(( (w - ${#line}) / 2 )); [ $pad -lt 0 ] && pad=0
    if [ $tty = 1 ]; then printf '%*s\033[90m%s\033[0m\n' $pad '' "$line"; else printf '%*s%s\n' $pad '' "$line"; fi
  done
  echo
}
