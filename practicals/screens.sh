#!/usr/bin/env bash
set -euo pipefail
# Render the recorded commands and their original output in a real X terminal.
for f in evidence/"$1"/*.txt; do
  case "$f" in */signed.txt) continue;; esac
  [[ "$(basename "$f")" =~ ^[0-9][0-9]- ]] || continue
  buf=$(mktemp)
  expand -t 4 "$f" | fold -w 94 -s > "$buf"
  rows=$(( $(wc -l < "$buf") + 2 ))
  ready=$(mktemp); rm "$ready"
  title="Lab transcript - $(basename "$f")"
  xterm -title "$title" -geometry "96x$rows+8+8" -fa 'DejaVu Sans Mono' -fs 13 -bg '#111111' -fg '#ededed' -b 10 -e bash -c 'cat "$1"; touch "$2"; sleep 60' _ "$buf" "$ready" &
  process=$!
  for i in {1..80}; do [ -f "$ready" ] && break; sleep 0.1; done
  test -f "$ready"
  sleep 0.2
  import -window "$title" "${f%.txt}.png"
  kill "$process" 2>/dev/null || true
  wait "$process" 2>/dev/null || true
done

