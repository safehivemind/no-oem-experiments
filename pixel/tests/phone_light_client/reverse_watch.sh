#!/usr/bin/env bash
# Restore the two ADB reverse rules after a Pixel reboot or USB reconnect.
set -u
ADB=${1:?usage: reverse_watch.sh /absolute/adb serial}
SERIAL=${2:?usage: reverse_watch.sh /absolute/adb serial}

exec 9>/tmp/no_oem_reverse_watch.lock
flock -n 9 || exit 0

while true; do
  if [ "$(timeout 5s "$ADB" -s "$SERIAL" get-state 2>/dev/null)" = device ]; then
    rules=$(timeout 5s "$ADB" -s "$SERIAL" reverse --list 2>/dev/null || true)
    for port in 18887 18889; do
      if ! printf '%s\n' "$rules" | grep -Fq "tcp:$port tcp:$port"; then
        if timeout 5s "$ADB" -s "$SERIAL" reverse "tcp:$port" "tcp:$port"; then
          printf '%s restored tcp:%s\n' "$(date -u +%FT%TZ)" "$port"
        fi
      fi
    done
  fi
  sleep 3
done
