#!/bin/bash
# Start untrusted Beacon and execution byte relays for the authorized Pixel.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
HOST=${NO_OEM_PHONE_HOST:?set NO_OEM_PHONE_HOST to the SSH host with the phone attached}
ADB=${NO_OEM_PHONE_ADB:?set NO_OEM_PHONE_ADB to the absolute adb path on the phone host}
SERIAL=${NO_OEM_PHONE_SERIAL:?set NO_OEM_PHONE_SERIAL to the adb serial}
[[ "$SERIAL" =~ ^[A-Za-z0-9]+$ ]] || { echo "invalid serial" >&2; exit 1; }
[[ "$ADB" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "invalid ADB path" >&2; exit 1; }

scp "$HERE/consensus_relay.py" "$HERE/execution_relay.py" \
  "$HERE/reverse_watch.sh" "$HOST:/tmp/"
ssh "$HOST" "
  # Older Pixel rehearsals used this filename on the same execution port.
  old_pid=\$(pgrep -f '^python3 /tmp/no_oem_execution_relay.py$' || true)
  if [ -n \"\$old_pid\" ]; then kill \"\$old_pid\"; fi
  for name in consensus_relay.py execution_relay.py; do
    pid=\$(pgrep -f \"^python3 /tmp/\$name\$\" || true)
    if [ -n \"\$pid\" ]; then kill \"\$pid\"; fi
    nohup python3 /tmp/\$name >/tmp/\$name.log 2>&1 </dev/null &
  done
  sleep 1
  for port in 18887 18889; do
    ss -ltn | grep -q \"127.0.0.1:\$port \" || { echo \"relay port \$port is not listening\" >&2; exit 1; }
  done
  $ADB -s $SERIAL reverse tcp:18887 tcp:18887 >/dev/null
  $ADB -s $SERIAL reverse tcp:18889 tcp:18889 >/dev/null
  nohup bash /tmp/reverse_watch.sh '$ADB' '$SERIAL' \
    >/tmp/no_oem_reverse_watch.log 2>&1 </dev/null &
"
