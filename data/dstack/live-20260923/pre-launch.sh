#!/bin/bash
# Measured paper-demo startup. No cloud-injected SSH/password setup.
set -euo pipefail
# This script is used only on a fresh app ID and fresh disk.
# Disable administrative entry points before starting the key-holding container.
for unit in ssh.service sshd.service ssh.socket sshd.socket getty@tty1.service serial-getty@ttyS0.service; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl mask "$unit" 2>/dev/null || true
done
rm -f /root/.ssh/authorized_keys /root/.ssh/authorized_keys2
passwd -l root >/dev/null
if [ -d /home ]; then find /home -type f -name authorized_keys -exec rm -f {} \;; fi
if pgrep -x sshd >/dev/null; then
    echo 'Refusing to start peer: sshd still running' >&2
    exit 1
fi
# The pinned peer image exposes no host-admin endpoint.
echo 'Paper demo: administrative SSH disabled; starting pinned peer image'
