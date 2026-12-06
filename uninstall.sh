#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo'; exit 1; }
systemctl disable --now amnezia-monitor
rm -f -- /etc/systemd/system/amnezia-monitor.service
rm -f -- /etc/systemd/system/amnezia-monitor.service.d/limits.conf
rm -f -- /usr/local/bin/amnezia-monitor-update
systemctl daemon-reload
echo 'Service removed. Code, configuration, logs and backups retained for manual review.'
echo 'VPN containers and routing were not modified.'
