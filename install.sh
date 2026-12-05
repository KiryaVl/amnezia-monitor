#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID -eq 0 ]] || { echo 'Run with sudo'; exit 1; }
for tool in python3 docker nsenter tshark systemctl; do
  command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool"; exit 1; }
done
[[ ! -e /opt/amnezia-monitor ]] || { echo 'Installation exists; use update.sh'; exit 1; }
python3 -B -m unittest discover -s tests -v
install -d -m 0755 /opt/amnezia-monitor
install -d -m 0700 /etc/amnezia-monitor /var/log/amnezia-monitor
install -m 0644 monitor.py check_clients.py /opt/amnezia-monitor/
if [[ ! -e /etc/amnezia-monitor/config.env ]]; then
  install -m 0600 config.env.example /etc/amnezia-monitor/config.env
fi
if [[ ! -e /etc/amnezia-monitor/domains.txt ]]; then
  install -m 0600 domains.example.txt /etc/amnezia-monitor/domains.txt
fi
install -m 0644 systemd/amnezia-monitor.service /etc/systemd/system/amnezia-monitor.service
install -d -m 0755 /etc/systemd/system/amnezia-monitor.service.d
install -m 0644 systemd/limits.conf /etc/systemd/system/amnezia-monitor.service.d/limits.conf
systemctl daemon-reload
echo 'Installed, NOT started. Edit /etc/amnezia-monitor/config.env and domains.txt.'
echo 'Validate with python3 -B /opt/amnezia-monitor/monitor.py --check, then enable the service.'
