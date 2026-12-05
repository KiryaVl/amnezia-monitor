#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID -eq 0 ]] || { echo 'Run with sudo'; exit 1; }
[[ -f /opt/amnezia-monitor/monitor.py ]] || { echo 'Install first'; exit 1; }
python3 -B -m unittest discover -s tests -v
python3 -B monitor.py --check
backup="/var/backups/amnezia-monitor/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$backup"
cp -a /opt/amnezia-monitor/monitor.py /opt/amnezia-monitor/check_clients.py "$backup/"
# Back up code only: no credentials, client data or event logs.
was_active=0
systemctl is-active --quiet amnezia-monitor && was_active=1
systemctl stop amnezia-monitor
rollback() {
  install -m 0644 "$backup/monitor.py" "$backup/check_clients.py" /opt/amnezia-monitor/
  if [[ $was_active -eq 1 ]]; then systemctl start amnezia-monitor; fi
  echo "Update failed; code restored from $backup" >&2
}
trap rollback ERR
install -m 0644 monitor.py /opt/amnezia-monitor/monitor.py.new
install -m 0644 check_clients.py /opt/amnezia-monitor/check_clients.py.new
mv /opt/amnezia-monitor/monitor.py.new /opt/amnezia-monitor/monitor.py
mv /opt/amnezia-monitor/check_clients.py.new /opt/amnezia-monitor/check_clients.py
if [[ $was_active -eq 1 ]]; then
  systemctl start amnezia-monitor
  sleep 2
  systemctl is-active --quiet amnezia-monitor
fi
trap - ERR
echo "Updated code. Backup: $backup"
echo 'Local configuration and systemd overrides preserved; inspect service-file changes manually.'
