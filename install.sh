#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID -eq 0 ]] || { echo 'Запустите: sudo bash install.sh'; exit 1; }
exec 9>/run/lock/amnezia-monitor-install.lock
flock -n 9 || { echo 'Другой установщик уже запущен.'; exit 1; }
command -v docker >/dev/null || { echo 'Сначала установите и настройте Docker AmneziaWG.'; exit 1; }
command -v systemctl >/dev/null || { echo 'Требуется Linux с systemd.'; exit 1; }
missing=0
for tool in python3 tshark nsenter; do command -v "$tool" >/dev/null || missing=1; done
if [[ $missing -eq 1 ]]; then
  command -v apt-get >/dev/null || { echo 'Установите python3, tshark, util-linux вручную.'; exit 1; }
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3 tshark util-linux ca-certificates
fi
python3 -B -m unittest discover -s tests -q
python3 -B setup_monitor.py "$@"
