#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Запустите через sudo bash.'; exit 1; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
command -v curl >/dev/null || { echo 'Сначала установите curl: sudo apt-get install curl'; exit 1; }
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --connect-timeout 15 --max-time 180 \
  https://codeload.github.com/KiryaVl/amnezia-monitor/tar.gz/refs/heads/main \
  --output "$work/source.tar.gz"
tar -xzf "$work/source.tar.gz" -C "$work" --no-same-owner
bash "$work/amnezia-monitor-main/install.sh" "$@" </dev/tty
