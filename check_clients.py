#!/usr/bin/env python3
"""Local, read-only profile diagnostics. Never prints VPN keys."""
import argparse
import subprocess
from monitor import Config, load_clients


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', default='/etc/amnezia-monitor/config.env')
    p.add_argument('--show-names', action='store_true', help='Explicitly show local IP/name pairs')
    args = p.parse_args()
    try:
        clients = load_clients(Config.load(args.config))
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Profile lookup failed; check container, interface and clientsTable locally.')
        return 2
    print('Mapped host addresses:', len(clients))
    if args.show_names:
        for address, name in sorted(clients.items()):
            print(address, '|', name)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
