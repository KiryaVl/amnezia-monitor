#!/usr/bin/env python3
"""Consent-based routing diagnostics; Python standard library only."""
import argparse
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib import request, error

LOG = logging.getLogger('amnezia-monitor')


def read_env(path):
    values = {}
    for line in Path(path).read_text(encoding='utf-8-sig').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[A-Z_]+', key):
            raise ValueError('Invalid configuration line')
        values[key] = value.strip().strip('\"').strip("'")
    return values


@dataclass
class Config:
    container: str = 'amnezia-awg2'
    interface: str = 'awg0'
    table: str = '/opt/amnezia/awg/clientsTable'
    server: str = 'VPN-server'
    domains: str = '/etc/amnezia-monitor/domains.txt'
    networks: tuple = ()
    token: str = ''
    recipients: tuple = ()
    profiles: bool = False
    source_ip: bool = False
    event_log: bool = False
    rotation: int = 300
    cooldown: int = 600
    refresh: int = 300
    per_minute: int = 20
    log_bytes: int = 1048576
    log_backups: int = 3
    retention_days: int = 7

    @classmethod
    def load(cls, path):
        e = read_env(path)
        c = cls()
        strings = {'CONTAINER':'container', 'INTERFACE':'interface', 'CLIENTS_TABLE':'table',
                   'SERVER_NAME':'server', 'DOMAINS_FILE':'domains', 'TELEGRAM_TOKEN':'token'}
        for key, attr in strings.items():
            if key in e:
                setattr(c, attr, e[key])
        for key, attr in {'INCLUDE_PROFILE':'profiles','INCLUDE_SOURCE_IP':'source_ip',
                          'EVENT_LOG':'event_log'}.items():
            if e.get(key, '0') not in ('0','1'):
                raise ValueError('Boolean configuration must be 0 or 1')
            setattr(c, attr, e.get(key, '0') == '1')
        for key, attr, low, high in [('CAPTURE_SECONDS','rotation',30,3600),
                ('COOLDOWN_SECONDS','cooldown',1,86400), ('CLIENT_REFRESH_SECONDS','refresh',5,3600),
                ('EVENTS_PER_MINUTE','per_minute',1,60), ('LOG_MAX_BYTES','log_bytes',1024,104857600),
                ('LOG_BACKUPS','log_backups',1,20), ('LOG_RETENTION_DAYS','retention_days',1,30)]:
            value = int(e.get(key, getattr(c, attr)))
            if not low <= value <= high:
                raise ValueError('Numeric configuration outside supported limits: ' + key)
            setattr(c, attr, value)
        c.networks = tuple(ipaddress.ip_network(x.strip()) for x in e.get('VPN_CIDRS','').split(',') if x.strip())
        c.recipients = tuple(dict.fromkeys(x.strip() for x in e.get('TELEGRAM_CHAT_IDS','').split(',') if x.strip()))
        if not c.networks:
            raise ValueError('VPN_CIDRS is required')
        if len(c.recipients) > 10 or any(not re.fullmatch(r'-?\d+', x) for x in c.recipients):
            raise ValueError('Invalid recipients (maximum 10)')
        if bool(c.token) != bool(c.recipients):
            raise ValueError('Configure both token and recipients, or neither')
        if c.token and not re.fullmatch(r'\d+:[A-Za-z0-9_-]+', c.token):
            raise ValueError('Invalid Telegram token format')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', c.container) or not re.fullmatch(r'[A-Za-z0-9_.-]+', c.interface):
            raise ValueError('Invalid container or interface')
        if not c.table.startswith('/'):
            raise ValueError('CLIENTS_TABLE must be absolute')
        return c


def domain_name(value):
    value = value.strip().lower().rstrip('.')
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    if len(value) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')):
        return ''
    return value


def load_domains(path):
    result = set()
    for raw in Path(path).read_text(encoding='utf-8-sig').splitlines():
        raw = raw.split('#', 1)[0].strip()
        if not raw:
            continue
        name = domain_name(raw)
        if not name:
            raise ValueError('Invalid domain list entry')
        result.add(name)
    if not result:
        raise ValueError('Domain list is empty')
    return result


def matches(domain, domains):
    parts = domain.split('.')
    return any('.'.join(parts[i:]) in domains for i in range(len(parts)))


def client_map(table, active):
    """Use live host routes only; never infer identity from broad subnets."""
    if not isinstance(table, list):
        raise ValueError('Unsupported clientsTable format')
    names = {}
    for item in table:
        if not isinstance(item, dict):
            continue
        user = item.get('userData') or {}
        key = item.get('clientId')
        name = user.get('clientName') if isinstance(user, dict) else None
        if isinstance(key, str) and isinstance(name, str):
            names.setdefault(key, set()).add(name)
    owners = {}
    for line in active.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            continue
        key, routes = parts
        for route in routes.replace(',', ' ').split():
            try:
                net = ipaddress.ip_network(route, strict=False)
            except ValueError:
                continue
            if net.prefixlen == net.max_prefixlen:
                owners.setdefault(str(net.network_address), set()).add(key)
    result = {}
    for address, keys in owners.items():
        if len(keys) == 1:
            labels = names.get(next(iter(keys)), set())
            if len(labels) == 1:
                result[address] = clean(next(iter(labels)))
    return result


def command(args):
    return subprocess.check_output(args, text=True, encoding='utf-8', timeout=15, stderr=subprocess.DEVNULL)


def load_clients(c):
    table = command(['docker','exec',c.container,'cat',c.table])
    active = command(['docker','exec',c.container,'awg','show',c.interface,'allowed-ips'])
    return client_map(json.loads(table), active)


class ClientRegistry:
    """Refresh independently of capture traffic; publish complete snapshots."""
    def __init__(self, config, loader=load_clients):
        self.config, self.loader = config, loader
        self.lock = threading.Lock()
        self.clients = {}
        self.available = False

    def refresh(self):
        try:
            clients = self.loader(self.config)
            available = True
        except (OSError, ValueError, subprocess.SubprocessError):
            clients, available = {}, False
            LOG.warning('client_lookup_failed')
        with self.lock:
            self.clients, self.available = clients, available
        if available:
            LOG.info('client_registry_refreshed count=%d', len(clients))

    def name(self, address):
        with self.lock:
            if not self.available:
                return 'список профилей временно недоступен'
            return self.clients.get(address, 'нет сопоставления в конфигурации AWG')

    def worker(self, stop):
        while not stop.is_set():
            started = time.monotonic()
            self.refresh()
            if stop.wait(max(0, self.config.refresh - (time.monotonic() - started))):
                break


def clean(value):
    return ''.join(ch for ch in str(value) if ch.isprintable())[:120]


@dataclass(frozen=True)
class Event:
    source: str
    destination: str
    domain: str
    protocol: str
    port: int


def parse_event(line, networks, domains):
    fields = line.rstrip('\r\n').split('\t')
    if len(fields) != 7:
        return None
    src4, src6, dst4, dst6, tcp, udp, sni = fields
    try:
        source = ipaddress.ip_address(src4 or src6)
        destination = ipaddress.ip_address(dst4 or dst6)
        port = int(tcp or udp)
    except ValueError:
        return None
    domain = domain_name(sni)
    if not 1 <= port <= 65535 or not domain or not matches(domain, domains):
        return None
    if not any(source in net for net in networks):
        return None
    return Event(str(source), str(destination), domain, 'TCP' if tcp else 'UDP', port)


class Gate:
    def __init__(self, cooldown, limit, capacity=10000):
        self.cooldown, self.limit, self.capacity = cooldown, limit, capacity
        self.seen = OrderedDict()
        self.window, self.count = 0, 0

    def accept(self, event, now):
        while self.seen and now - next(iter(self.seen.values())) >= self.cooldown:
            self.seen.popitem(last=False)
        if event in self.seen:
            return False
        if now - self.window >= 60:
            self.window, self.count = now, 0
        if self.count >= self.limit:
            return False
        self.count += 1
        self.seen[event] = now
        if len(self.seen) > self.capacity:
            self.seen.popitem(last=False)
        return True


def message(c, event, name=None):
    lines = ['⚠️ Amnezia Monitor — Routing', '', '🖥️ Сервер: ' + clean(c.server)]
    if c.profiles:
        lines.append('👤 VPN-профиль: ' + (name or 'не определён'))
    if c.source_ip:
        lines.append('🔌 VPN IP: ' + event.source)
    lines += ['🌐 Ресурс: ' + event.domain, '🎯 IP назначения: ' + event.destination,
              f'📡 Протокол: {event.protocol}/{event.port}', '🔎 Событие: видимый TLS SNI',
              '🕒 Время UTC: ' + datetime.now(timezone.utc).isoformat(timespec='seconds')]
    return '\n'.join(lines)


def send_one(token, chat, text):
    """Return (success, retry delay). Never log exception URLs or response bodies."""
    data = json.dumps({'chat_id':chat,'text':text,'protect_content':False}).encode()
    req = request.Request('https://api.telegram.org/bot' + token + '/sendMessage', data=data,
                          headers={'Content-Type':'application/json'})
    try:
        with request.urlopen(req, timeout=10) as response:
            return bool(json.load(response).get('ok')), 0
    except error.HTTPError as exc:
        if exc.code == 429:
            try:
                delay = int(json.loads(exc.read(65536)).get('parameters', {}).get('retry_after', 5))
                return False, max(1, min(delay, 300))
            except (ValueError, TypeError):
                pass
        return False, 5 if exc.code >= 500 else 0
    except (OSError, ValueError):
        return False, 5


def telegram_worker(c, pending, stop):
    while not stop.is_set():
        try:
            text = pending.get(timeout=1)
        except queue.Empty:
            continue
        for chat in c.recipients:
            if stop.is_set():
                break
            ok, delay = send_one(c.token, chat, text)
            if not ok and delay and not stop.wait(delay):
                ok, _ = send_one(c.token, chat, text)
            if not ok:
                LOG.warning('telegram_delivery_failed')
            stop.wait(1.1)
        pending.task_done()


def capture_command(c, pid):
    bpf = '(' + ' or '.join('src net ' + str(n) for n in c.networks) + ') and (tcp port 443 or udp port 443)'
    args = ['nsenter','-t',str(pid),'-n','tshark','-i',c.interface,'-n','-l','-q',
            '-a',f'duration:{c.rotation}', '-f',bpf,'-Y','tls.handshake.extensions_server_name',
            '-T','fields','-E','separator=/t','-E','occurrence=f']
    for field in ('ip.src','ipv6.src','ip.dst','ipv6.dst','tcp.dstport','udp.dstport','tls.handshake.extensions_server_name'):
        args += ['-e',field]
    return args


def cleanup_logs(directory, retention, now=None):
    cutoff = (time.time() if now is None else now) - retention * 86400
    for path in Path(directory).glob('events.log*'):
        if re.fullmatch(r'events\.log(?:\.\d+)?', path.name) and path.is_file() and path.stat().st_mtime < cutoff:
            path.unlink()


def run(c):
    os.umask(0o077)
    domains = load_domains(c.domains)
    stop = threading.Event()
    child = None
    def shutdown(*_):
        stop.set()
        if child and child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    pending = queue.Queue(maxsize=100)
    if c.token:
        threading.Thread(target=telegram_worker,args=(c,pending,stop),daemon=True).start()
    events = logging.getLogger('events')
    events.propagate = False
    if c.event_log:
        folder = Path('/var/log/amnezia-monitor')
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        cleanup_logs(folder, c.retention_days)
        events.addHandler(RotatingFileHandler(folder/'events.log',maxBytes=c.log_bytes,backupCount=c.log_backups,encoding='utf-8',delay=True))
        events.setLevel(logging.INFO)
    gate = Gate(c.cooldown, c.per_minute)
    registry = ClientRegistry(c)
    if c.profiles:
        registry.refresh()  # First snapshot before the first captured event.
        def refresh_loop():
            if not stop.wait(c.refresh):
                registry.worker(stop)
        threading.Thread(target=refresh_loop, daemon=True).start()
    while not stop.is_set():
        try:
            domains = load_domains(c.domains)
            if c.event_log:
                for handler in events.handlers:
                    handler.close()
                cleanup_logs('/var/log/amnezia-monitor', c.retention_days)
            pid = int(command(['docker','inspect','-f','{{.State.Pid}}',c.container]).strip())
            if pid <= 0:
                raise ValueError('Container not running')
            child = subprocess.Popen(capture_command(c,pid),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                     text=True,encoding='utf-8',errors='replace',start_new_session=True)
            LOG.info('capture_started')
            for line in child.stdout:
                if stop.is_set():
                    break
                event = parse_event(line, c.networks, domains)
                now = time.monotonic()
                if not event or not gate.accept(event, now):
                    continue
                text = message(c,event,registry.name(event.source) if c.profiles else None)
                if c.event_log:
                    events.info(text)
                if c.token:
                    try:
                        pending.put_nowait(text)
                    except queue.Full:
                        LOG.warning('telegram_queue_full_event_dropped')
                LOG.info('routing_event_matched')
            code = child.wait(timeout=10)
            if code and not stop.is_set():
                LOG.warning('capture_failed')
                stop.wait(10)
        except (OSError, ValueError, subprocess.SubprocessError):
            LOG.warning('capture_or_config_unavailable')
            stop.wait(10)
        finally:
            if child:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                if child.stdout:
                    child.stdout.close()
                child = None
    LOG.info('monitor_stopped')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',default='/etc/amnezia-monitor/config.env')
    parser.add_argument('--check',action='store_true',help='Validate config and domains without network access')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO,format='%(levelname)s %(message)s')
    try:
        c = Config.load(args.config)
        load_domains(c.domains)
    except (OSError, ValueError):
        LOG.error('configuration_invalid; check local settings')
        return 2
    if args.check:
        print('Configuration OK (no network calls)')
        return 0
    run(c)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
