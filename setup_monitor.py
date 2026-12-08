#!/usr/bin/env python3
"""Interactive installer. Credentials stay in root-only files, never argv."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
from datetime import datetime, timezone
from monitor import Config, command, read_env, load_domains, load_clients, domain_name, send_one

SOURCE = Path(__file__).resolve().parent
ETC = Path('/etc/amnezia-monitor')
APP = Path('/opt/amnezia-monitor')
UNIT = Path('/etc/systemd/system/amnezia-monitor.service')
LIMITS = Path('/etc/systemd/system/amnezia-monitor.service.d/limits.conf')
LAUNCHER = Path('/usr/local/bin/amnezia-monitor-update')
BACKUPS = Path('/var/backups/amnezia-monitor')


def ask(label, default='', secret=False):
    hint = ' [Enter — сохранить]' if secret and default else (f' [{default}]' if default else '')
    value = (getpass.getpass if secret else input)(label + hint + ': ').strip()
    return value or default


def yes(label, default=True):
    while True:
        answer = input(label + (' [Д/н]: ' if default else ' [д/Н]: ')).strip().lower()
        if not answer:
            return default
        if answer in ('д','да','y','yes'):
            return True
        if answer in ('н','нет','n','no'):
            return False
        print('Введите да или нет.')


def discover(container='', interface=''):
    if not container:
        candidates = command(['docker','ps','--format','{{.Names}}']).splitlines()
        candidates = [x for x in candidates if 'awg' in x.lower()]
        if len(candidates) == 1:
            container = candidates[0]
    networks = []
    if container:
        interfaces = command(['docker','exec',container,'awg','show','interfaces']).split()
        if not interface and len(interfaces) == 1:
            interface = interfaces[0]
        if interface:
            raw = command(['docker','exec',container,'ip','-j','addr','show','dev',interface])
            for entry in json.loads(raw):
                for addr in entry.get('addr_info', []):
                    if addr.get('scope') == 'global' and addr.get('family') in ('inet','inet6'):
                        networks.append(str(ipaddress.ip_network(f"{addr['local']}/{addr['prefixlen']}",strict=False)))
    return container, interface, ','.join(dict.fromkeys(networks))


def serialize(values):
    for key, value in values.items():
        if any(ch in value for ch in ('\n','\r','\x00')):
            raise ValueError('Недопустимое значение ' + key)
    return ''.join(f'{key}={value}\n' for key, value in values.items())


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.chmod(temporary, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def validate(values, domains):
    with tempfile.TemporaryDirectory() as directory:
        p = Path(directory)/'settings'
        p.write_text(serialize(values), encoding='utf-8')
        c = Config.load(p)
        d = Path(directory)/'watchlist'
        d.write_text(domains, encoding='utf-8')
        load_domains(d)
        return c


def wizard(values, domains):
    try:
        container, interface, networks = discover(values.get('CONTAINER',''), values.get('INTERFACE',''))
    except (OSError, ValueError, subprocess.SubprocessError):
        container, interface, networks = '', '', ''
    values['SERVER_NAME'] = ask('Метка сервера', values.get('SERVER_NAME','VPN-server'))
    values['CONTAINER'] = ask('Контейнер AmneziaWG', container or values.get('CONTAINER') or 'amnezia-awg2')
    try:
        _, found_interface, found_networks = discover(values['CONTAINER'])
        interface, networks = found_interface or interface, found_networks or networks
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    values['INTERFACE'] = ask('VPN-интерфейс', interface or values.get('INTERFACE') or 'awg0')
    try:
        _, _, networks = discover(values['CONTAINER'], values['INTERFACE'])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    values['VPN_CIDRS'] = ask('VPN-подсети через запятую', values.get('VPN_CIDRS') or networks)
    values['CLIENTS_TABLE'] = ask('Путь clientsTable внутри контейнера',values.get('CLIENTS_TABLE','/opt/amnezia/awg/clientsTable'))
    if yes('Отправлять уведомления в Telegram?', True):
        while True:
            values['TELEGRAM_TOKEN'] = ask('Токен Telegram-бота (ввод скрыт)',values.get('TELEGRAM_TOKEN',''),True)
            if values['TELEGRAM_TOKEN']:
                break
            print('Нужен токен от BotFather.')
        values['TELEGRAM_CHAT_IDS'] = ask('Chat ID через запятую',values.get('TELEGRAM_CHAT_IDS',''))
    else:
        values['TELEGRAM_TOKEN'] = values['TELEGRAM_CHAT_IDS'] = ''
    print('Имена профилей и VPN-IP включайте только в рамках согласованного мониторинга.')
    values['INCLUDE_PROFILE'] = '1' if yes('Показывать имя VPN-профиля?',values.get('INCLUDE_PROFILE','1') == '1') else '0'
    values['INCLUDE_SOURCE_IP'] = '1' if yes('Показывать VPN-IP?',values.get('INCLUDE_SOURCE_IP','1') == '1') else '0'
    values['EVENT_LOG'] = '1' if yes('Сохранять события на диске?',values.get('EVENT_LOG','0') == '1') else '0'
    values['CLIENT_REFRESH_SECONDS'] = '300'
    domains = choose_domains(domains)
    return values, domains


def choose_domains(domains):
    if domains and not yes('Заменить текущий список доменов?', False):
        return domains
    if yes('Использовать стандартный список проекта (327 доменов)?', True):
        path = SOURCE/'domains.default.txt'
        load_domains(path)
        return path.read_text(encoding='utf-8')
    else:
        entered = ask('Домены через запятую ИЛИ абсолютный путь к локальному списку')
        if entered.startswith('/'):
            domains = Path(entered).read_text(encoding='utf-8-sig')
        else:
            names = [domain_name(x) for x in entered.split(',')]
            if not all(names):
                raise ValueError('Некорректный список доменов')
            domains = '\n'.join(names) + '\n'
    return domains


def deployment_files(values, domains):
    return {
        APP/'monitor.py': ((SOURCE/'monitor.py').read_bytes(),0o644),
        APP/'check_clients.py': ((SOURCE/'check_clients.py').read_bytes(),0o644),
        APP/'VERSION': (b'1.1.2\n',0o644),
        ETC/'config.env': (serialize(values).encode(),0o600),
        ETC/'domains.txt': (domains.encode(),0o600),
        UNIT: ((SOURCE/'systemd/amnezia-monitor.service').read_bytes(),0o644),
        LAUNCHER: ((SOURCE/'bootstrap.sh').read_bytes(),0o755),
        **({LIMITS: ((SOURCE/'systemd/limits.conf').read_bytes(),0o644)} if not LIMITS.exists() else {}),
    }


def deploy(files):
    backup = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-'),dir=BACKUPS))
    originals = {}
    for i, path in enumerate(files):
        if path.is_symlink():
            raise ValueError('Установка через символьные ссылки не поддерживается')
        originals[path] = (path.read_bytes(),path.stat().st_mode & 0o777) if path.exists() else None
        if originals[path]:
            atomic_write(backup/str(i), originals[path][0])
    atomic_write(backup/'manifest.json',json.dumps([{'path':str(p),'mode':originals[p][1] if originals[p] else None} for p in files]).encode())
    active = subprocess.run(['systemctl','is-active','--quiet','amnezia-monitor']).returncode == 0
    enabled = subprocess.run(['systemctl','is-enabled','--quiet','amnezia-monitor'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0
    if UNIT.exists():
        subprocess.run(['systemctl','stop','amnezia-monitor'],check=True)
    try:
        for path, (data, mode) in files.items():
            atomic_write(path,data,mode)
        subprocess.run(['systemctl','daemon-reload'],check=True)
        subprocess.run(['systemctl','enable','--now','amnezia-monitor'],check=True)
        subprocess.run(['systemctl','is-active','--quiet','amnezia-monitor'],check=True)
    except BaseException:
        subprocess.run(['systemctl','stop','amnezia-monitor'],check=False)
        if not enabled:
            subprocess.run(['systemctl','disable','amnezia-monitor'],check=False)
        for path, original in originals.items():
            if original:
                atomic_write(path,*original)
            else:
                path.unlink(missing_ok=True)
        subprocess.run(['systemctl','daemon-reload'],check=False)
        if active:
            subprocess.run(['systemctl','start','amnezia-monitor'],check=False)
        print('Изменения отменены. Закрытая резервная копия:',backup)
        raise
    print('Установка/обновление завершены. Служба включена. Резервная копия:',backup)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configure',action='store_true',help='Повторно открыть мастер настроек')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Запустите установщик через sudo.')
    os.umask(0o077)
    config = ETC/'config.env'
    existing = config.exists()
    values = read_env(config) if existing else read_env(SOURCE/'config.env.example')
    legacy = APP.exists() and not existing
    if legacy:
        print('Найдена старая установка. Мастер перенесёт настройки; прежние файлы сохранятся.')
        old_config = APP/'config.env'
        if old_config.exists():
            try:
                old = read_env(old_config)
                aliases = {'BOT_TOKEN':'TELEGRAM_TOKEN','CHAT_ID':'TELEGRAM_CHAT_IDS',
                           'CHAT_IDS':'TELEGRAM_CHAT_IDS','TELEGRAM_CHAT_ID':'TELEGRAM_CHAT_IDS'}
                for key, value in old.items():
                    key = aliases.get(key,key)
                    if key in values:
                        values[key] = value
            except ValueError:
                print('Старый config.env имеет другой формат. Введите настройки в мастере.')
    if not existing:
        values['CONTAINER'] = values['INTERFACE'] = ''
        values['INCLUDE_PROFILE'] = values['INCLUDE_SOURCE_IP'] = '1'
    old_domains = APP/'domains.txt' if legacy else Path(values.get('DOMAINS_FILE') or ETC/'domains.txt')
    domains = old_domains.read_text(encoding='utf-8-sig') if (existing or legacy) and old_domains.exists() else ''
    if not existing or args.configure or yes('Изменить настройки? Enter сохранит текущие.',False):
        while True:
            try:
                values, domains = wizard(values, domains)
                validate(values,domains)
                break
            except (OSError,ValueError):
                print('Проверьте CIDR, токен, числовые chat ID и список доменов. Ничего не установлено.')
                if not yes('Повторить ввод?'):
                    return 2
    values['DOMAINS_FILE'] = str(ETC/'domains.txt')
    values['CLIENT_REFRESH_SECONDS'] = '300'
    c = validate(values,domains)
    pid = int(command(['docker','inspect','-f','{{.State.Pid}}',c.container]).strip())
    if pid <= 0:
        raise ValueError('Контейнер не запущен')
    command(['docker','exec',c.container,'ip','link','show','dev',c.interface])
    if c.profiles:
        try:
            clients = load_clients(c)
            print('Сопоставленных VPN-адресов:',len(clients))
            if not clients and not yes('Имена пока не найдены. Продолжить с автообновлением каждые 5 минут?',False):
                return 2
        except (OSError,ValueError,subprocess.SubprocessError):
            print('Не удалось прочитать список профилей. Проверьте путь clientsTable и интерфейс.')
            return 2
    if c.token and yes('Отправить тестовое сообщение всем указанным получателям?',True):
        outcomes = [send_one(c.token,chat,'✅ Amnezia Monitor: проверка настройки Telegram.')[0] for chat in c.recipients]
        print('Успешных отправок:',sum(outcomes),'из',len(outcomes))
        if not all(outcomes) and not yes('Есть ошибки доставки. Всё равно продолжить?',False):
            return 2
    for folder in (ETC,BACKUPS):
        folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        folder.chmod(0o700)
    APP.mkdir(parents=True,exist_ok=True,mode=0o755)
    deploy(deployment_files(values,domains))
    print('Для следующего обновления: sudo amnezia-monitor-update')
    print('Журнал: sudo journalctl -u amnezia-monitor -n 40 --no-pager')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt,EOFError):
        raise SystemExit('Установка прервана.')
    except (OSError,ValueError,subprocess.SubprocessError):
        raise SystemExit('Установка не завершена. Проверьте Docker, интерфейс, настройки и журнал systemd. Секреты в вывод не включены.')
