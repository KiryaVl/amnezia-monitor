import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock
import monitor as m
import setup_monitor as s


class Registry(unittest.TestCase):
    def test_idle_periodic_refresh(self):
        loader = Mock(side_effect=[{'192.0.2.1':'First'},{'192.0.2.2':'New'}])
        registry = m.ClientRegistry(m.Config(), loader)
        stop = Mock()
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, True]
        with patch('monitor.time.monotonic',return_value=100):
            registry.worker(stop)
        self.assertEqual(loader.call_count,2)
        self.assertEqual(stop.wait.call_args_list[0].args,(300,))
        self.assertEqual(registry.name('192.0.2.2'),'New')
        self.assertNotEqual(registry.name('192.0.2.1'),'First')

    def test_failure_drops_stale_identity_and_recovers(self):
        loader = Mock(side_effect=[{'192.0.2.1':'Old'},OSError(),{'192.0.2.1':'New'}])
        registry = m.ClientRegistry(m.Config(),loader)
        registry.refresh()
        self.assertEqual(registry.name('192.0.2.1'),'Old')
        registry.refresh()
        self.assertIn('недоступен',registry.name('192.0.2.1'))
        registry.refresh()
        self.assertEqual(registry.name('192.0.2.1'),'New')

    def test_missing_mapping_has_reason(self):
        registry = m.ClientRegistry(m.Config(),lambda _: {})
        registry.refresh()
        self.assertIn('нет сопоставления',registry.name('192.0.2.1'))


class Setup(unittest.TestCase):
    def test_default_domains_are_original_327(self):
        domains = m.load_domains(s.SOURCE/'domains.default.txt')
        lines = (s.SOURCE/'domains.default.txt').read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(domains),327)
        self.assertEqual(len(lines),327)
        self.assertTrue({'max.ru','oneme.ru','vkvideo.ru','rutube.ru','nspk.ru',
                         'cbrpay.ru','calls.okcdn.ru','rosavtodor.gov.ru'} <= domains)

    def test_new_install_defaults_to_bundled_list(self):
        with patch('setup_monitor.input',return_value=''):
            self.assertEqual(s.choose_domains(''),(s.SOURCE/'domains.default.txt').read_text(encoding='utf-8'))

    def test_update_preserves_custom_list(self):
        with patch('setup_monitor.input',return_value='') as prompt:
            self.assertEqual(s.choose_domains('private.example\n'),'private.example\n')
            self.assertEqual(prompt.call_count,1)

    def test_explicit_reset_to_defaults(self):
        with patch('setup_monitor.yes',side_effect=[True,True]):
            self.assertEqual(s.choose_domains('custom.example\n'),(s.SOURCE/'domains.default.txt').read_text(encoding='utf-8'))

    def test_custom_domains_still_supported(self):
        with patch('setup_monitor.yes',return_value=False),patch('setup_monitor.ask',return_value='example.com,example.org'):
            self.assertEqual(s.choose_domains(''),'example.com\nexample.org\n')

    def test_install_then_update_end_to_end_with_fake_system(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            etc, app = root/'etc', root/'app'
            values = m.read_env(s.SOURCE/'config.env.example')
            values.update(VPN_CIDRS='192.0.2.0/24',CONTAINER='amnezia-awg2',INTERFACE='awg0',
                          INCLUDE_PROFILE='1',INCLUDE_SOURCE_IP='1',TELEGRAM_TOKEN='',TELEGRAM_CHAT_IDS='')
            with (patch.object(s,'ETC',etc),patch.object(s,'APP',app),
                  patch.object(s,'UNIT',root/'unit'),patch.object(s,'LIMITS',root/'limits'),
                  patch.object(s,'LAUNCHER',root/'launcher'),patch.object(s,'BACKUPS',root/'backups'),
                  patch('setup_monitor.os.geteuid',return_value=0,create=True),patch('setup_monitor.os.umask'),
                  patch('sys.argv',['setup_monitor.py']),patch('setup_monitor.wizard',return_value=(values,'example.com\n')) as wizard,
                  patch('setup_monitor.command',return_value='123'),patch('setup_monitor.load_clients',return_value={'192.0.2.2':'Test'}),
                  patch('setup_monitor.subprocess.run',return_value=subprocess.CompletedProcess([],0)),
                  patch('setup_monitor.yes',return_value=False),patch('sys.stdout',new_callable=io.StringIO)):
                self.assertEqual(s.main(),0)
                first = (etc/'config.env').read_bytes()
                self.assertTrue((app/'monitor.py').exists())
                self.assertTrue((root/'launcher').exists())
                self.assertEqual(s.main(),0)
                self.assertEqual((etc/'config.env').read_bytes(),first)
                self.assertEqual(wizard.call_count,1)
                self.assertEqual(len(list((root/'backups').iterdir())),2)

    def test_discovery_v4_v6(self):
        data = [{'addr_info':[{'family':'inet','scope':'global','local':'192.0.2.1','prefixlen':24},
                              {'family':'inet6','scope':'global','local':'2001:db8::1','prefixlen':64},
                              {'family':'inet6','scope':'link','local':'fe80::1','prefixlen':64}]}]
        with patch('setup_monitor.command',side_effect=['amnezia-awg2\n','awg0\n',json.dumps(data)]):
            self.assertEqual(s.discover(),('amnezia-awg2','awg0','192.0.2.0/24,2001:db8::/64'))

    def test_multiple_containers_not_guessed(self):
        with patch('setup_monitor.command',return_value='amnezia-awg\namnezia-awg2'):
            self.assertEqual(s.discover(),('','',''))

    def test_secret_prompt_never_displays_existing_token(self):
        with patch('setup_monitor.getpass.getpass',return_value='') as prompt:
            self.assertEqual(s.ask('Token','synthetic-secret',True),'synthetic-secret')
            self.assertNotIn('synthetic-secret',prompt.call_args.args[0])

    def test_reject_newline_injection(self):
        with self.assertRaises(ValueError):
            s.serialize({'SERVER_NAME':'test\nEVENT_LOG=1'})

    def test_invalid_input_never_written(self):
        with self.assertRaises(ValueError):
            s.validate({'VPN_CIDRS':'invalid'},'example.com')

    def test_atomic_write(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'settings'
            s.atomic_write(p,b'old')
            s.atomic_write(p,b'new')
            self.assertEqual(p.read_bytes(),b'new')
            self.assertEqual(len(list(Path(d).iterdir())),1)
            if os.name == 'posix':
                self.assertEqual(p.stat().st_mode & 0o777,0o600)

    def test_deploy_rollback_preserves_settings(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            old = root/'settings'
            old.write_bytes(b'old-secret')
            new = root/'new-code'
            def run(args,**kwargs):
                if args[1] == 'enable':
                    raise subprocess.CalledProcessError(1,args)
                return subprocess.CompletedProcess(args,0)
            with patch.object(s,'BACKUPS',root),patch.object(s,'UNIT',old),patch('setup_monitor.subprocess.run',side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    s.deploy({old:(b'new-secret',0o600),new:(b'new-code',0o644)})
            self.assertEqual(old.read_bytes(),b'old-secret')
            self.assertFalse(new.exists())
            backup = next(p for p in root.iterdir() if p.is_dir())
            self.assertEqual((backup/'0').read_bytes(),b'old-secret')

    def test_wizard_preserves_domains_and_secret(self):
        values = {'CONTAINER':'amnezia-awg2','INTERFACE':'awg0','VPN_CIDRS':'192.0.2.0/24',
                  'TELEGRAM_TOKEN':'synthetic-secret','TELEGRAM_CHAT_IDS':'-123',
                  'INCLUDE_PROFILE':'1','INCLUDE_SOURCE_IP':'1'}
        with (patch('setup_monitor.discover',return_value=('amnezia-awg2','awg0','192.0.2.0/24')),
              patch('setup_monitor.input',return_value=''),patch('setup_monitor.getpass.getpass',return_value='')):
            result, domains = s.wizard(values,'example.com\n')
        self.assertEqual(result['TELEGRAM_TOKEN'],'synthetic-secret')
        self.assertEqual(result['CLIENT_REFRESH_SECONDS'],'300')
        self.assertEqual(domains,'example.com\n')
