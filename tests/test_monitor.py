import io
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import monitor as m


class Domains(unittest.TestCase):
    def test_boundary(self):
        self.assertTrue(m.matches('a.example.com', {'example.com'}))
        self.assertFalse(m.matches('notexample.com', {'example.com'}))
        self.assertFalse(m.matches('example.com.attacker.test', {'example.com'}))

    def test_normalization(self):
        self.assertEqual(m.domain_name('WWW.Example.COM.'), 'www.example.com')
        self.assertTrue(m.domain_name('пример.рф').startswith('xn--'))
        for value in ('a\nb.com','https://example.com','*.com','-bad.test','a..b'):
            self.assertEqual(m.domain_name(value), '')

    def test_list(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'domains'
            p.write_text('# heading\nexample.com # comment\n', encoding='utf-8')
            self.assertEqual(m.load_domains(p), {'example.com'})
            p.write_text('# empty', encoding='utf-8')
            with self.assertRaises(ValueError):
                m.load_domains(p)


class Profiles(unittest.TestCase):
    def setUp(self):
        self.table = [{'clientId':'synthetic-peer-a','userData':{'clientName':'Test router'},'allowed_ips':None}]

    def test_missing_allowed_ips_uses_live_routes(self):
        result = m.client_map(self.table, 'synthetic-peer-a\t192.0.2.2/32,2001:db8::2/128')
        self.assertEqual(result, {'192.0.2.2':'Test router','2001:db8::2':'Test router'})

    def test_broad_routes_not_identity(self):
        self.assertEqual(m.client_map(self.table,'synthetic-peer-a 0.0.0.0/0,192.0.2.0/24'), {})

    def test_ambiguous_ip(self):
        self.assertEqual(m.client_map(self.table, 'synthetic-peer-a 192.0.2.2/32\nsynthetic-peer-b 192.0.2.2/32'), {})

    def test_conflicting_names(self):
        self.table.append({'clientId':'synthetic-peer-a','userData':{'clientName':'Another'}})
        self.assertEqual(m.client_map(self.table,'synthetic-peer-a 192.0.2.2/32'), {})

    def test_unknown_peer_and_malformed(self):
        self.assertEqual(m.client_map(self.table, 'synthetic-peer-b 192.0.2.2/32\ninvalid\nsynthetic-peer-a (none)'), {})
        with self.assertRaises(ValueError):
            m.client_map({}, '')

    def test_no_private_keys_requested(self):
        with patch('monitor.command',side_effect=[json.dumps(self.table),'synthetic-peer-a 192.0.2.2/32']) as call:
            self.assertEqual(len(m.load_clients(m.Config())),1)
            self.assertEqual(call.call_args_list[1].args[0][-1], 'allowed-ips')
            self.assertNotIn('dump',str(call.call_args_list))


class Events(unittest.TestCase):
    def setUp(self):
        self.nets = (ipaddress.ip_network('192.0.2.0/24'),ipaddress.ip_network('2001:db8::/64'))

    def parse(self, line):
        return m.parse_event(line, self.nets, {'example.com'})

    def test_tcp_ipv4(self):
        e = self.parse('192.0.2.2\t\t198.51.100.1\t\t443\t\twww.example.com\n')
        self.assertEqual(e.protocol, 'TCP')
        self.assertEqual(e.destination,'198.51.100.1')

    def test_udp_ipv6(self):
        e = self.parse('\t2001:db8::2\t\t2001:db8:1::1\t\t443\texample.com')
        self.assertEqual(e.protocol,'UDP')

    def test_reject_bad_and_out_of_scope(self):
        for line in ('bad','198.51.100.2\t\t198.51.100.1\t\t443\t\texample.com',
                     '192.0.2.2\t\t198.51.100.1\t\t0\t\texample.com',
                     '192.0.2.2\t\t198.51.100.1\t\t443\t\tother.test'):
            self.assertIsNone(self.parse(line))

    def test_privacy_defaults(self):
        e = m.Event('192.0.2.2','198.51.100.1','example.com','TCP',443)
        text = m.message(m.Config(),e,'Synthetic name')
        self.assertNotIn(e.source,text)
        self.assertNotIn('Synthetic name',text)
        self.assertIn(e.destination,text)
        self.assertIn('не определён',m.message(m.Config(profiles=True),e))

    def test_capture_rotation_no_disk_output(self):
        cmd = m.capture_command(m.Config(networks=self.nets),123)
        self.assertIn('duration:300',cmd)
        self.assertNotIn('-w',cmd)
        self.assertIn('ipv6.src',cmd)


class Limits(unittest.TestCase):
    def test_cooldown_per_source_and_destination(self):
        a = m.Event('192.0.2.1','198.51.100.1','example.com','TCP',443)
        b = m.Event('192.0.2.2','198.51.100.1','example.com','TCP',443)
        c = m.Event('192.0.2.1','198.51.100.2','example.com','TCP',443)
        gate = m.Gate(60,20)
        self.assertTrue(gate.accept(a,100))
        self.assertFalse(gate.accept(a,101))
        self.assertTrue(gate.accept(b,101))
        self.assertTrue(gate.accept(c,101))
        self.assertTrue(gate.accept(a,160))

    def test_global_rate_and_bound(self):
        gate = m.Gate(600,2,capacity=2)
        self.assertTrue(gate.accept('a',100))
        self.assertTrue(gate.accept('b',100))
        self.assertFalse(gate.accept('c',101))
        self.assertTrue(gate.accept('c',160))
        self.assertEqual(len(gate.seen),2)

    def test_retention_restricted_names(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('events.log','events.log.1','events.log.keep','other.log'):
                p = Path(d)/name
                p.write_text('synthetic')
                m.os.utime(p,(1,1))
            m.cleanup_logs(d,7,now=1000000)
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()),['events.log.keep','other.log'])

    def test_file_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            handler = m.RotatingFileHandler(Path(d)/'events.log',maxBytes=100,backupCount=2)
            try:
                for _ in range(20):
                    handler.emit(m.logging.LogRecord('x',20,'',0,'x'*80,(),None))
            finally:
                handler.close()
            self.assertLessEqual(len(list(Path(d).iterdir())),3)


class Telegram(unittest.TestCase):
    def test_success_and_plain_text(self):
        with patch('monitor.request.urlopen',return_value=io.BytesIO(b'{"ok":true}')) as call:
            self.assertEqual(m.send_one('synthetic','test','hello'),(True,0))
            body = json.loads(call.call_args.args[0].data)
            self.assertNotIn('parse_mode',body)
            self.assertIs(body['protect_content'], False)
            self.assertEqual(body['text'], 'hello')

    def test_429_bounded_retry(self):
        exc = HTTPError('https://example.invalid',429,'rate limited',{},io.BytesIO(b'{"parameters":{"retry_after":9999}}'))
        with patch('monitor.request.urlopen',side_effect=exc):
            self.assertEqual(m.send_one('synthetic','test','hello'),(False,300))

    def test_403_no_retry(self):
        exc = HTTPError('https://example.invalid',403,'forbidden',{},io.BytesIO(b'{}'))
        with patch('monitor.request.urlopen',side_effect=exc):
            self.assertEqual(m.send_one('synthetic','test','hello'),(False,0))

    def test_network_failure(self):
        with patch('monitor.request.urlopen',side_effect=URLError('synthetic')):
            self.assertEqual(m.send_one('synthetic','test','hello'),(False,5))

    def test_multiple_recipients_independent(self):
        stop = m.threading.Event()
        pending = m.queue.Queue()
        pending.put('synthetic event')
        calls = []
        def fake(token,chat,text):
            calls.append(chat)
            if len(calls) == 2:
                stop.set()
            return (False,0) if len(calls) == 1 else (True,0)
        with patch('monitor.send_one',side_effect=fake), patch.object(stop,'wait',side_effect=lambda _: stop.is_set()):
            m.telegram_worker(m.Config(recipients=('first','second')),pending,stop)
        self.assertEqual(calls,['first','second'])


class Configuration(unittest.TestCase):
    def load(self, extra=''):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'config'
            p.write_text('VPN_CIDRS=192.0.2.0/24\n' + extra,encoding='utf-8')
            return m.Config.load(p)

    def test_safe_defaults(self):
        c = self.load()
        self.assertFalse(c.profiles or c.source_ip or c.event_log)

    def test_invalid_values(self):
        for value in ('EVENT_LOG=yes','CAPTURE_SECONDS=0','TELEGRAM_TOKEN=invalid',
                      'TELEGRAM_CHAT_IDS=bad','VPN_CIDRS=','CONTAINER=--bad'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.load(value)

    def test_no_shell_expansion(self):
        self.assertEqual(self.load('SERVER_NAME=$(id)').server,'$(id)')


if __name__ == '__main__':
    unittest.main()
