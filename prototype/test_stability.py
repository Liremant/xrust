"""Loopback regression tests. XRUST, XRAY and (for the cluster test) REDIS_SERVER are local binaries."""
import contextlib
import json
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from test_interop import read_exact, socks_connect, wait_port

HOST = '127.0.0.1'
CORE = os.environ.get('XRUST', 'target/debug/xrust')
XRAY = os.environ.get('XRAY', 'xray')


def ports(n):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(n)]
        for s in sockets:
            s.bind((HOST, 0))
        return [s.getsockname()[1] for s in sockets]


def inbound(port, users):
    return dict(tag='public', listen=HOST, port=port, protocol='vless',
                settings=dict(decryption='none', clients=users))


def outbound(port, user, **extra):
    return dict(tag='carrier', protocol='vless', streamSettings={'network': 'raw'}, settings=dict(address=HOST, port=port,
                encryption='none', id=user['id'], **extra))


def socks(port):
    return dict(protocol='socks', listen=HOST, port=port, tag='local')


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            while data := self.request.recv(32768):
                if data == b'!':
                    while True:
                        self.request.sendall(b'x' * 32768)
                self.request.sendall(data)
        except OSError:
            pass


class Runtime(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.server = self.enterContext(socketserver.ThreadingTCPServer((HOST, 0), Origin))
        self.server.daemon_threads = True
        self.origin = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def start(self, name, config, port, binary=CORE, *, log=None, deny_cc=False):
        path = self.root / (name + '.json')
        path.write_text(json.dumps(config))
        command = [binary, 'run', '-c', path]
        if deny_cc:
            command = [sys.executable, __file__, '--deny-cc', *command]
        proc = subprocess.Popen(command, stderr=log, stdout=log)
        self.addCleanup(self.stop, proc)
        wait_port(port, proc)
        return proc

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise

    def echo(self, port, limit=9):
        end = time.monotonic() + limit
        while True:
            try:
                with socks_connect(port, self.origin) as stream:
                    payload = b'echo:' + os.urandom(64001)
                    stream.sendall(payload)
                    self.assertEqual(read_exact(stream, len(payload)), payload)
                    return
            except (OSError, EOFError, AssertionError, RuntimeError):
                if time.monotonic() >= end:
                    raise
                time.sleep(.15)

    def reverse(self, binary):
        public, local, bridge, api = ports(4)
        user = dict(id=str(uuid.uuid4()), email='reverse@test', reverse=dict(tag='portal'))
        config = dict(inbounds=[inbound(public, [user]), socks(local)],
                      outbounds=[dict(protocol='blackhole', tag='drop')],
                      routing=dict(rules=[dict(type='field', inboundTag=['local'], outboundTag='portal')]),
                      api=dict(tag='api', listen=f'{HOST}:{api}', services=['HandlerService']))
        server = self.start('public', config, local)
        client = dict(inbounds=[socks(bridge)], outbounds=[dict(protocol='freedom', tag='direct',
                      settings=dict(firewall=[dict(action='allow', ip=[HOST+'/32'], port=str(self.origin)), dict(action='block')])),
                      outbound(public, user, reverse=dict(tag='home'))],
                      routing=dict(rules=[dict(type='field', inboundTag=['home'], outboundTag='direct')]))
        home = self.start('home', client, bridge, binary)
        self.echo(local)
        # A reverse account must not make an ordinary TCP request.
        with socket.create_connection((HOST, public), 2) as raw:
            raw.sendall(b'\0' + uuid.UUID(user['id']).bytes + b'\0\1' + struct.pack('!H', self.origin)
                        + b'\1' + socket.inet_aton(HOST) + b'forbidden')
            with contextlib.suppress(ConnectionResetError):
                self.assertEqual(raw.recv(10), b'')
        def rpc(cmd, *args):
            return subprocess.check_output([CORE, 'api', cmd, f'--server={HOST}:{api}', *args], timeout=6)
        def add(account):
            path = self.root / 'user.json'
            path.write_text(json.dumps(dict(inbounds=[inbound(public, [account])])))
            rpc('adu', path)
        other = dict(user, email='other@test', id=str(uuid.uuid4()))
        add(other)
        rpc('rmu', '-tag=public', other['email'])
        self.echo(local, 1)
        rpc('rmu', '-tag=public', user['email'])
        with self.assertRaises((OSError, EOFError, AssertionError, RuntimeError)):
            self.echo(local, .4)
        add(dict(user, reverse=dict(tag='isolated')))
        time.sleep(2.4)
        with self.assertRaises((OSError, EOFError, AssertionError, RuntimeError)):
            self.echo(local, .3)
        rpc('rmu', '-tag=public', user['email'])
        add(user)
        self.echo(local)
        config['inbounds'][0]['settings']['clients'] = []
        (self.root / 'public.json').write_text(json.dumps(config))
        server.send_signal(signal.SIGHUP)
        time.sleep(.5)
        self.echo(local)
        self.stop(home)
        self.stop(server)
        self.assertEqual(server.returncode, 0)

    def test_check_diagnostics(self):
        def check(data, *flags):
            return subprocess.run([CORE, 'check', *flags, '-c', 'stdin:'], input=data, text=True,
                                  capture_output=True, timeout=6)
        profile = dict(inbounds=[inbound(43432, [dict(id=str(uuid.uuid4()))])],
                       outbounds=[dict(protocol='freedom')], stats={})
        valid = check(json.dumps(profile), '--strict', '--json')
        self.assertEqual((valid.returncode, json.loads(valid.stdout)), (0, {'ok': True, 'diagnostics': []}))
        profile['inbounds'][0]['settings']['clients'][0].update(typo='private-value', testseed=[1, 2])
        profile['dns'] = dict(servers=[dict(address=HOST, unknownOpt='private-value')])
        doc = json.dumps(profile, indent=2).replace('"typo"', '/* note */ "typo"')
        self.assertEqual(check(doc).returncode, 0)
        strict = check(doc, '--strict', '--json')
        self.assertEqual(strict.returncode, 23)
        self.assertNotIn('private-value', strict.stdout + strict.stderr)
        result = json.loads(strict.stdout)
        self.assertFalse(result['ok'])
        diagnostics = {d['path']:d for d in result['diagnostics']}
        prefix = '$.inbounds[0].settings.clients[0].'
        self.assertEqual(diagnostics[prefix+'testseed']['kind'], 'ignored')
        self.assertEqual(diagnostics['$.dns.servers[0].unknownOpt']['kind'], 'unknown')
        d = diagnostics[prefix+'typo']
        self.assertEqual(doc.splitlines()[d['line']-1][d['column']-1:][:6], '"typo"')
        for outbound_config, path in [
            (dict(protocol='blackhole', settings=dict(response=dict(type='none', typo='private-value'))),
             'settings.response.typo'),
            (dict(protocol='vless', settings=dict(address=HOST, port=80, encryption='none',
                  id=str(uuid.uuid4()), reverse=dict(tag='home', typo='private-value'))), 'settings.reverse.typo'),
            (dict(protocol='dns', settings=dict(userLevel=1)), 'settings.userLevel'),
        ]:
            bad = check(json.dumps(dict(outbounds=[outbound_config])), '--strict', '--json')
            self.assertEqual(bad.returncode, 23)
            self.assertNotIn('private-value', bad.stdout + bad.stderr)
            self.assertEqual(json.loads(bad.stdout)['diagnostics'][0]['path'], '$.outbounds[0].' + path)
        for bad in ['{"foo":', '{"inbounds":[{"protocol":"private-value"}]}']:
            err = check(bad, '--strict', '--json')
            self.assertEqual(err.returncode, 23)
            self.assertEqual(json.loads(err.stdout)['diagnostics'][0]['kind'], 'invalid')
            self.assertNotIn('private-value', err.stdout + err.stderr)

    def test_reverse_native(self):
        self.reverse(CORE)

    def test_reverse_stock(self):
        self.reverse(XRAY)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux TCP_CONGESTION only')
    def test_brutal(self):
        available = Path('/proc/sys/net/ipv4/tcp_available_congestion_control').read_text().split()
        required = os.environ.get('XRUST_REQUIRE_BRUTAL') == '1' or 'brutal' in available
        for protocol in ('smux', 'h2mux'):
            for deny in (False, True):
                with self.subTest(protocol=protocol, denied=deny), contextlib.ExitStack() as stack:
                    public, local = ports(2)
                    user = dict(id=str(uuid.uuid4()))
                    def options(up, down):
                        return {'brutal-opts': dict(enabled=True, up=f'{up}Mbps', down=f'{down}Mbps')}
                    listener = inbound(public, [user])
                    listener['smux'] = options(80, 48)
                    proxy = outbound(public, user)
                    proxy['smux'] = dict(enabled=True, protocol=protocol, **options(64, 32))
                    logs = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(2)]
                    debug = dict(loglevel='debug')
                    direct = dict(protocol='freedom', settings=dict(firewall=[dict(action='allow', ip=[HOST+'/32'],
                                  port=str(self.origin)), dict(action='block')]))
                    server = self.start('server', dict(log=debug, inbounds=[listener], outbounds=[direct]),
                                        public, log=logs[0], deny_cc=deny)
                    stack.callback(self.stop, server)
                    client = self.start('client', dict(log=debug, inbounds=[socks(local)], outbounds=[proxy]),
                                        local, log=logs[1])
                    stack.callback(self.stop, client)
                    if required and not deny:
                        self.echo(local, 1)
                    else:
                        with self.assertRaises((OSError, EOFError, AssertionError, RuntimeError)):
                            self.echo(local, 0)
                    self.stop(client)
                    self.stop(server)
                    for log, rate in zip(logs, (4000000, 6000000)):
                        log.seek(0)
                        output = log.read().decode(errors='replace')
                        if required and not deny:
                            self.assertIn(f'TCP_CONGESTION=brutal rate={rate} B/s gain=20', output)
                        else:
                            self.assertNotIn('TCP_CONGESTION=brutal', output)
                            if log is logs[0]:
                                self.assertIn('setsockopt(TCP_CONGESTION', output)
                                if deny:
                                    self.assertIn('(os error 1)', output)
                    print(protocol, 'EPERM' if deny else ('enabled' if required else 'unavailable'))

    def test_h2mux_reload(self):
        a, b, local = ports(3)
        user = dict(id=str(uuid.uuid4()))
        servers = [self.start(f'server{i}', dict(inbounds=[inbound(p, [user])],
                   outbounds=[dict(protocol='freedom',settings=dict(finalRules=[
                       dict(action='allow',ip=[HOST+'/32'],port=str(self.origin)),dict(action='block')]))]), p)
                   for i, p in enumerate((a, b))]
        proxy = outbound(a, user)
        proxy['smux'] = dict(enabled=True, protocol='h2mux')
        config = dict(inbounds=[socks(local)], outbounds=[proxy])
        client = self.start('client', config, local)
        with socks_connect(local, self.origin) as old:
            old.sendall(b'active')
            self.assertEqual(read_exact(old, 6), b'active')
            proxy['settings']['port'] = b
            (self.root / 'client.json').write_text(json.dumps(config))
            client.send_signal(signal.SIGHUP)
            time.sleep(.5)
            old.sendall(b'drain')
            self.assertEqual(read_exact(old, 5), b'drain')
        self.stop(servers[0])
        self.echo(local, 2)

    @unittest.skipUnless(os.environ.get('REDIS_SERVER'), 'set REDIS_SERVER to a local redis-server')
    def test_global_speed(self):
        redis_port, a, b = ports(3)
        def redis():
            p = subprocess.Popen([os.environ['REDIS_SERVER'], '--bind', HOST, '--port', str(redis_port),
                                  '--save', '', '--appendonly', 'no', '--dir', self.root], stdout=subprocess.DEVNULL)
            self.addCleanup(self.stop, p)
            wait_port(redis_port, p)
            return p
        def count():
            with socket.create_connection((HOST, redis_port), 2) as conn:
                conn.sendall(b'HLEN test:shared@test\r\n')
                return int(conn.makefile('rb').readline()[1:])
        redis_process = redis()
        users = [dict(id=str(uuid.uuid4()), email=name+'@test', speedLimit='8Mbit', speedBurst='16KB')
                 for name in ('shared','independent')]
        def node(name, port):
            policy = dict(speedScope='global', speedRedis=dict(url=f'redis://{HOST}:{redis_port}',
                keyPrefix='test:', nodeId=name, syncIntervalMs=500, ttlSec=2))
            direct = dict(protocol='freedom', settings=dict(firewall=[dict(action='allow', ip=[HOST+'/32'],
                         port=str(self.origin)),dict(action='block')]))
            return self.start(name, dict(inbounds=[inbound(port, users)], outbounds=[direct], policy=policy), port)
        first = node('first', a)
        second = node('second', b)
        def download(port, user):
            s = self.enterContext(socket.create_connection((HOST, port), 5))
            s.sendall(b'\0' + uuid.UUID(user['id']).bytes + b'\0\1' + struct.pack('!H', self.origin)
                      + b'\1' + socket.inet_aton(HOST) + b'!')
            self.assertEqual(read_exact(s, 2), b'\0\0')
            counter = [0]
            def drain():
                try:
                    while chunk := s.recv(65536):
                        counter[0] += len(chunk)
                except OSError:
                    pass
            threading.Thread(target=drain, daemon=True).start()
            return counter
        def measure(phase, counters, target=1):
            time.sleep(2.6)
            start = time.monotonic()
            before = [c[0] for c in counters]
            time.sleep(3)
            elapsed = time.monotonic() - start
            rates = [(c[0]-n) / elapsed / 1e6 for c,n in zip(counters,before)]
            print(phase, 'MB/s', [round(r,3) for r in rates], flush=True)
            self.assertTrue(all(r > .03 for r in rates))
            self.assertAlmostEqual(rates[-1], 1, delta=.15)
            self.assertAlmostEqual(sum(rates[:-1]), target, delta=.15*target)
        left = download(a, users[0])
        right = download(b, users[0])
        isolated = download(a, users[1])
        measure('shared', [left, right, isolated])
        self.assertEqual(count(), 2)
        second.kill()
        second.wait()
        measure('after peer TTL', [left, isolated])
        second = node('second', b)
        right = download(b, users[0])
        measure('rejoined', [left, right, isolated])
        self.assertEqual(count(), 2)
        self.stop(redis_process)
        measure('local fallback', [left, right, isolated], 2)
        redis()
        measure('recovered', [left, right, isolated])
        self.assertEqual(count(), 2)
        for p in (first,second):
            p.kill()
            p.wait()
        time.sleep(2.3)
        self.assertEqual(count(), 0)

    def test_dns_groups(self):
        # Query each core through a real UDP tunnel and its DNS outbound.
        for scenario, tags, delays, winner in [('priority', 'ab', [.12, 0], 1), ('race', 'aa', [.12, 0], 2),
                                                ('adjacent', 'aba', [.10, .05, 0], 1),
                                                ('timeout', 'ab', [None, 0], 2), ('filter', 'ab', [0, .04], 2),
                                                ('skip', 'aa', [0, .08], 2), ('final', 'aa', [.1, 0], 1),
                                                ('fake', 'a', [.1], 0)]:
            with self.subTest(scenario=scenario), contextlib.ExitStack() as stack:
                servers = []
                for i, tag in enumerate(tags):
                    udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                    udp.bind((HOST, 0))
                    udp.settimeout(4)
                    def reply(sock=udp, number=i+1, delay=delays[i]):
                        try:
                            while True:
                                data, addr = sock.recvfrom(4096)
                                if delay is None:
                                    continue
                                time.sleep(delay)
                                end = data.index(b'\x00', 12) + 5
                                answer = data[:2] + bytes.fromhex('81800001000100000000') + data[12:end]
                                sock.sendto(answer + bytes.fromhex('c00c000100010000003c0004c00002') + bytes([number]), addr)
                        except OSError:
                            pass
                    threading.Thread(target=reply, daemon=True).start()
                    servers.append(dict(address=HOST, port=udp.getsockname()[1], tag=tag, timeoutMs=400))
                if scenario == 'filter':
                    servers[0]['expectIPs'] = ['198.51.100.0/24']
                elif scenario == 'skip':
                    servers[0]['skipFallback'] = True
                elif scenario == 'final':
                    servers[0]['finalQuery'] = True
                elif scenario == 'fake':
                    servers.insert(0, 'fakedns')
                for binary in (CORE, XRAY):
                    with stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) as sock:
                        sock.bind((HOST, 0))
                        port = sock.getsockname()[1]
                    ready = ports(1)[0]
                    config = dict(dns=dict(enableParallelQuery=True, queryStrategy='UseIPv4', servers=servers),
                        inbounds=[socks(ready), dict(tag='query', protocol='dokodemo-door', listen=HOST, port=port,
                                  settings=dict(network='udp', address=HOST, port=53))],
                        outbounds=[dict(protocol='freedom', tag='direct'), dict(protocol='dns', tag='dns-out')],
                        routing=dict(rules=[dict(type='field', inboundTag=['query'], outboundTag='dns-out')]))
                    if scenario == 'fake':
                        config['fakedns'] = [dict(ipPool='198.18.0.0/16', poolSize=256)]
                    proc = self.start('dns', config, ready, binary)
                    try:
                        with socket.socket(type=socket.SOCK_DGRAM) as sock:
                            sock.settimeout(3)
                            sock.sendto(bytes.fromhex('123401000001000000000000') + b'\x04prio\x04test\0\0\1\0\1', (HOST, port))
                            reply = sock.recv(4096)
                            expected = bytes([192, 0, 2, winner]) if winner else bytes([198, 18])
                            self.assertEqual(reply[-4:][:len(expected)], expected, (binary, scenario, reply.hex()))
                    finally:
                        self.stop(proc)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--deny-cc']:
        # Only the test server inherits this restriction. No host configuration or capabilities.
        import ctypes as c
        import errno
        class Compare(c.Structure):
            _fields_ = [('arg', c.c_uint), ('op', c.c_int), ('value', c.c_uint64), ('unused', c.c_uint64)]
        sec = c.CDLL('libseccomp.so.2')
        sec.seccomp_init.restype = c.c_void_p
        ctx = c.c_void_p(sec.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
        syscall = sec.seccomp_syscall_resolve_name(b'setsockopt')
        args = (Compare * 2)(Compare(1, 4, socket.IPPROTO_TCP), Compare(2, 4, socket.TCP_CONGESTION))
        if (not ctx or syscall < 0 or sec.seccomp_rule_add_array(ctx, 0x50000 | errno.EPERM, syscall, 2, args)
                or sec.seccomp_load(ctx)):
            raise RuntimeError('cannot install TCP_CONGESTION denial for test child')
        os.execv(sys.argv[2], sys.argv[2:])
    unittest.main()
