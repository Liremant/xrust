import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_xrust_binary():
    env_candidate = os.environ.get('XRUST_TEST_CANDIDATE')
    if env_candidate:
        candidate = Path(env_candidate).expanduser().resolve()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    candidates = []
    for rel in (
        'target/release/xrust',
        'target/debug/xrust',
        'prototype/target/release/xrust',
        'prototype/target/debug/xrust',
    ):
        candidate = REPO_ROOT / rel
        if candidate.is_file() and os.access(candidate, os.X_OK):
            candidates.append(candidate)
    if candidates:
        return max(candidates, key=lambda p: p.stat().st_mtime)
    return None


def _base_config(inbounds=None, outbounds=None, **extra):
    cfg = {
        'log': {'loglevel': 'warning'},
        'inbounds': inbounds if inbounds is not None else [],
        'outbounds': outbounds if outbounds is not None else [{'tag': 'direct', 'protocol': 'freedom'}],
    }
    cfg.update(extra)
    return cfg


CONFIG_MATRIX = {
    'vless_reality': _base_config(
        inbounds=[
            {
                'tag': 'vless-reality-in',
                'listen': '127.0.0.1',
                'port': 10443,
                'protocol': 'vless',
                'settings': {
                    'clients': [
                        {
                            'id': '11111111-1111-4111-8111-111111111111',
                            'flow': 'xtls-rprx-vision',
                        }
                    ],
                    'decryption': 'none',
                },
                'streamSettings': {
                    'network': 'tcp',
                    'security': 'reality',
                    'realitySettings': {
                        'dest': 'www.example.com:443',
                        'serverNames': ['www.example.com'],
                        'privateKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                        'shortIds': ['0123456789abcdef'],
                    },
                },
            }
        ],
    ),
    'vless_encryption': _base_config(
        inbounds=[
            {
                'tag': 'vless-enc-in',
                'listen': '127.0.0.1',
                'port': 10444,
                'protocol': 'vless',
                'settings': {
                    'clients': [
                        {'id': '22222222-2222-4222-8222-222222222222'},
                    ],
                    'decryption': 'mlkem768x25519plus.native.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                },
            }
        ],
    ),
    'vless_smux_h2mux': _base_config(
        inbounds=[
            {
                'tag': 'socks-in',
                'listen': '127.0.0.1',
                'port': 10801,
                'protocol': 'socks',
                'settings': {'udp': True},
            }
        ],
        outbounds=[
            {
                'tag': 'vless-h2mux-out',
                'protocol': 'vless',
                'settings': {
                    'address': '127.0.0.1',
                    'port': 10443,
                    'id': '11111111-1111-4111-8111-111111111111',
                    'encryption': 'none',
                },
                'streamSettings': {
                    'network': 'tcp',
                    'security': 'none',
                },
                'mux': {
                    'enabled': True,
                    'protocol': 'h2mux',
                    'concurrency': 8,
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'shadowsocks_aead_xchacha20': _base_config(
        inbounds=[
            {
                'tag': 'ss-xchacha20-in',
                'listen': '127.0.0.1',
                'port': 18388,
                'protocol': 'shadowsocks',
                'settings': {
                    'method': 'xchacha20-ietf-poly1305',
                    'password': 'test-password-xchacha20',
                    'network': 'tcp,udp',
                },
            }
        ],
    ),
    'shadowsocks_2022': _base_config(
        inbounds=[
            {
                'tag': 'ss2022-in',
                'listen': '127.0.0.1',
                'port': 18389,
                'protocol': 'shadowsocks',
                'settings': {
                    'method': '2022-blake3-aes-128-gcm',
                    'password': 'AAAAAAAAAAAAAAAAAAAAAA==',
                    'network': 'tcp,udp',
                },
            }
        ],
    ),
    'hysteria2': _base_config(
        outbounds=[
            {
                'tag': 'hy2-out',
                'protocol': 'hysteria',
                'settings': {
                    'version': 2,
                    'address': '127.0.0.1',
                    'port': 18443,
                },
                'streamSettings': {
                    'network': 'hysteria',
                    'security': 'tls',
                    'tlsSettings': {'serverName': 'example.com'},
                    'hysteriaSettings': {
                        'version': 2,
                        'auth': 'test-hy2-password',
                    },
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'tuic5': _base_config(
        outbounds=[
            {
                'tag': 'tuic5-out',
                'protocol': 'tuic',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18444,
                    'uuid': '33333333-3333-4333-8333-333333333333',
                    'password': 'test-tuic-password',
                    'sni': 'example.com',
                    'congestionControl': 'bbr',
                    'udpRelayMode': 'native',
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'anytls': _base_config(
        outbounds=[
            {
                'tag': 'anytls-out',
                'protocol': 'anytls',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18445,
                    'password': 'test-anytls-password',
                },
                'streamSettings': {
                    'security': 'tls',
                    'tlsSettings': {'serverName': 'example.com'},
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'wireguard': _base_config(
        outbounds=[
            {
                'tag': 'wg-out',
                'protocol': 'wireguard',
                'settings': {
                    'secretKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                    'address': ['10.0.0.2/32'],
                    'peers': [
                        {
                            'publicKey': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                            'endpoint': '127.0.0.1:51820',
                            'allowedIPs': ['0.0.0.0/0'],
                        }
                    ],
                    'mtu': 1420,
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'shadowtls3': _base_config(
        outbounds=[
            {
                'tag': 'shadowtls3-out',
                'protocol': 'shadowtls',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18446,
                    'password': 'test-shadowtls-password',
                    'serverName': 'www.example.com',
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'naive': _base_config(
        outbounds=[
            {
                'tag': 'naive-out',
                'protocol': 'naive',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18447,
                    'username': 'naive-user',
                    'password': 'naive-password',
                    'sni': 'example.com',
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'mieru': _base_config(
        outbounds=[
            {
                'tag': 'mieru-out',
                'protocol': 'mieru',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18448,
                    'username': 'mieru-user',
                    'password': 'mieru-password',
                    'transport': 'TCP',
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'shadowquic': _base_config(
        outbounds=[
            {
                'tag': 'shadowquic-out',
                'protocol': 'shadowquic',
                'settings': {
                    'server': '127.0.0.1',
                    'port': 18449,
                    'username': 'sq-user',
                    'password': 'sq-password',
                    'serverName': 'example.com',
                },
            },
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    ),
    'proxy_protocol_secondary': _base_config(
        inbounds=[
            {
                'tag': 'socks-pp-in',
                'listen': '127.0.0.1',
                'port': 10802,
                'protocol': 'socks',
                'settings': {'udp': True},
                'streamSettings': {
                    'sockopt': {'acceptProxyProtocol': True},
                },
            },
            {
                'tag': 'http-pp-in',
                'listen': '127.0.0.1',
                'port': 10803,
                'protocol': 'http',
                'streamSettings': {
                    'sockopt': {'acceptProxyProtocol': True},
                },
            },
            {
                'tag': 'ss-pp-in',
                'listen': '127.0.0.1',
                'port': 10804,
                'protocol': 'shadowsocks',
                'settings': {
                    'method': 'aes-256-gcm',
                    'password': 'test-ss-pp-password',
                    'network': 'tcp',
                },
                'streamSettings': {
                    'sockopt': {'acceptProxyProtocol': True},
                },
            },
        ],
    ),
    'dns_doh3_parallel': _base_config(
        dns={
            'servers': [
                'h3://1.1.1.1/dns-query',
                'https://8.8.8.8/dns-query',
            ],
            'enableParallelQuery': True,
        },
    ),
    'sniff_extended': _base_config(
        inbounds=[
            {
                'tag': 'socks-sniff-in',
                'listen': '127.0.0.1',
                'port': 10805,
                'protocol': 'socks',
                'settings': {'udp': True},
                'sniffing': {
                    'enabled': True,
                    'destOverride': ['http', 'tls', 'quic', 'ssh', 'rdp', 'dns', 'dtls'],
                },
            }
        ],
    ),
    'observatory_and_burst': _base_config(
        outbounds=[
            {'tag': 'direct-a', 'protocol': 'freedom'},
            {'tag': 'direct-b', 'protocol': 'freedom'},
        ],
        observatory={
            'subjectSelector': ['direct-a'],
            'probeURL': 'https://www.gstatic.com/generate_204',
            'probeInterval': '30s',
        },
        burstObservatory={
            'subjectSelector': ['direct-b'],
            'pingConfig': {
                'destination': 'https://www.gstatic.com/generate_204',
                'interval': '30s',
                'sampling': 3,
                'timeout': '5s',
            },
        },
    ),
    'custom_sockopt': _base_config(
        inbounds=[
            {
                'tag': 'socks-sockopt-in',
                'listen': '127.0.0.1',
                'port': 10806,
                'protocol': 'socks',
                'streamSettings': {
                    'sockopt': {
                        'customSockopt': [
                            {
                                'level': '6',
                                'opt': '1',
                                'value': '1',
                                'type': 'int',
                            }
                        ]
                    }
                },
            }
        ],
        outbounds=[
            {
                'tag': 'direct-sockopt',
                'protocol': 'freedom',
                'streamSettings': {
                    'sockopt': {
                        'customSockopt': [
                            {
                                'level': '6',
                                'opt': '1',
                                'value': '1',
                                'type': 'int',
                            }
                        ]
                    }
                },
            }
        ],
    ),
    'clash_api': _base_config(
        clashApi={
            'listen': '127.0.0.1:19090',
            'secret': 'test-clash-secret',
        },
    ),
}


class ConfigMatrixTests(unittest.TestCase):
    def test_matrix_json_structure(self):
        self.assertGreaterEqual(len(CONFIG_MATRIX), 19)
        for name, cfg in CONFIG_MATRIX.items():
            with self.subTest(config=name):
                self.assertIsInstance(cfg, dict)
                encoded = json.dumps(cfg)
                decoded = json.loads(encoded)
                self.assertEqual(decoded, cfg)
                self.assertIn('outbounds', decoded)
                self.assertIsInstance(decoded['outbounds'], list)
                self.assertGreaterEqual(len(decoded['outbounds']), 1)

    def test_xrust_check_matrix(self):
        binary = resolve_xrust_binary()
        if binary is None:
            self.skipTest('no xrust binary available for config check')

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            for name, cfg in CONFIG_MATRIX.items():
                with self.subTest(config=name):
                    cfg_path = tmp / f'{name}.json'
                    cfg_path.write_text(json.dumps(cfg, indent=2), encoding='utf-8')
                    result = subprocess.run(
                        [str(binary), 'check', '-c', str(cfg_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        result.returncode,
                        0,
                        f'xrust check failed for {name}:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}',
                    )


if __name__ == '__main__':
    unittest.main()
