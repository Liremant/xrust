"""Linux loopback: stock Xray SOCKS client -> VLESS/TLS/Vision -> TLS 1.3 echo.

Print one JSON record per server/count/repetition. See docs/BENCHMARKS.md.
"""
import argparse
import asyncio
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import uuid

from test_interop import wait_port

HOST = '127.0.0.1'
FLOW = 'xtls-rprx-vision'


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def cpu(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def memory(pid):
    root = Path(f'/proc/{pid}')
    fds = list((root / 'fd').iterdir())
    pipes = set()
    for fd in fds:
        with contextlib.suppress(FileNotFoundError):
            target = os.readlink(fd)
            if target.startswith('pipe:['):
                pipes.add(target)
    result = {'fds': len(fds), 'pipes': len(pipes)}
    for line in (root / 'smaps_rollup').read_text().splitlines():
        if line.startswith(('Rss:', 'Pss:')):
            name, kib, _ = line.split()
            result[name[:-1].lower() + '_bytes'] = int(kib) * 1024
    # These are totals for the whole cgroup, NOT per-process socket memory.
    for line in (root / 'cgroup').read_text().splitlines():
        if line.startswith('0::/'):
            group = Path('/sys/fs/cgroup') / line[4:]
            if (group / 'memory.current').is_file():
                result['cgroup_bytes'] = int((group / 'memory.current').read_text())
                stats = dict(row.split() for row in (group / 'memory.stat').read_text().splitlines())
                result['cgroup_sock_bytes'] = int(stats['sock'])
    return result


def p99_ms(samples):
    return 1000 * sorted(samples)[math.ceil(len(samples) * .99) - 1]


@contextlib.contextmanager
def start(binary, path, config, listen):
    path.write_text(json.dumps(config))
    with subprocess.Popen([binary, 'run', '-c', path], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        try:
            wait_port(listen, process)
            yield process.pid
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(3)
                except subprocess.TimeoutExpired:
                    process.kill()


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def connect(socks, target, tls, writers):
    start_at = time.perf_counter()
    reader, writer = await asyncio.open_connection(HOST, socks)
    writers.append(writer)
    writer.write(b'\x05\x01\x00')
    if await reader.readexactly(2) != b'\x05\x00':
        raise RuntimeError('SOCKS negotiation failed')
    writer.write(b'\x05\x01\x00\x01' + socket.inet_aton(HOST) + target.to_bytes(2, 'big'))
    header = await reader.readexactly(4)
    if header[:3] != b'\x05\x00\x00' or header[3] not in (1, 4):
        raise RuntimeError('SOCKS connect failed')
    await reader.readexactly(6 if header[3] == 1 else 18)
    await writer.start_tls(tls, server_hostname='localhost')
    # Trigger Vision's application-data transition before taking idle samples.
    marker = os.urandom(32)
    writer.write(marker)
    if await reader.readexactly(len(marker)) != marker:
        raise RuntimeError('warmup echo mismatch')
    return reader, writer, time.perf_counter() - start_at


async def measure(pid, count, socks, target, tls, args):
    writers, sessions = [], []
    try:
        # Bound simultaneous handshakes, without limiting established connections.
        for offset in range(0, count, 32):
            async with asyncio.TaskGroup() as group:
                tasks = [group.create_task(connect(socks, target, tls, writers))
                         for _ in range(min(32, count - offset))]
            sessions.extend(task.result() for task in tasks)
        before = cpu(pid)
        await asyncio.sleep(args.idle)
        idle_cpu = cpu(pid) - before
        idle = memory(pid)
        latencies = []
        halfway = asyncio.Event()
        sample_at = (count * args.rounds + 1) // 2
        block = os.urandom(args.kib * 1024 - 8)

        async def exchange(index, reader, writer):
            for i in range(args.rounds):
                payload = index.to_bytes(4, 'big') + i.to_bytes(4, 'big') + block
                t = time.perf_counter()
                writer.write(payload)
                await writer.drain()
                if await reader.readexactly(len(payload)) != payload:
                    raise RuntimeError('active echo mismatch')
                latencies.append(time.perf_counter() - t)
                if len(latencies) == sample_at:
                    halfway.set()

        async with asyncio.TaskGroup() as sampling:
            started = time.perf_counter()
            before = cpu(pid)
            async with asyncio.TaskGroup() as group:
                for index, (reader, writer, _) in enumerate(sessions):
                    group.create_task(exchange(index, reader, writer))
                await halfway.wait()
                sample = sampling.create_task(asyncio.to_thread(memory, pid))
            seconds = time.perf_counter() - started
            cpu_time = cpu(pid) - before
        active = sample.result()
        total = count * args.rounds * args.kib * 1024 * 2
        return dict(setup_p99_ms=p99_ms([s[2] for s in sessions]), idle=idle, idle_cpu_s=idle_cpu,
                    active=active, echo_p99_ms=p99_ms(latencies), seconds=seconds, bytes_both_ways=total,
                    gbps=total * 8 / seconds / 1e9, cpu_s=cpu_time, cpu_s_per_gib=cpu_time * 2**30 / total)
    finally:
        for writer in writers:
            writer.close()
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(5):
                await asyncio.gather(*(w.wait_closed() for w in writers), return_exceptions=True)


async def run(args, stage):
    cert, key = stage / 'localhost.pem', stage / 'localhost.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
                    '-keyout', key, '-out', cert], check=True, capture_output=True, timeout=10)
    tls = ssl.create_default_context(cafile=str(cert))
    origin = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    origin.minimum_version = ssl.TLSVersion.TLSv1_3
    origin.load_cert_chain(cert, key)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    binaries = [('xray', args.xray), *(s.split('=', 1) for s in args.server)]
    hashes = {}
    for label, binary in binaries:
        if not label or label in hashes:
            raise ValueError('server labels must be distinct and nonempty')
        with open(binary, 'rb') as f:
            hashes[label] = hashlib.file_digest(f, 'sha256').hexdigest()
    async with await asyncio.start_server(echo, HOST, 0, ssl=origin, backlog=512) as listener:
        target = listener.sockets[0].getsockname()[1]
        for count in args.connections:
            for rep in range(args.repeat):
                # Rotate order so the candidate isn't always last.
                offset = rep % len(binaries)
                for label, binary in binaries[offset:] + binaries[:offset]:
                    ident = str(uuid.uuid4())
                    public = port()
                    server = dict(log={'loglevel': 'none'}, inbounds=[dict(
                        listen=HOST, port=public, protocol='vless',
                        settings=dict(decryption='none', clients=[dict(id=ident, flow=FLOW)]),
                        streamSettings=dict(network='raw', security='tls', tlsSettings=dict(
                            certificates=[dict(certificateFile=str(cert), keyFile=str(key))])))],
                        outbounds=[dict(protocol='freedom', settings=dict(finalRules=[
                            dict(action='allow', ip=[HOST + '/32'], port=str(target)), dict(action='block')]))])
                    with start(binary, stage / 'server.json', server, public) as pid:
                        socks = port()
                        client = dict(log={'loglevel': 'none'}, inbounds=[dict(
                            listen=HOST, port=socks, protocol='socks', settings={})], outbounds=[dict(
                            protocol='vless', settings=dict(address=HOST, port=public, id=ident,
                                                            encryption='none', flow=FLOW),
                            streamSettings=dict(network='raw', security='tls', tlsSettings=dict(
                                serverName='localhost', pinnedPeerCertSha256=pin)))])
                        with start(args.xray, stage / 'client.json', client, socks):
                            async with asyncio.timeout(args.timeout):
                                result = await measure(pid, count, socks, target, tls, args)
                        print(json.dumps(dict(server=label, sha256=hashes[label], xray_sha256=hashes['xray'],
                                              connections=count, repetition=rep + 1, rounds=args.rounds,
                                              kib=args.kib, idle_s=args.idle, **result)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xray', required=True, help='path to the stock Xray executable')
    parser.add_argument('--server', action='append', default=[], metavar='LABEL=PATH')
    parser.add_argument('--connections', type=int, nargs='+', default=[100])
    parser.add_argument('--repeat', type=int, default=3)
    parser.add_argument('--rounds', type=int, default=64)
    parser.add_argument('--kib', type=int, default=16)
    parser.add_argument('--idle', type=int, default=3)
    parser.add_argument('--timeout', type=int, default=300)
    args = parser.parse_args()
    if min(*args.connections, args.repeat, args.rounds, args.kib, args.idle, args.timeout) < 1:
        parser.error('counts, sizes and times must be positive')
    if any('=' not in spec for spec in args.server):
        parser.error('expected --server LABEL=PATH')
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(run(args, Path(tmp)))
