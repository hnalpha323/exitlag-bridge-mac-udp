#!/usr/bin/env python3
"""UDP relay test with the real shim, companion and Wine. No ExitLag client.

    python3 installers/build_runtime.py payloads --output installers/payloads
    python3 installers/setup.py prepare --state build/wine-test --payloads installers/payloads
    python3 macos/test_wine_udp.py --state build/wine-test

Everything stays on loopback, and no administrator access is needed. The probe
only imitates the callback interface. A pass is not evidence of live routing.
SPDX-License-Identifier: GPL-3.0-only
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'macos'), str(ROOT / 'installers')]
import latency
from bridge import write_token
from build_runtime import zig_tool
from companion import Companion, companion_path
from test_bridge import Echo as TcpEcho
from test_udp_relay import APP, Echo
from udp_relay import IPC_PORT, UdpRelay
from wine_socket import WineSocketAdapter


def build(folder):
    zig = str(zig_tool())
    source = ROOT / 'macos/build/client-5.25.0'
    (folder / 'k.def').write_text('LIBRARY KERNEL32.dll\nEXPORTS\n Sleep\n GetEnvironmentVariableW\n CreateThread\n')
    for command in (['dlltool', '-m', 'i386:x86-64', '-d', 'k.def', '-l', 'k.lib'],
                    ['c++', '--target=x86_64-windows-msvc', '-c', '-O2', '-fno-stack-protector',
                     '-fno-exceptions', '-fno-rtti', '-fms-extensions', '-fshort-wchar',
                     str(ROOT / 'tests/udp-client-probe.cpp'), '-o', 'probe.obj'],
                    ['build-exe', '-target', 'x86_64-windows-msvc', '-fentry=mainCRTStartup', '-fcompiler-rt',
                     '-fstrip', '--subsystem', 'console', '--name', 'probe', 'probe.obj', 'k.lib',
                     str(source / 'nfapi.lib'), '-femit-bin=probe.exe']):
        subprocess.run([zig, *command], cwd=folder, check=True)
    shutil.copy2(ROOT / 'installers/payloads/client-5.25.0/nfapi.dll', folder / 'nfapi.dll')


class RdpServer:
    """Confirms an RDP connection after a known delay with some variation."""
    def __init__(self, delay, variation, setup=0):
        self.sock = socket.create_server(('127.0.0.1', 0))
        self.endpoint = self.sock.getsockname()
        self.held = []          # Real delays. A busy machine sleeps longer than asked.

        def serve(client, number):
            with client:
                time.sleep(setup)
                if client.recv(100) == latency.HELLO:
                    start = time.perf_counter()
                    time.sleep(delay + variation * (number % 2))
                    self.held.append((time.perf_counter() - start) * 1000)
                    client.sendall(bytes.fromhex('030000130ed000001234000200080002000000'))

        def run():
            number = 0
            while True:
                threading.Thread(target=serve, args=(self.sock.accept()[0], number), daemon=True).start()
                number += 1
        threading.Thread(target=run, daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--state', type=Path, required=True)
    state = parser.parse_args().state.resolve()
    wine = state / 'runtime/bin/wine'
    print('wine:', subprocess.check_output(['/usr/bin/lipo', '-archs', str(wine)], text=True).strip(),
          'on', os.uname().machine)
    origin, proxy = Echo(b'origin:'), Echo(b'proxy:')
    process = relay = companion = None
    with tempfile.TemporaryDirectory(prefix='exitlag-probe-') as name:
        folder = Path(name).resolve()
        build(folder)
        token = secrets.token_bytes(32)
        write_token(folder / 'session.token', token)
        resolver = type('Resolver', (), {'path': staticmethod(lambda pid: '/bin/example')})()
        try:
            companion = Companion({'/bin/example': APP}, native='/bin/example', port=51906, resolver=resolver,
                                  native_pid=os.getpid(), state=state, binary=ROOT / 'macos/build/WowClassic.exe')
            adapter = WineSocketAdapter.load(companion.start(), os.getuid(), [APP], 51906)
            relay = UdpRelay(owner=lambda *_: (os.getpid(), APP), read_token=lambda: token,
                             reserve=lambda identity, ip: adapter.datagrams(ip),
                             original=lambda *_: origin.endpoint, ipc_port=IPC_PORT, proxy_port=0)
            relay.start()
            environment = dict(os.environ, WINEPREFIX=str(state / 'prefix'), WINEDEBUG='-all',
                               WINEDLLOVERRIDES='nfapi=n', EXITLAG_NETD='127.0.0.1:9',
                               EXITLAG_MAC_UDP_TOKEN='Z:' + str(folder / 'session.token'),
                               EXITLAG_PROBE_PROXY=str(proxy.endpoint[1]))
            process = subprocess.Popen([str(wine), str(folder / 'probe.exe')], env=environment, cwd=folder,
                                       stdin=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + 30
            while not relay.channel.connected:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise SystemExit('FAIL: the shim did not open its UDP channel')
                time.sleep(.05)

            app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # PF only captures traffic from a network address, never 127.0.0.1.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(('192.0.2.1', 9))         # Selects a route. Sends nothing.
                address = probe.getsockname()[0]
            app.bind((address, 0))
            app.connect(relay.endpoint)
            app.settimeout(3)

            def check(label, payload, expected):
                app.send(payload)
                actual = app.recv(65535)
                if actual != expected:
                    raise SystemExit(f'FAIL: {label}: {actual[:80]!r}')
                print('PASS', label)
            # Windows resolves this path from the real owner of the socket.
            app.send(b'N')
            path = app.recv(1000).decode('ascii', 'replace')
            if path.lower() != APP.lower():
                raise SystemExit(f'FAIL: the client saw {path!r}')
            print('PASS the client identifies the companion process')
            check('unchanged datagrams reach the original server', b'D1', b'origin:D1')
            check('redirected datagrams make a round trip through a local proxy', b'P1', b'proxy:P1')
            check('a reply from another client thread is delivered', b'H1', b'H1')
            large = b'P' + secrets.token_bytes(8000)
            check('a large datagram arrives intact', large, b'proxy:' + large)
            times = []
            for number in range(500):
                data = b'P' + struct.pack('<I', number) * 300
                start = time.perf_counter()
                app.send(data)
                assert app.recv(65535) == b'proxy:' + data
                times.append((time.perf_counter() - start) * 1000)
            print('PASS 500 round trips, median %.2f ms, 99th percentile %.2f ms'
                  % (statistics.median(times), sorted(times)[494]))
            announced = next(iter(relay.flows.values())).reserved.local
            assert set(proxy.peers) == {announced} and announced[0] == address, 'Unexpected source address'
            print('PASS the proxy sees exactly the source announced to the client')
            time.sleep(6)                               # Longer than the companion's own timeout.
            check('a quiet session keeps its reserved port', b'P3', b'proxy:P3')
            snapshot = relay.snapshot()
            assert snapshot['relayed_both_ways'] == 1 and not any(
                key.startswith('fallback') for key in snapshot['counters']), snapshot
            server = TcpEcho(b'relay:')
            channel, relayed = adapter.connect(SimpleNamespace(select_route=lambda *_: server.endpoint),
                                               os.getpid(), APP, address, ('192.0.2.1', 3389))
            channel.sendall(b'tcp')
            assert relayed and channel.recv(100) == b'relay:tcp' and server.peers[0][0] == address
            channel.close()
            server.close()
            print('PASS a TCP connection for the same application is carried')
            slow, fast = RdpServer(.14, .01), RdpServer(.09, .003, setup=.4)
            with mock.patch.multiple(latency, SETTLE=.8, INTERVAL=.2):
                monitor = latency.LatencyMonitor(lambda pid, identity, source, server: adapter.connect(
                    SimpleNamespace(select_route=lambda *_: fast.endpoint), pid, identity, source, server))
                monitor.update((os.getpid(), APP, slow.endpoint, True))
                deadline = time.monotonic() + 40
                while monitor.snapshot()['relay']['checks'] < 8 and time.monotonic() < deadline:
                    time.sleep(.05)
                result = monitor.snapshot()
                monitor.close()
            assert not result['direct']['failed'] and not result['relay']['failed'], result
            for path, server in (('direct', slow), ('relay', fast)):
                measured = result[path]['latency_ms']
                assert min(server.held) - 1 <= measured < statistics.median(server.held) + 150, (result, server.held)
            print('PASS latency checks report both paths:', json.dumps(result))
            process.kill()
            subprocess.run([str(wine), 'taskkill', '/IM', 'probe.exe', '/F'], env=environment,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            check('datagrams go direct after the client exits', b'P2', b'origin:P2')
            app.close()
        finally:
            if relay:
                relay.close()
            if companion:
                companion.close()
            if process and process.poll() is None:
                process.kill()
            if companion:
                companion_path(state / 'prefix', APP).unlink(missing_ok=True)


if __name__ == '__main__':
    main()
