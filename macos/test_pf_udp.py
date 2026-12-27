#!/usr/bin/env python3
"""Check UDP interception with the real macOS packet filter.

    sudo python3 -I macos/test_pf_udp.py

It redirects only this user's traffic to 198.51.100.7, an address reserved for
documentation, in its own PF anchor. A scripted shim and a loopback server take
the place of the ExitLag client, so nothing is sent to the network. The anchor
and the PF reference are removed at the end.
SPDX-License-Identifier: GPL-3.0-only
"""
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path[:0] = [str(Path(__file__).resolve().parent)]
import bridge
import udp_relay
from pf_plan import make_rules
from test_udp_relay import APP, Echo, Reserved, Shim

SERVER = '198.51.100.7'
ANCHOR = 'com.apple/cheaux.exitlag.udptest'
CLIENT = '''
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((sys.argv[1], int(sys.argv[2])))
s.settimeout(6)
for data in (b"one", b"two", b"x" * 1200):
    s.send(data)
    reply, peer = s.recvfrom(4096)
    assert reply == b"proxy:" + data, reply
    assert peer == (sys.argv[1], int(sys.argv[2])), peer
print("ok")
input()
'''


def pfctl(*arguments, check=True):
    return subprocess.run(['/sbin/pfctl', *arguments], check=check, capture_output=True, text=True, timeout=10)


def main():
    uid = int(os.environ.get('SUDO_UID', 0))
    if sys.platform != 'darwin' or os.geteuid() != 0 or uid < 500:
        raise SystemExit('Run this with sudo from your own account on macOS')
    # The framework launcher re-executes itself, so ask the child for its path.
    resolver = bridge.NativeIdentity({})
    child = relay = shim = lease = None
    proxy, token = Echo(b'proxy:'), secrets.token_bytes(32)
    seen = []

    def original(source, listener):
        endpoint = bridge.pf_original_destination(source, listener, socket.IPPROTO_UDP)
        seen.append(endpoint)
        return endpoint

    def owner(source, remote):
        # Resolve the live child, then use the production socket lookup.
        resolver.identities = {resolver.path(child.pid): APP}
        return resolver.owner(source, remote)

    try:
        relay = udp_relay.UdpRelay(owner=owner, reserve=lambda _, ip: Reserved(ip).client,
                                   read_token=lambda: token, original=original, ipc_port=0, proxy_port=0)
        relay.start()
        shim = Shim(relay.channel.port, token)
        shim.on_send = lambda remote, data: [(udp_relay.POST_SEND, proxy.endpoint, data)]
        rules = make_rules(uid, 51901, [], udp_ports=[3389, 3391], udp_proxy_port=relay.endpoint[1])
        rules = rules.replace('! <exitlag_local>', SERVER)
        if not re.search(r'Status:\s*Enabled', pfctl('-s', 'info').stdout):
            result = pfctl('-E')
            lease = re.search(r'Token\s*:\s*(\d+)', result.stdout + result.stderr)[1]
        with tempfile.NamedTemporaryFile('w', suffix='.conf') as conf:
            conf.write(rules)
            conf.flush()
            pfctl('-a', ANCHOR, '-f', conf.name)
        for port in (3389, 3391):
            child = subprocess.Popen([sys.executable, '-I', '-c', CLIENT, SERVER, str(port)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, user=uid, cwd='/')
            line = child.stdout.readline().strip()
            if line != 'ok':
                raise SystemExit(f'FAIL: UDP {port}: {child.stderr.read()[-600:]}\n{relay.snapshot()}\n'
                                 + pfctl('-a', ANCHOR, '-s', 'nat', check=False).stdout)
            assert set(seen) == {(SERVER, port)}, seen
            flow = relay.snapshot()['flows'][-1]
            assert flow['pid'] == child.pid and flow['mode'] == 'callbacks', flow
            print(f'PASS UDP {port}: intercepted, attributed to its process, relayed and returned')
            if port == 3391:
                source = next(iter(relay.flows))
                pattern = re.compile(rf'{re.escape(SERVER)}:{port}\b')
                assert pattern.search(pfctl('-s', 'state').stdout), 'Expected a PF state'
                for peer in (SERVER, '127.0.0.1'):
                    pfctl('-k', source[0], '-k', peer)
                left = [line for line in pfctl('-s', 'state').stdout.splitlines() if pattern.search(line)]
                print('PASS redirected states are removed on shutdown' if not left else
                      'FAIL redirected states remain after shutdown')
                if left:
                    raise SystemExit('\n'.join(left))
            child.communicate('\n', timeout=5)
            child = None
            seen.clear()
    finally:
        if child:
            child.kill()
        pfctl('-a', ANCHOR, '-F', 'all', check=False)
        if lease:
            pfctl('-X', lease, check=False)
        if shim:
            shim.sock.close()
        if relay:
            relay.close()
        print('PF test rules removed')


if __name__ == '__main__':
    main()
