"""UDP routing over real loopback sockets with a scripted shim and companion.

These tests check what the bridge does with each client answer. They do not
show how the official client answers for a real route.
"""
import os
import secrets
import select
import socket
import struct
import threading
import time
import unittest
from unittest import mock

import bridge as b
import udp_relay as u
from wine_socket import DatagramSocket, WineSocketAdapter

WINDOWS_PID = 4321
APP = r'C:\Windows\System32\mstsc.exe'


class Echo:
    def __init__(self, prefix):
        self.prefix, self.peers = prefix, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.endpoint = self.sock.getsockname()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(65535)
                self.peers.append(peer)
                self.sock.sendto(self.prefix + data, peer)
            except OSError:
                return


class Reserved:
    """Reserves a wildcard port the way Wine does, and records the keepalives."""
    def __init__(self, ip):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(('0.0.0.0', 0))
        near, self.far = socket.socketpair()
        self.client = DatagramSocket(near, (ip, self.udp.getsockname()[1]), WINDOWS_PID)
        self.pulses = b''
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        with self.far, self.udp:
            while data := self.far.recv(16):
                self.pulses += data


class Shim:
    """The Windows shim's half of the UDP channel, with scripted answers."""
    def __init__(self, port, token):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=3)
        self.proof = b.receive_exact(self.sock, 16)
        b.send_frame(self.sock, b.HELLO_MSG, b.HELLO.pack(b.VERSION, 1, 0, token))
        self.events, self.pid, self.flags, self.redirect = [], WINDOWS_PID, 0x12, None
        self.verdict = u.UNCHANGED
        self.on_send = lambda remote, data: [(u.POST_SEND, remote, data)]
        self.on_receive = lambda remote, data: [(u.POST_RECEIVE, remote, data)]
        self.states, self.silent = [], False
        threading.Thread(target=self.run, daemon=True).start()

    def post(self, tag, endpoint_id, api, remote, data):
        b.send_frame(self.sock, u.POST, u.POST_RECORD.pack(
            tag, endpoint_id, api, 0, b.address_bytes(remote), 0, 0, len(data)) + data)

    def run(self):
        try:
            while True:
                kind, data = b.receive_frame(self.sock)
                if kind == b.PING:
                    b.send_frame(self.sock, b.PONG)
                elif kind in (u.CREATED, u.CLOSED):
                    tag, self.endpoint_id, pid, family, local = u.LIFECYCLE_REQUEST.unpack(data)
                    self.events.append('created' if kind == u.CREATED else 'closed')
                    assert pid == 0
                    b.send_frame(self.sock, kind + 1, u.LIFECYCLE_REPLY.pack(
                        tag, self.verdict, self.pid, family, local, 0, bytes(3)))
                elif kind == u.CONNECT:
                    tag, _, _, flags, _, _, remote = u.CONNECT_REQUEST.unpack(data)
                    self.events.append('connect')
                    moved = self.redirect is not None
                    remote = b.address_bytes(self.redirect) if moved else remote
                    b.send_frame(self.sock, kind + 1, u.CONNECT_REPLY.pack(
                        tag, int(moved), self.pid, self.flags, remote, 0, int(moved), bytes(2)))
                elif kind == u.DATAGRAM:
                    fixed = u.DATAGRAM_REQUEST.unpack_from(data)
                    tag, endpoint_id, direction, remote = fixed[0], fixed[1], fixed[3], b.parse_address(fixed[7])
                    self.events.append('send' if direction == u.OUT else 'receive')
                    if self.silent:
                        continue
                    script = self.on_send if direction == u.OUT else self.on_receive
                    posts = script(remote, data[u.DATAGRAM_REQUEST.size:])
                    for post in posts:
                        self.post(tag, endpoint_id, *post)
                    for api in self.states:
                        b.send_frame(self.sock, u.STATE, u.STATE_RECORD.pack(tag, endpoint_id, api, 0, 0, 0))
                    b.send_frame(self.sock, kind + 1, u.DATAGRAM_REPLY.pack(
                        tag, self.verdict, len(posts), 0, 0, 0, 0, 0, 0))
        except (OSError, EOFError):
            pass


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.token = secrets.token_bytes(32)
        self.origin, self.proxy = Echo(b'origin:'), Echo(b'exitlag:')
        self.identity = APP
        self.reserve = lambda identity, ip: Reserved(ip).client
        self.destination = self.origin.endpoint
        self.relay = u.UdpRelay(owner=lambda source, remote: (99, self.identity) if self.identity else (0, ''),
                                reserve=lambda *args: self.reserve(*args), read_token=lambda: self.token,
                                original=lambda source, listener: self.destination, ipc_port=0, proxy_port=0)
        self.relay.start()
        self.shim = Shim(self.relay.channel.port, self.token)
        self.until(lambda: self.relay.channel.connected)
        self.app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.app.connect(self.relay.endpoint)
        self.app.settimeout(2)

    def tearDown(self):
        self.app.close()
        self.shim.sock.close()
        self.relay.close()
        for echo in (self.origin, self.proxy):
            echo.sock.close()

    def until(self, check, seconds=3):
        deadline = time.monotonic() + seconds
        while not check():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)

    def exchange(self, data=b'hello'):
        self.app.send(data)
        return self.app.recv(65535)

    def flow(self):
        return self.relay.snapshot()['flows'][0]

    def test_client_passes_datagrams_through_unchanged(self):
        # The only outcome the Linux backend has recorded with a real client.
        self.assertEqual(self.exchange(), b'origin:hello')
        self.assertEqual(self.shim.events, ['created', 'connect', 'send', 'receive'])
        snapshot = self.relay.snapshot()
        self.assertEqual((snapshot['relayed'], snapshot['direct']), (0, 1))

    def test_per_datagram_proxy_uses_the_announced_socket_both_ways(self):
        self.shim.on_send = lambda remote, data: [(u.POST_SEND, self.proxy.endpoint, data)]
        for size in (1, 1200, 9000):
            data = secrets.token_bytes(size)
            self.assertEqual(self.exchange(data), b'exitlag:' + data)
        self.assertEqual(self.relay.snapshot()['relayed_both_ways'], 1)
        self.assertEqual(self.origin.peers, [])
        self.assertEqual(len(set(self.proxy.peers)), 1)

    def test_redirect_at_connect_time(self):
        self.shim.redirect = self.proxy.endpoint
        self.assertEqual(self.exchange(), b'exitlag:hello')
        self.shim.flags = 0

    def test_client_can_stop_filtering_a_redirected_flow(self):
        self.shim.redirect, self.shim.flags = self.proxy.endpoint, 0
        self.assertEqual(self.exchange(), b'exitlag:hello')
        self.assertNotIn('send', self.shim.events)

    def test_client_carries_datagrams_itself_and_replies_later(self):
        self.shim.on_send = lambda remote, data: []
        self.app.send(b'hello')
        self.until(lambda: 'send' in self.shim.events)
        time.sleep(.1)
        self.shim.post(0, self.shim.endpoint_id, u.POST_RECEIVE, self.destination, b'later')
        self.assertEqual(self.app.recv(100), b'later')
        self.assertEqual(self.relay.snapshot()['relayed_both_ways'], 1)
        self.assertEqual(self.origin.peers, [])

    def test_held_datagrams_without_a_result_return_to_direct(self):
        self.shim.on_send = lambda remote, data: []
        with mock.patch.object(u, 'HELD_LIMIT', .2):
            self.app.send(b'lost')
            self.until(lambda: self.relay.snapshot()['counters'].get('fallback_held'))
        self.assertEqual(self.exchange(b'again'), b'origin:again')
        self.assertEqual(self.flow()['reason'], 'held')

    def test_other_applications_and_missing_parts_go_direct(self):
        def missing(*args):
            raise OSError
        for reason, change in (('other_app', lambda: setattr(self, 'identity', '')),
                               ('no_companion', lambda: setattr(self, 'reserve', missing)),
                               ('unrecognized', lambda: setattr(self.shim, 'pid', 0)),
                               ('refused', lambda: setattr(self.shim, 'redirect', ('192.0.2.1', 9)))):
            with self.subTest(reason=reason):
                self.tearDown()
                self.setUp()
                change()
                self.assertEqual(self.exchange(), b'origin:hello')
                self.assertEqual(self.flow()['reason'], reason)
                self.assertNotIn('send', self.shim.events)

    def test_a_datagram_cannot_be_sent_to_a_new_remote_host(self):
        self.shim.on_send = lambda remote, data: [(u.POST_SEND, ('192.0.2.1', 9), data)]
        self.assertEqual(self.exchange(), b'origin:hello')
        self.assertEqual(self.flow()['reason'], 'refused')

    def test_silent_or_lost_client_does_not_lose_the_datagram(self):
        self.shim.silent = True
        self.assertEqual(self.exchange(), b'origin:hello')
        self.assertEqual(self.flow()['reason'], 'no_reply')
        self.shim.sock.shutdown(socket.SHUT_RDWR)
        self.until(lambda: not self.relay.channel.connected)
        self.assertEqual(self.exchange(b'two'), b'origin:two')

    def test_client_reconnects_after_a_restart(self):
        self.shim.sock.shutdown(socket.SHUT_RDWR)
        self.until(lambda: not self.relay.channel.connected)
        self.shim = Shim(self.relay.channel.port, self.token)
        self.until(lambda: self.relay.channel.connected)
        self.shim.on_send = lambda remote, data: [(u.POST_SEND, self.proxy.endpoint, data)]
        self.assertEqual(self.exchange(), b'exitlag:hello')

    def test_wrong_token_is_refused(self):
        self.shim.sock.shutdown(socket.SHUT_RDWR)
        self.until(lambda: not self.relay.channel.connected)
        impostor = Shim(self.relay.channel.port, bytes(32))
        time.sleep(.3)
        self.assertFalse(self.relay.channel.connected)
        self.assertEqual(impostor.proof, self.token[:16])
        impostor.sock.close()

    def test_reused_source_port_follows_the_new_destination(self):
        self.assertEqual(self.exchange(), b'origin:hello')
        self.destination = self.proxy.endpoint
        next(iter(self.relay.flows.values())).last_seen -= 5
        self.assertEqual(self.exchange(), b'exitlag:hello')

    def test_quiet_flow_keeps_its_reservation(self):
        reserved = []
        def reserve(identity, ip):
            reserved.append(Reserved(ip))
            return reserved[0].client
        self.reserve = reserve
        self.assertEqual(self.exchange(), b'origin:hello')
        self.until(lambda: len(reserved[0].pulses) >= 3, seconds=6)

    def test_idle_flows_release_their_sockets(self):
        self.assertEqual(self.exchange(), b'origin:hello')
        before = len(os.listdir('/dev/fd'))
        with mock.patch.object(u, 'IDLE_LIMIT', 0):
            self.until(lambda: not self.relay.snapshot()['flows'])
        self.until(lambda: len(os.listdir('/dev/fd')) < before)
        self.assertEqual(self.shim.events[-1], 'closed')

    def test_many_datagrams_arrive_intact_and_in_order(self):
        self.shim.on_send = lambda remote, data: [(u.POST_SEND, self.proxy.endpoint, data)]
        start = time.monotonic()
        for number in range(500):
            data = struct.pack('<I', number) * 300
            self.assertEqual(self.exchange(data), b'exitlag:' + data)
        self.assertLess(time.monotonic() - start, 20)


class Requests(unittest.TestCase):
    def test_datagram_socket_uses_the_exact_reserved_address(self):
        near, far = socket.socketpair()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wildcard, far, \
                mock.patch.object(socket, 'create_connection', return_value=near):
            wildcard.bind(('0.0.0.0', 0))
            local = ('127.0.0.1', wildcard.getsockname()[1])
            far.sendall(struct.pack('<I', 7) + b.address_bytes(local)[:16])
            token = secrets.token_bytes(32)
            reserved = WineSocketAdapter(7, APP, token, 51906).datagrams('127.0.0.1')
            self.assertEqual(b.receive_exact(far, 41), b'EWU1' + token + bytes((127, 0, 0, 1)) + b'U')
            with self.assertRaises(ValueError):
                reserved.send(('192.0.2.1', 9), b'x')
            echo = Echo(b'proxy:')
            reserved.send(echo.endpoint, b'x')
            select.select([reserved], [], [], 2)
            self.assertEqual(reserved.receive(), [(echo.endpoint, b'proxy:x')])
            self.assertEqual(echo.peers, [local])
            reserved.close()
            echo.sock.close()


if __name__ == '__main__':
    unittest.main()
