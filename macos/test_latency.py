"""Latency comparison against loopback servers with known delays."""
import socket
import statistics
import threading
import time
import unittest
from unittest import mock

import auto_common
import latency
from apps import App

CONFIRM = bytes.fromhex('030000130ed000001234000200080002000000')
APP = App('app51906', '/bin/rdp', 'C:\\rdp.exe', 51906, (3389,), (), True)


class Server:
    """Accepts, optionally spends time connecting onward, then answers late."""
    def __init__(self, delay, setup=0, answer=CONFIRM):
        self.delay, self.setup, self.answer, self.received = delay, setup, answer, []
        self.held = []          # Real delays. A busy machine sleeps longer than asked.
        self.sock = socket.create_server(('127.0.0.1', 0))
        self.endpoint = self.sock.getsockname()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        with client:
            time.sleep(self.setup)
            data = client.recv(100)
            if data:
                start = time.perf_counter()
                self.received.append(data)
                time.sleep(self.delay)
                self.held.append((time.perf_counter() - start) * 1000)
                client.sendall(self.answer)


class Monitor(unittest.TestCase):
    def setUp(self):
        for name, value in (('SETTLE', .1), ('INTERVAL', .05), ('TIMEOUT', .5)):
            patch = mock.patch.object(latency, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_checks(self, origin, relay, relayed=True, routed=True, count=4):
        monitor = latency.LatencyMonitor(
            lambda *_: (socket.create_connection(relay.endpoint, timeout=1), routed))
        self.addCleanup(monitor.close)
        monitor.update((1, APP.identity, origin.endpoint, relayed))
        deadline = time.monotonic() + 20
        while monitor.snapshot()['direct']['checks'] < count and time.monotonic() < deadline:
            time.sleep(.02)
        return monitor

    def test_both_paths_are_timed_the_same_way(self):
        # Time the proxy spends reaching the server must not count.
        origin, relay = Server(.12), Server(.04, setup=.3)
        with mock.patch.object(latency, 'SETTLE', .5):
            result = self.run_checks(origin, relay).snapshot()
        self.assertEqual(result['state'], 'measuring')
        for name, server in (('direct', origin), ('relay', relay)):
            measured = result[name]['latency_ms']
            self.assertGreaterEqual(measured, min(server.held) - 1)
            self.assertLess(measured - statistics.median(server.held), 100)
        self.assertEqual(set(origin.received + relay.received), {latency.HELLO})

    def test_unrouted_session_never_shows_a_relay_number(self):
        relay = Server(0)
        result = self.run_checks(Server(0), relay, relayed=False).snapshot()
        self.assertEqual((result['state'], result['relay']['checks'], relay.received), ('not_routed', 0, []))
        result = self.run_checks(Server(0), relay, routed=False).snapshot()
        self.assertEqual((result['relay']['checks'], relay.received), (0, []))

    def test_silent_and_non_rdp_servers_count_as_failed(self):
        result = self.run_checks(Server(0, answer=b'SSH-2.0-example'), Server(2), count=2).snapshot()
        self.assertEqual(result['direct']['failed'], result['direct']['checks'])
        self.assertIsNone(result['direct']['latency_ms'])
        self.assertGreater(result['relay']['failed'], 0)

    def test_switching_off_or_disconnecting_stops_contact(self):
        origin = Server(0)
        monitor = self.run_checks(origin, Server(0), count=2)
        monitor.update(None)
        time.sleep(.4)
        seen = len(origin.received)
        time.sleep(.4)
        self.assertEqual(len(origin.received), seen)
        self.assertEqual(monitor.snapshot(), {'state': 'waiting_session'})


class Selection(unittest.TestCase):
    def test_only_live_rdp_sessions_are_checked(self):
        flow = dict(active=True, pid=5, original='198.51.100.7:3389', relay=True)
        other = App('x', '/bin/x', 'C:\\x.exe', 51907, (8080,))
        found = latency.session_target(dict(flows=[flow]), [APP, other])
        self.assertEqual(found, (5, APP.identity, ('198.51.100.7', 3389), True))
        for change in (dict(active=False), dict(pid=0), dict(original='198.51.100.7:8080')):
            self.assertIsNone(latency.session_target(dict(flows=[dict(flow, **change)]), [APP, other]))

    def test_control_accepts_only_a_boolean_choice(self):
        base = dict(version=1, epoch='e', run=True)
        self.assertTrue(auto_common.valid_request(base, 'e'))
        self.assertTrue(auto_common.valid_request(dict(base, measure=True), 'e'))
        for extra in (dict(measure='yes'), dict(measure=1), dict(server='198.51.100.7')):
            self.assertFalse(auto_common.valid_request(dict(base, **extra), 'e'))


if __name__ == '__main__':
    unittest.main()
