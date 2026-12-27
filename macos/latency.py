"""Optional comparison of an RDP server's response time, direct and relayed.

A ping cannot travel through the client's TCP proxy, and connecting only
reaches the proxy on this Mac. Each check therefore sends the first message of
an RDP connection and times the server's answer. It never signs in.
SPDX-License-Identifier: GPL-3.0-only
"""
from collections import deque
import socket
import statistics
import struct
import threading
import time

INTERVAL = 15
WINDOW = 20                 # Five minutes of checks
TIMEOUT = 5
SETTLE = 1                  # Let the proxy finish connecting to the server
# TPKT and X.224 Connection Request, offering TLS and CredSSP.
HELLO = bytes.fromhex('030000130ee000000000000100080003000000')


def response_time(sock):
    """Milliseconds from the first RDP message to a valid answer."""
    sock.settimeout(TIMEOUT)
    if sock.family == socket.AF_INET:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    time.sleep(SETTLE)
    start = time.perf_counter()
    sock.sendall(HELLO)
    answer = sock.recv(64)
    elapsed = (time.perf_counter() - start) * 1000
    # 0xD0 is the X.224 Connection Confirm.
    if len(answer) < 6 or answer[0] != 3 or answer[5] != 0xD0:
        raise ValueError('The server did not answer as an RDP server')
    return elapsed


class Series:
    def __init__(self):
        self.values = deque(maxlen=WINDOW)      # None marks a failed check

    def summary(self):
        times = [value for value in self.values if value is not None]
        steps = [abs(b - a) for a, b in zip(times, times[1:])]
        return dict(checks=len(self.values), failed=len(self.values) - len(times),
                    latency_ms=round(statistics.median(times), 1) if times else None,
                    jitter_ms=round(statistics.mean(steps), 1) if steps else None)


class LatencyMonitor:
    """Runs only while enabled and while a routed app is connected by RDP."""
    def __init__(self, connect_relay, connect_direct=None):
        # connect_relay(pid, identity, source_ip, server) returns (socket, relayed).
        self.connect_relay = connect_relay
        self.connect_direct = connect_direct or (
            lambda server: socket.create_connection(server, timeout=TIMEOUT))
        self.lock = threading.Lock()
        self.wake, self.stop_event = threading.Event(), threading.Event()
        self.target = self.thread = None
        self.reset()

    def reset(self):
        self.direct, self.relay = Series(), Series()

    def update(self, target):
        """target is None, or (pid, identity, server, relayed) for a live session."""
        with self.lock:
            if (self.target and self.target[2]) != (target and target[2]):
                self.reset()
                self.wake.set()
            elif target and target[3] and not self.target[3]:
                self.wake.set()
            self.target = target
        if target and self.thread is None:
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()

    def run(self):
        while not self.stop_event.is_set():
            self.wake.clear()
            with self.lock:
                target = self.target
            if target:
                self.check(target)
            self.wake.wait(INTERVAL if target else 1)

    def check(self, target):
        pid, identity, server, relayed = target
        self.measure(server, 'direct', lambda: (self.connect_direct(server), True))
        # Without a relay for the session itself, there is nothing to compare.
        if relayed and not self.stop_event.is_set():
            self.measure(server, 'relay', lambda: self.connect_relay(
                pid, identity, source_address(server), server))

    def measure(self, server, name, connect):
        value = None
        try:
            sock, valid = connect()
            with sock:
                if not valid:
                    return              # The client gave this check no route.
                value = response_time(sock)
        except (OSError, EOFError, ValueError, struct.error):
            pass
        with self.lock:
            if self.target and self.target[2] == server:
                getattr(self, name).values.append(value)

    def snapshot(self):
        with self.lock:
            if self.target is None:
                return dict(state='waiting_session')
            return dict(state='measuring' if self.target[3] else 'not_routed',
                        direct=self.direct.summary(), relay=self.relay.summary())

    def close(self):
        self.stop_event.set()
        self.wake.set()
        if self.thread:
            self.thread.join(timeout=2)


def source_address(server):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(server)           # Selects a route. Sends nothing.
        return probe.getsockname()[0]


def session_target(snapshot, apps):
    """The newest live RDP connection. Other protocols must not get this message."""
    rdp = {port: app.identity for app in apps if app.rdp for port in app.tcp}
    for flow in reversed(snapshot.get('flows', ())):
        if flow.get('active') and flow.get('pid') and 'relay' in flow:
            host, _, port = flow.get('original', '').rpartition(':')
            if port.isdecimal() and int(port) in rdp:
                return flow['pid'], rdp[int(port)], (host, int(port)), flow['relay']
    return None
