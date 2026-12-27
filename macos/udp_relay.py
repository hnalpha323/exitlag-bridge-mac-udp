"""UDP routing for the Mac helper, using the shim's separate EXL1 UDP channel.

PF redirects a flow here. The official client sees each datagram through the
same callbacks the Linux backend uses, and decides where it goes. This module
only carries out that decision. Any failure sends the flow to its original
destination instead.
SPDX-License-Identifier: GPL-3.0-only
"""
from collections import deque
from dataclasses import dataclass, field
import hmac
import ipaddress
import os
import select
import socket
import struct
import threading
import time

import bridge as b

CREATED, CONNECT, DATAGRAM, POST, STATE, CLOSED = 0x40, 0x42, 0x44, 0x46, 0x47, 0x48
LIFECYCLE_REQUEST = struct.Struct('<QQIH28s')
LIFECYCLE_REPLY = struct.Struct('<QIIH28sB3s')
CONNECT_REQUEST = struct.Struct('<QQIIH28s28s')
CONNECT_REPLY = struct.Struct('<QIII28sBB2s')
DATAGRAM_REQUEST = struct.Struct('<QQIBBH28s28sIII')
DATAGRAM_REPLY = struct.Struct('<QIIIIBBBB')
POST_RECORD = struct.Struct('<QQIi28sIII')
STATE_RECORD = struct.Struct('<QQIiII')
REPLIES = {CREATED: LIFECYCLE_REPLY, CLOSED: LIFECYCLE_REPLY, CONNECT: CONNECT_REPLY,
           DATAGRAM: DATAGRAM_REPLY}
POST_SEND, POST_RECEIVE = 1, 2
DISABLE_FILTERING = 4
IN, OUT = 1, 2
UNCHANGED, MUTATED, NO_HANDLER = 0, 1, 2
FILTER = 2                      # NF_FILTER: the client wants datagram callbacks
FILTER_AND_CONNECT = 0x12       # The initial flags used by the Linux backend
SHIM_FRAME = 65536              # The shim's receive buffer
MAX_DATAGRAM = SHIM_FRAME - DATAGRAM_REQUEST.size
HELD_LIMIT = 3                  # Seconds a client may hold datagrams with no result
IDLE_LIMIT = 90
MAX_FLOWS = 128
IPC_PORT, PROXY_PORT = 51904, 51905


def loopback(endpoint):
    return ipaddress.IPv4Address(endpoint[0]).is_loopback and endpoint[1] != 0


@dataclass
class Post:
    endpoint_id: int
    api: int
    remote: tuple
    payload: bytes


@dataclass
class Call:
    tag: int
    kind: int
    reply: tuple = None
    posts: list = field(default_factory=list)
    states: list = field(default_factory=list)
    done: threading.Event = field(default_factory=threading.Event)


class Channel:
    """The shim's UDP connection. It permits one callback at a time."""
    def __init__(self, read_token, on_post, port=IPC_PORT):
        self.read_token, self.on_post = read_token, on_post
        self.listener = b.Bridge.listen(port)
        self.port = self.listener.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()        # one outstanding callback
        self.state = threading.Lock()       # sock and call
        self.sock = self.call = None
        self.tag = time.time_ns() // 1000
        self.last_seen = 0
        self.thread = threading.Thread(target=self.serve, daemon=True)

    @property
    def connected(self):
        return self.sock is not None

    def start(self):
        self.thread.start()

    def serve(self):
        while not self.stop_event.is_set():
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self.handshake(sock)
                self.read(sock)
            except (OSError, EOFError, ValueError, struct.error):
                pass
            finally:
                self.drop(sock)

    def handshake(self, sock):
        sock.settimeout(2)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        token = self.read_token()
        # The shim checks this half first, so it never gives the full token to
        # another local process that took the port.
        sock.sendall(token[:16])
        kind, payload = b.receive_frame(sock)
        if kind != b.HELLO_MSG or len(payload) != b.HELLO.size:
            raise ValueError('Expected HELLO')
        version, _, _, proof = b.HELLO.unpack(payload)
        if version != b.VERSION or not hmac.compare_digest(proof, token):
            raise ValueError('UDP channel authentication failed')
        b.send_frame(sock, b.ACK_MSG, b.ACK.pack(b.VERSION, os.getpid(), 0))
        with self.state:
            self.sock, self.last_seen = sock, time.monotonic()

    def read(self, sock):
        next_ping = 0
        while not self.stop_event.is_set() and self.sock is sock:
            now = time.monotonic()
            if now >= next_ping:
                # The shim closes the connection after five silent seconds.
                with self.state:
                    b.send_frame(sock, b.PING)
                next_ping = now + 2
            if now - self.last_seen > 8:
                raise ValueError('The shim stopped responding')
            if not select.select([sock], [], [], .5)[0]:
                continue
            kind, data = b.receive_frame(sock)
            self.last_seen = time.monotonic()
            if kind == b.PONG and not data:
                continue
            if kind == POST:
                self.receive_post(data)
            elif kind == STATE:
                tag, endpoint_id, api, status, _, length = STATE_RECORD.unpack_from(data)
                if len(data) != STATE_RECORD.size + length:
                    raise ValueError('Invalid UDP state record')
                call = self.call
                if call and tag == call.tag and status == 0:
                    call.states.append(api)
            else:
                self.receive_reply(kind, data)

    def receive_post(self, data):
        tag, endpoint_id, api, status, remote, _, options, length = POST_RECORD.unpack_from(data)
        if len(data) != POST_RECORD.size + options + length:
            raise ValueError('Invalid UDP post')
        if status != 0 or api not in (POST_SEND, POST_RECEIVE):
            return
        post = Post(endpoint_id, api, b.parse_address(remote), data[POST_RECORD.size + options:])
        call = self.call
        if tag == 0:
            self.on_post(post)          # Sent by another client thread
        elif call and tag == call.tag:
            call.posts.append(post)

    def receive_reply(self, kind, data):
        call = self.call
        # A reply can arrive after its caller timed out. Tags identify those.
        layout = REPLIES.get(kind - 1)
        if layout is None or len(data) != layout.size:
            raise ValueError('Unexpected UDP reply')
        reply = layout.unpack(data)
        if call and kind == call.kind + 1 and reply[0] == call.tag:
            call.reply = reply
            call.done.set()

    def request(self, kind, build, timeout=.3):
        """Return the completed call, or None when the client gave no answer."""
        with self.lock:
            self.tag += 1
            call = Call(self.tag, kind)
            with self.state:
                sock = self.sock
                if sock is None:
                    return None
                self.call = call
                try:
                    b.send_frame(sock, kind, build(call.tag))
                except (OSError, ValueError):
                    self.call = None
                    sock.close()
                    return None
            call.done.wait(timeout)
            self.call = None
            return call if call.reply else None

    def drop(self, sock):
        with self.state:
            if self.sock is sock:
                self.sock = None
            call = self.call
        if call:
            call.done.set()
        sock.close()

    def close(self):
        self.stop_event.set()
        self.listener.close()
        sock = self.sock
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.thread.is_alive():
            self.thread.join(timeout=2)


class Flow(threading.Thread):
    """One application socket talking to one destination."""
    def __init__(self, relay, source, original):
        super().__init__(daemon=True)
        self.relay, self.source, self.original = relay, source, original
        self.endpoint_id = relay.next_id()
        self.pid, self.identity = 0, ''
        self.queue = deque(maxlen=512)
        self.waker, self.wake = socket.socketpair()
        self.waker.setblocking(False)
        self.wake.setblocking(False)
        self.direct = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.direct.setblocking(False)
        self.reserved = None            # Wine-owned socket announced to the client
        self.target = original          # Changed only by a redirect at connect time
        self.mode = 'starting'          # callbacks, unfiltered or direct
        self.reason = None
        self.held_since = None
        self.sent_direct = self.received_direct = 0
        self.sent_relay = self.received_relay = 0
        self.created = self.last_seen = time.monotonic()
        self.closing = False

    def put(self, item):
        self.queue.append(item)
        try:
            self.waker.send(b'x')
        except OSError:
            pass                        # Already awake, or closed

    def run(self):
        try:
            self.prepare()
            while not self.closing and not self.relay.stop_event.is_set():
                watched = [self.wake, self.direct] + ([self.reserved] if self.reserved else [])
                ready = select.select(watched, [], [], .5)[0]
                if self.wake in ready:
                    try:
                        self.wake.recv(4096)
                    except BlockingIOError:
                        pass
                while self.queue and not self.closing:
                    kind, value = self.queue.popleft()
                    self.outgoing(value) if kind == 'data' else self.carry_out(value)
                if self.direct in ready:
                    self.incoming_direct()
                if self.reserved and self.reserved in ready:
                    self.incoming_relay()
                now = time.monotonic()
                if self.reserved and now - self.reserved.kept > 1.5:
                    self.keep_reservation()
                if self.held_since and now - self.held_since > HELD_LIMIT:
                    self.go_direct('held')
                if now - self.last_seen > IDLE_LIMIT:
                    break
        except OSError:
            self.relay.count('errors')
        finally:
            self.finish()

    def prepare(self):
        self.direct.connect(self.original)
        self.pid, self.identity = self.relay.owner(self.source, self.original)
        if not self.identity:
            return self.go_direct('other_app')
        if not self.relay.channel.connected:
            return self.go_direct('no_client')
        try:
            self.reserved = self.relay.reserve(self.identity, self.source[0])
        except (OSError, EOFError, ValueError, struct.error):
            return self.go_direct('no_companion')
        local = b.address_bytes(self.reserved.local)
        # The shim finds the companion's Windows process from this socket. A
        # zero PID means an unrecognized owner is never given an identity.
        call = self.relay.channel.request(CREATED, lambda tag: LIFECYCLE_REQUEST.pack(
            tag, self.endpoint_id, 0, 2, local))
        if not call:
            return self.go_direct('no_reply')
        self.announced = True
        if call.reply[1] == NO_HANDLER or call.reply[2] != self.reserved.pid:
            return self.go_direct('unrecognized')
        call = self.relay.channel.request(CONNECT, lambda tag: CONNECT_REQUEST.pack(
            tag, self.endpoint_id, 0, FILTER_AND_CONNECT, 2, local, b.address_bytes(self.original)))
        if not call:
            return self.go_direct('no_reply')
        _, verdict, _, flags, remote, _, moved, _ = call.reply
        if verdict == MUTATED and moved:
            target = b.parse_address(remote)
            if target != self.original:
                if not loopback(target):
                    return self.go_direct('refused')
                self.target = target
        self.mode = 'callbacks' if flags & FILTER else 'unfiltered'

    announced = False

    def go_direct(self, reason):
        """Final for this flow. A server cannot follow a source change midway."""
        if self.mode != 'direct':
            self.mode, self.reason = 'direct', reason
            self.held_since = None
            self.relay.count('fallback_' + reason)
            self.release()

    def release(self):
        if self.announced:
            self.announced = False
            local = b.address_bytes(self.reserved.local)
            self.relay.channel.request(CLOSED, lambda tag: LIFECYCLE_REQUEST.pack(
                tag, self.endpoint_id, 0, 2, local))
        if self.reserved:
            self.reserved.close()
            self.reserved = None

    def callback(self, direction, remote, payload):
        local = b.address_bytes(self.reserved.local)
        return self.relay.channel.request(DATAGRAM, lambda tag: DATAGRAM_REQUEST.pack(
            tag, self.endpoint_id, 0, direction, 0, 2, local, b.address_bytes(remote),
            0, 0, len(payload)) + payload)

    def outgoing(self, payload):
        self.last_seen = time.monotonic()
        if self.mode == 'direct':
            return self.send_direct(payload)
        if self.mode == 'unfiltered':
            return self.send(self.target, payload)
        if len(payload) > MAX_DATAGRAM:
            self.go_direct('oversized')
            return self.send_direct(payload)
        call = self.callback(OUT, self.target, payload)
        if not call:
            self.go_direct('no_reply')
            return self.send_direct(payload)
        if call.reply[1] == NO_HANDLER:
            return self.send(self.target, payload)
        if DISABLE_FILTERING in call.states:
            self.mode = 'unfiltered'
        if call.posts:
            for post in call.posts:
                if post.api == POST_SEND and not self.allowed(post.remote):
                    self.go_direct('refused')
                    return self.send_direct(payload)
            for post in call.posts:
                self.carry_out(post)
        elif self.mode == 'unfiltered':
            self.send(self.target, payload)
        else:
            # The client took the datagram without passing it on. It may be
            # carrying it to a relay itself, so wait for a result before
            # deciding that the flow is stuck.
            self.sent_relay += len(payload)
            self.held_since = self.held_since or time.monotonic()

    def allowed(self, remote):
        # The same limit as TCP: the client's local proxy, or no change.
        return remote == self.original or loopback(remote)

    def carry_out(self, post):
        """Apply one nf_udpPostSend or nf_udpPostReceive from the client."""
        if self.mode == 'direct':
            return
        self.held_since = None
        if post.api == POST_RECEIVE:
            self.received_relay += len(post.payload)
            self.relay.deliver(self.source, post.payload)
        elif self.allowed(post.remote):
            self.send(post.remote, post.payload)
        else:
            self.go_direct('refused')

    def send(self, remote, payload):
        if remote == self.original:
            return self.send_direct(payload)
        try:
            self.reserved.send(remote, payload)
            self.sent_relay += len(payload)
        except (OSError, ValueError):
            self.go_direct('no_companion')
            self.send_direct(payload)

    def keep_reservation(self):
        try:
            self.reserved.keep()
        except OSError:
            self.go_direct('no_companion')

    def send_direct(self, payload):
        try:
            self.direct.send(payload)
            self.sent_direct += len(payload)
        except OSError:
            pass                        # The same loss an application would see

    def incoming_direct(self):
        for _ in range(64):
            try:
                payload = self.direct.recv(65535)
            except OSError:
                return                  # Drained, or an ICMP error
            self.last_seen = time.monotonic()
            self.received_direct += len(payload)
            self.incoming(self.original, payload)

    def incoming_relay(self):
        try:
            packets = self.reserved.receive()
        except (OSError, EOFError, ValueError):
            return self.go_direct('no_companion')
        for remote, payload in packets:
            self.last_seen = time.monotonic()
            self.received_relay += len(payload)
            self.incoming(remote, payload)

    def incoming(self, remote, payload):
        if self.mode == 'callbacks' and len(payload) <= MAX_DATAGRAM:
            call = self.callback(IN, remote, payload)
            posts = [post for post in call.posts if post.api == POST_RECEIVE] if call else []
            for post in posts:
                self.relay.deliver(self.source, post.payload)
            if not call:
                self.go_direct('no_reply')
            if posts:
                return
        # Linux also delivers a reply the client did not repost.
        self.relay.deliver(self.source, payload)

    def finish(self):
        self.closing = True
        self.release()
        for sock in (self.direct, self.wake, self.waker):
            sock.close()
        self.relay.forget(self)

    def snapshot(self):
        return dict(pid=self.pid, mode=self.mode, reason=self.reason,
                    destination_port=self.original[1],
                    sent_direct=self.sent_direct, received_direct=self.received_direct,
                    sent_relay=self.sent_relay, received_relay=self.received_relay)


class UdpRelay:
    """Receives redirected datagrams on loopback and runs one Flow per socket."""
    def __init__(self, *, owner, reserve, read_token, original, ipc_port=IPC_PORT,
                 proxy_port=PROXY_PORT):
        self.owner, self.reserve, self.original = owner, reserve, original
        self.stop_event = threading.Event()
        self.flows, self.lock = {}, threading.Lock()
        self.counters = {}
        self.last_id = (1 << 60) | (time.time_ns() // 1000)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            self.sock.bind(('127.0.0.1', proxy_port))
            self.sock.settimeout(.5)
            self.endpoint = self.sock.getsockname()
            self.channel = Channel(read_token, self.on_post, ipc_port)
        except BaseException:
            self.sock.close()
            raise
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self):
        self.channel.start()
        self.thread.start()

    def count(self, name):
        with self.lock:
            self.counters[name] = self.counters.get(name, 0) + 1

    def next_id(self):
        # Called only by the receiving thread.
        self.last_id += 1
        return self.last_id

    def run(self):
        while not self.stop_event.is_set():
            try:
                payload, source = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.stop_event.is_set():
                    return
                continue
            try:
                self.dispatch(payload, source)
            except OSError:
                # Without the original destination there is nowhere to send it.
                self.count('errors')

    def dispatch(self, payload, source):
        with self.lock:
            flow = self.flows.get(source)
        # A new socket can reuse a quiet port for another destination.
        if flow and time.monotonic() - flow.last_seen > 1 and (
                self.original(source, self.endpoint) != flow.original):
            flow.closing = True
            self.forget(flow)
            flow = None
        if flow is None or flow.closing:
            original = self.original(source, self.endpoint)
            with self.lock:
                full = len(self.flows) >= MAX_FLOWS
            if full:
                return self.count('errors')
            flow = Flow(self, source, original)
            with self.lock:
                self.flows[source] = flow
            self.count('accepted')
            flow.start()
        flow.put(('data', payload))

    def on_post(self, post):
        with self.lock:
            flow = next((f for f in self.flows.values() if f.endpoint_id == post.endpoint_id), None)
        if flow:
            flow.put(('post', post))

    def deliver(self, source, payload):
        try:
            self.sock.sendto(payload, source)
        except OSError:
            self.count('errors')

    def forget(self, flow):
        with self.lock:
            if self.flows.get(flow.source) is flow:
                del self.flows[flow.source]

    def snapshot(self):
        with self.lock:
            flows, counters = list(self.flows.values()), dict(self.counters)
        details = [flow.snapshot() for flow in flows]
        return dict(client_connected=self.channel.connected, flows=details, counters=counters,
                    relayed=sum(bool(f['sent_relay']) for f in details),
                    relayed_both_ways=sum(bool(f['sent_relay'] and f['received_relay']) for f in details),
                    direct=sum(bool(f['sent_direct']) and not f['sent_relay'] for f in details))

    def endpoints(self):
        with self.lock:
            return {(f.source[0], f.original[0]) for f in self.flows.values()}

    def close(self):
        self.stop_event.set()
        with self.lock:
            flows = list(self.flows.values())
        for flow in flows:
            flow.join(timeout=2)
        self.channel.close()
        self.sock.close()
        if self.thread.is_alive():
            self.thread.join(timeout=2)
