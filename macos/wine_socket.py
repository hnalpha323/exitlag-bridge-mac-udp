"""Authenticated local Winsock adapter; no administrator or game credentials."""
import json
import os
import socket
import stat
import struct
import time
from bridge import address_bytes, parse_address, receive_exact

# One loopback port per application. 51900 and 51901 serve TCP routing on the
# Mac, and 51904 and 51905 serve UDP routing. The Linux package uses this file.
WOW_PORTS = {'era': 51902, 'forever': 51903}
EXTRA_PORTS = range(51906, 51914)
COMPANION_PORTS = frozenset((*WOW_PORTS.values(), *EXTRA_PORTS))


class DatagramSocket:
    """A native socket on a UDP port that the Wine companion reserves.

    The client identifies a flow by its Wine-owned socket. Wine binds that
    socket to every address, so sending from it would reach the client's proxy
    from 127.0.0.1 instead of the address the client was told. This one binds
    the exact address and shares the port. More specific sockets receive first.
    """
    def __init__(self, channel, local, pid):
        self.channel, self.local, self.pid = channel, local, pid
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(local)
            self.sock.setblocking(False)
            channel.settimeout(2)
            self.keep()
        except BaseException:
            self.close()
            raise

    def fileno(self):
        return self.sock.fileno()

    def keep(self):
        """The companion releases a port after five seconds without this."""
        self.channel.sendall(b'U')
        self.kept = time.monotonic()

    def send(self, remote, payload):
        if remote[0].split('.')[0] != '127' or not remote[1]:
            raise ValueError('Expected a loopback destination')
        self.sock.sendto(payload, remote)

    def receive(self):
        """Return the datagrams that have arrived from loopback."""
        packets = []
        while len(packets) < 64:
            try:
                payload, remote = self.sock.recvfrom(65535)
            except BlockingIOError:
                break
            except ConnectionError:
                continue                # An ICMP port error
            if remote[0].split('.')[0] == '127':
                packets.append((remote, payload))
        return packets

    def close(self):
        self.sock.close()
        self.channel.close()


class WineSocketAdapter:
    def __init__(self, pid, identity, token, port=51902):
        self.pid, self.identity, self.token, self.port = pid, identity, token, port

    @classmethod
    def load(cls, path, uid, identities, expected_port=51902):
        if uid is None or uid < 500:
            raise ValueError("A companion must belong to the game user")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                    or info.st_mode & 0o077 or info.st_size > 4096):
                raise ValueError("Companion configuration must be private and owned by the game user")
            config = json.loads(source.read(4097))
        token = bytes.fromhex(config["token"])
        if (expected_port not in COMPANION_PORTS or config.get("version") != 1 or config.get("port") != expected_port
                or type(config.get("pid")) is not int or not 0 < config["pid"] < 2**32
                or config.get("identity") not in identities or len(token) != 32):
            raise ValueError("Invalid companion configuration")
        return cls(config["pid"], config["identity"], token, expected_port)

    def reserve(self, source_ip, *, udp=False):
        """Keep the authenticated channel open as long as its socket is needed."""
        channel = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            channel.sendall((b"EWU1" if udp else b"EWS1") + self.token + socket.inet_aton(source_ip))
            response = receive_exact(channel, 20)
            if struct.unpack("<I", response[:4])[0] != self.pid:
                raise ValueError("Companion process changed")
            local = parse_address(response[4:] + bytes(12))
            if local[0] != source_ip or not local[1]:
                raise ValueError("Companion returned an invalid source endpoint")
            return channel, local
        except BaseException:
            channel.close()
            raise

    def datagrams(self, source_ip):
        channel, local = self.reserve(source_ip, udp=True)
        return DatagramSocket(channel, local, self.pid)

    def connect(self, bridge, native_pid, identity, source_ip, original):
        if not native_pid or identity != self.identity:
            return socket.create_connection(original, timeout=5), False
        channel, local = self.reserve(source_ip)
        try:
            target = bridge.select_route(self.pid, identity, local, original)
            if target == original:
                channel.close()
                return socket.create_connection(original, timeout=5), False
            if target[0].split(".")[0] != "127" or not target[1]:
                raise ValueError("Companion redirect must be loopback")
            channel.sendall(address_bytes(target)[:16])
            if struct.unpack("<I", receive_exact(channel, 4))[0] != 1:
                raise OSError("Companion could not open the ExitLag relay")
            return channel, True
        except BaseException:
            channel.close()
            raise


class ReloadingWineSocketAdapter:
    """Load the current game companion per flow, including after WoW restarts.

    The bridge can be ready before the native game launches. A short bounded
    wait lets its user-owned companion finish starting for the first flow.
    """
    def __init__(self, path, uid, identities, wait=4):
        self.path, self.uid, self.identities, self.wait = path, uid, tuple(identities), wait

    def connect(self, bridge, native_pid, identity, source_ip, original):
        if not native_pid or identity not in self.identities:
            return socket.create_connection(original, timeout=5), False
        return self._retry(identity, bridge.stop_event, lambda adapter: adapter.connect(
            bridge, native_pid, identity, source_ip, original))

    def datagrams(self, identity, source_ip, stop_event):
        return self._retry(identity, stop_event, lambda adapter: adapter.datagrams(source_ip))

    def _retry(self, identity, stop_event, use):
        path, port = self.path[identity] if isinstance(self.path, dict) else (self.path, 51902)
        deadline = time.monotonic() + self.wait
        while True:
            try:
                return use(WineSocketAdapter.load(path, self.uid, [identity], port))
            except (OSError, ValueError, KeyError, TypeError, EOFError, struct.error):
                if time.monotonic() >= deadline or stop_event.wait(.1):
                    raise OSError("The game socket companion is unavailable")
