"""Applications the Mac helper may route, and the ports it watches for them.

WoW keeps its two fixed entries in games.auto.map. Other applications come from
apps.default.map, then from an optional file only an administrator can change.
SPDX-License-Identifier: GPL-3.0-only
"""
from dataclasses import dataclass
import os
from pathlib import Path
import plistlib
import re
import stat

from bridge import load_identities

LOCAL_MAP = Path('/Library/Application Support/ExitLag Bridge/apps.map')
APP_FOLDERS = (Path('/Applications'), Path('/Applications/Utilities'))
# 51900 and 51901 serve TCP routing. 51904 and 51905 serve UDP routing.
WOW_PORTS = {'era': 51902, 'forever': 51903}
EXTRA_PORTS = range(51906, 51914)
COMPANION_PORTS = frozenset((*WOW_PORTS.values(), *EXTRA_PORTS))
# Name resolution, addressing and time must never depend on this helper.
RESERVED = {53, 67, 68, 123, 137, 138, 5353, *range(51900, 51920)}


@dataclass(frozen=True)
class App:
    name: str
    native: str
    identity: str
    port: int
    tcp: tuple = ()
    udp: tuple = ()

    @property
    def config(self):
        return f'auto-companion-{self.name}.json'

    @property
    def label(self):
        return {'era': 'Classic Era', 'forever': 'Forever'}.get(self.name, Path(self.native).name)


def parse_ports(text):
    if text == 'off':
        return None
    found = {'tcp': set(), 'udp': set()}
    for item in text.split(','):
        match = re.fullmatch(r'(tcp|udp):([0-9]{1,5})', item.strip())
        if not match or not 0 < int(match[2]) < 65536 or int(match[2]) in RESERVED:
            raise ValueError('Unsupported port: ' + item.strip())
        found[match[1]].add(int(match[2]))
    if len(found['tcp']) > 16 or len(found['udp']) > 16:
        raise ValueError('An application can use at most 16 ports per protocol')
    return tuple(sorted(found['tcp'])), tuple(sorted(found['udp']))


def parse(text):
    """Return {source: (identity, ports)}. Any malformed line rejects the file."""
    entries = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t')
        if len(fields) != 3:
            raise ValueError(f'Expected three Tab-separated fields on line {number}')
        source, identity, ports = (field.strip() for field in fields)
        if not (re.fullmatch(r'bundle:[A-Za-z0-9.-]{3,155}', source) or source.startswith('/')):
            raise ValueError(f'Expected an absolute path or bundle:ID on line {number}')
        parts = identity.split('\\')
        if (len(parts) < 2 or parts[0].upper() != 'C:' or not parts[-1].lower().endswith('.exe')
                or any(p in ('', '.', '..') or re.search(r'[\x00-\x1f/:*?"<>|]', p) for p in parts[1:])):
            raise ValueError(f'Expected a Windows path such as C:\\App\\app.exe on line {number}')
        if source in entries:
            raise ValueError(f'Duplicate application on line {number}')
        entries[source] = identity, parse_ports(ports)
    return entries


def read_local(path=LOCAL_MAP, owner=0):
    """The privileged helper trusts this file, so an ordinary user must not own it."""
    try:
        parent = path.parent.lstat()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ''
    with os.fdopen(fd, encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner or parent.st_mode & 0o022
                or not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError('apps.map and its folder must be writable by the administrator only')
        return stream.read(16385)


def bundle_executable(identifier, folders=APP_FOLDERS):
    """Find an installed app by the identifier in its own Info.plist."""
    matches = []
    for folder in folders:
        for app in sorted(folder.glob('*.app')):
            try:
                with (app / 'Contents/Info.plist').open('rb') as stream:
                    info = plistlib.load(stream)
                if info.get('CFBundleIdentifier') == identifier:
                    matches.append((app / 'Contents/MacOS' / info['CFBundleExecutable']).resolve(strict=True))
            except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
                continue
    if len(matches) > 1:
        raise ValueError('More than one installed app uses ' + identifier + '. Use its full path instead')
    return str(matches[0]) if matches else None


def load_apps(wow_map, default_map, *, local=read_local, resolve=bundle_executable, log=print):
    apps = []
    for native, identity in load_identities(wow_map).items():
        name = 'forever' if '/_forever_/' in native else 'era'
        apps.append(App(name, native, identity, WOW_PORTS[name]))
    entries = parse(Path(default_map).read_text(encoding='utf-8'))
    try:
        entries.update(parse(local()))
    except (OSError, ValueError) as error:
        # A bad local file must not take WoW or the default entries down.
        log('Ignored apps.map: ' + str(error), flush=True)
    ports = iter(EXTRA_PORTS)
    natives = {app.native for app in apps}
    identities = {app.identity.lower() for app in apps}
    for source, (identity, allowed) in entries.items():
        if allowed is None:
            continue
        try:
            native = resolve(source[7:]) if source.startswith('bundle:') else str(Path(source).resolve())
        except ValueError as error:
            log(str(error), flush=True)
            continue
        if native is None:
            continue  # Not installed.
        port = next(ports, None)
        if port is None or native in natives or identity.lower() in identities:
            log('Skipped a duplicate or excess application: ' + source, flush=True)
            continue
        natives.add(native)
        identities.add(identity.lower())
        apps.append(App(f'app{port}', native, identity, port, *allowed))
    return apps
