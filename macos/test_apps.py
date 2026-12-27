"""Application matching rules. Uses temporary app bundles only."""
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import apps
import companion
from pf_plan import make_rules

HERE = Path(__file__).resolve().parent


class Matching(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()

    def bundle(self, name, identifier):
        contents = self.folder / f'{name}.app/Contents'
        (contents / 'MacOS').mkdir(parents=True)
        (contents / 'MacOS' / name).write_text('')
        with (contents / 'Info.plist').open('wb') as out:
            plistlib.dump(dict(CFBundleIdentifier=identifier, CFBundleExecutable=name), out)
        return str(contents / 'MacOS' / name)

    def load(self, local='', notes=None):
        return apps.load_apps(HERE / 'games.auto.map', HERE / 'apps.default.map', local=lambda: local,
                              resolve=lambda b: apps.bundle_executable(b, (self.folder,)),
                              log=lambda text, **_: (notes if notes is not None else []).append(text))

    def test_remote_desktop_is_recognized_by_bundle_without_local_changes(self):
        self.assertEqual([a.name for a in self.load()], ['era', 'forever'])
        native = self.bundle('Windows App', 'com.microsoft.rdc.macos')
        self.bundle('Unrelated', 'com.example.other')
        rdp = self.load()[-1]
        self.assertEqual((rdp.native, rdp.tcp, rdp.udp), (native, (3389,), (3389, 3391)))
        self.assertIn(rdp.port, companion.COMPANION_PORTS)

    def test_local_file_overrides_adds_and_disables(self):
        self.bundle('Windows App', 'com.microsoft.rdc.macos')
        path = r'C:\Windows\System32\mstsc.exe'
        override = f'bundle:com.microsoft.rdc.macos\t{path}\ttcp:5684,udp:5684\n'
        self.assertEqual(self.load(override)[-1].udp, (5684,))
        self.assertEqual(len(self.load(f'bundle:com.microsoft.rdc.macos\t{path}\toff\n')), 2)
        extra = self.load('/opt/tool/bin/tool\tC:\\Tool\\tool.exe\tudp:5000\n')
        self.assertEqual((extra[-1].native, extra[-1].tcp, extra[-1].udp), ('/opt/tool/bin/tool', (), (5000,)))
        self.assertEqual(len({a.port for a in extra}), 4)

    def test_malformed_local_file_keeps_the_defaults(self):
        self.bundle('Windows App', 'com.microsoft.rdc.macos')
        for line in ('/bin/x C:\\x.exe tcp:1', '/bin/x\tC:\\x.exe\tudp:53', '/bin/x\tC:\\x.exe\ttcp:70000',
                     '/bin/x\tC:\\..\\x.exe\ttcp:80', 'relative\tC:\\x.exe\ttcp:80', '/bin/x\tD:\\x.exe\ttcp:80',
                     '/bin/x\tC:\\x.exe\ttcp:51900'):
            notes = []
            with self.subTest(line=line):
                self.assertEqual(len(self.load(line, notes)), 3)
                self.assertEqual(len(notes), 1)

    def test_two_copies_of_an_app_are_ambiguous(self):
        self.bundle('One', 'com.microsoft.rdc.macos')
        self.bundle('Two', 'com.microsoft.rdc.macos')
        notes = []
        self.assertEqual(len(self.load(notes=notes)), 2)
        self.assertIn('More than one', notes[0])

    def test_local_file_must_be_protected(self):
        path = self.folder / 'apps.map'
        self.assertEqual(apps.read_local(path), '')
        path.write_text('# ok\n')
        path.chmod(0o644)
        self.folder.chmod(0o755)
        self.assertEqual(apps.read_local(path, owner=os.getuid()), '# ok\n')
        with self.assertRaises(ValueError):
            apps.read_local(path)       # An ordinary user owns this one.
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            apps.read_local(path, owner=os.getuid())
        path.unlink()
        path.symlink_to('/etc/hosts')
        with self.assertRaises(OSError):
            apps.read_local(path, owner=os.getuid())

    def test_companion_reuses_prefix_folders_and_never_enters_the_client(self):
        (self.folder / 'drive_c/windows/system32').mkdir(parents=True)
        path = companion.companion_path(self.folder, r'C:\Windows\System32\mstsc.exe')
        self.assertEqual(path, self.folder / 'drive_c/windows/system32/mstsc.exe')
        with self.assertRaises(ValueError):
            companion.install_companion(self.folder, self.folder / 'drive_c/ExitLag/ExitLag.exe', self.folder)


class Rules(unittest.TestCase):
    def test_ports_are_scoped_to_user_and_public_destinations(self):
        rules = make_rules(501, 51901, ['24.105.0.0/18:3724'], tcp_ports=[3389],
                           udp_ports=[3391, 3389], udp_proxy_port=51905).splitlines()
        self.assertTrue(rules[1].startswith('table <exitlag_local>'))
        kinds = [line.split()[0] for line in rules[1:]]
        self.assertEqual(kinds, ['table'] + ['rdr'] * 4 + ['pass'] * 4)
        for line in rules[2:]:
            self.assertTrue('! <exitlag_local>' in line or '24.105.0.0/18' in line)
            if line.startswith('pass'):
                self.assertIn('user 501', line)
            if 'proto udp' in line and line.startswith('rdr'):
                self.assertTrue(line.endswith('port 51905'))

    def test_udp_needs_its_own_port_and_wow_rules_are_unchanged(self):
        with self.assertRaises(ValueError):
            make_rules(501, 51901, [], udp_ports=[3389], udp_proxy_port=51901)
        self.assertNotIn('table', make_rules(501, 51901, ['24.105.0.0/18:3724']))


if __name__ == '__main__':
    unittest.main()
