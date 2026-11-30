import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / 'scripts/iot-tap-prepare'
loader = importlib.machinery.SourceFileLoader('iot_tap_prepare', str(SCRIPT))
spec = importlib.util.spec_from_loader('iot_tap_prepare', loader)
tap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tap)


class TapSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = Path(self.tmp.name) / 'tap.json'
        self.config.write_text(json.dumps({'user': 'oobnf', 'interface': 'oobtap0',
                                            'address': '192.168.100.1/24'}))

    def test_loader_accepts_only_expected_shape(self):
        with patch.object(tap, 'CONFIG', self.config), patch.object(tap, 'secure_file'):
            self.assertEqual(tap.load_config(), ('oobnf', 'oobtap0', '192.168.100.1/24'))
            for value in ({'user': 'root', 'interface': 'oobtap0', 'address': '192.168.100.1/24'},
                          {'user': 'oobnf', 'interface': 'tap;id', 'address': '192.168.100.1/24'},
                          {'user': 'oobnf', 'interface': 'oobtap0', 'address': '127.0.0.1/8'},
                          {'user': 'oobnf', 'interface': 'oobtap0', 'address': '192.168.100.1/24', 'x': 1}):
                self.config.write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    tap.load_config()

    def test_main_is_no_argument_and_does_only_fixed_ip_operations(self):
        calls = []

        class Result:
            def __init__(self, code=0, output='oobtap0: tap user oobnf'):
                self.returncode, self.stdout, self.stderr = code, output, ''

        def fake_run(*args):
            calls.append(args)
            return Result()

        with patch.object(tap, 'CONFIG', self.config), patch.object(tap, 'secure_file'), patch.object(tap, 'secure_script'), \
             patch.object(tap.os, 'geteuid', return_value=0), patch.object(tap, 'run', side_effect=fake_run), \
             patch.object(tap.sys, 'argv', ['iot-tap-prepare']):
            self.assertEqual(tap.main(), 0)
        self.assertEqual(calls, [('link', 'show', 'dev', 'oobtap0'),
                                 ('tuntap', 'show', 'dev', 'oobtap0'),
                                 ('addr', 'replace', '192.168.100.1/24', 'dev', 'oobtap0'),
                                 ('link', 'set', 'dev', 'oobtap0', 'up')])

    def test_existing_non_tap_and_arguments_are_rejected_before_mutation(self):
        class Result:
            returncode, stdout, stderr = 0, 'oobtap0: ether', ''
        with patch.object(tap, 'CONFIG', self.config), patch.object(tap, 'secure_file'), patch.object(tap, 'secure_script'), \
             patch.object(tap.os, 'geteuid', return_value=0), patch.object(tap, 'run', return_value=Result()), \
             patch.object(tap.sys, 'argv', ['iot-tap-prepare', '--anything']):
            self.assertNotEqual(tap.main(), 0)

    def test_missing_interface_is_created_after_link_probe(self):
        class Result:
            def __init__(self, code, output=''):
                self.returncode, self.stdout, self.stderr = code, output, ''
        calls = []
        def fake_run(*args):
            calls.append(args)
            return Result(1) if args[:3] == ('link', 'show', 'dev') else Result(0)
        with patch.object(tap, 'CONFIG', self.config), patch.object(tap, 'secure_file'), patch.object(tap, 'secure_script'), \
             patch.object(tap.os, 'geteuid', return_value=0), patch.object(tap, 'run', side_effect=fake_run), \
             patch.object(tap.sys, 'argv', ['iot-tap-prepare']):
            self.assertEqual(tap.main(), 0)
        self.assertEqual(calls[:2], [('link', 'show', 'dev', 'oobtap0'),
                                     ('tuntap', 'add', 'dev', 'oobtap0', 'mode', 'tap', 'user', 'oobnf')])
        with patch.object(tap, 'CONFIG', self.config), patch.object(tap, 'secure_file'), patch.object(tap, 'secure_script'), \
             patch.object(tap.os, 'geteuid', return_value=0), patch.object(tap, 'run', return_value=Result(0)), \
             patch.object(tap.sys, 'argv', ['iot-tap-prepare']):
            self.assertNotEqual(tap.main(), 0)


if __name__ == '__main__':
    unittest.main()
