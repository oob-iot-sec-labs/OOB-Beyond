import json
from pathlib import Path
import tempfile
import unittest

from pydantic import ValidationError

from orchestration.settings import (
    ChatSettings, MAX_SETTINGS_BYTES, SETTINGS_FILENAME, load_settings, settings_prompt,
)


class ChatSettingsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / SETTINGS_FILENAME

    def test_missing_file_and_empty_object_use_local_defaults_without_writing(self):
        self.assertEqual(load_settings(self.root).model_dump(),
                         {'network': 'local', 'tap_ifname': 'oobtap0'})
        self.assertFalse(self.path.exists())
        self.path.write_text('{}')
        self.assertEqual(load_settings(self.root), ChatSettings())

    def test_partial_defaults_and_explicit_tap_interface(self):
        self.path.write_text('{"network":"tap"}')
        self.assertEqual(load_settings(self.root), ChatSettings(network='tap'))
        self.path.write_text('{"network":"tap","tap_ifname":"test-tap_1"}')
        self.assertEqual(load_settings(self.root).tap_ifname, 'test-tap_1')

    def test_rejects_invalid_types_unknown_fields_and_interface_injection(self):
        cases = [[], None, True, {'network': 'bridge'}, {'network': 1},
                 {'network': None}, {'tap_ifname': 3}, {'tap_ifname': ''},
                 {'tap_ifname': 'a' * 16}, {'tap_ifname': 'tap0;id'},
                 {'tap_ifname': 'tap0\n'}, {'tap_ifname': '../tap'},
                 {'tap_ifname': '设备'}, {'sudo': True}, {'Network': 'tap'}]
        for value in cases:
            with self.subTest(value=value):
                self.path.write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, '无效聊天配置'):
                    load_settings(self.root)

    def test_malformed_duplicate_oversized_and_non_utf8_fail_closed(self):
        cases = [b'{', b'{"network":"tap","network":"local"}',
                 b' ' * (MAX_SETTINGS_BYTES + 1), b'\xff', b'NaN']
        for raw in cases:
            with self.subTest(raw=raw[:40]):
                self.path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    load_settings(self.root)

    def test_unreadable_file_and_broken_link_do_not_silently_use_defaults(self):
        self.path.mkdir()
        with self.assertRaisesRegex(ValueError, '无法读取'):
            load_settings(self.root)
        self.path.rmdir()
        self.path.symlink_to(self.root / 'missing')
        with self.assertRaisesRegex(ValueError, '无法读取'):
            load_settings(self.root)

    def test_loaded_settings_are_immutable_and_not_reloaded_mid_session(self):
        self.path.write_text('{"network":"tap"}')
        loaded = load_settings(self.root)
        self.path.write_text('{"network":"local"}')
        self.assertEqual(loaded.network, 'tap')
        self.assertEqual(load_settings(self.root).network, 'local')
        with self.assertRaises(ValidationError):
            loaded.network = 'local'

    def test_prompt_is_stable_and_states_precedence_and_existing_session_boundary(self):
        settings = ChatSettings(network='tap', tap_ifname='labtap')
        prompt = settings_prompt(settings)
        self.assertEqual(prompt, settings_prompt(settings))
        self.assertIn('"network": "tap"', prompt)
        self.assertIn('"tap_ifname": "labtap"', prompt)
        self.assertIn('take precedence over workspace defaults', prompt)
        self.assertIn('existing or borrowed session', prompt)
        self.assertIn('do not silently fall back', prompt)

    def test_error_does_not_echo_arbitrary_configuration_content(self):
        self.path.write_text('{"secret":"sensitive-value"}')
        with self.assertRaises(ValueError) as caught:
            load_settings(self.root)
        self.assertNotIn('sensitive-value', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
