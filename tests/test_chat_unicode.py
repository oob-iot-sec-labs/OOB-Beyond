import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from orchestration.cli import show
from orchestration.session import Conversation, save
from orchestration.text import input_text


class ChatUnicodeTests(unittest.TestCase):
    def test_chinese_and_lossless_surrogateescaped_utf8(self):
        text = '仿真'
        escaped = ''.join(chr(0xdc00 + b) for b in text.encode('utf-8'))
        self.assertEqual(input_text(text), text)
        self.assertEqual(input_text(escaped), text)

    def test_invalid_input_records_failure_without_model_or_tool(self):
        with tempfile.TemporaryDirectory() as directory:
            planner, runner = Mock(), Mock()
            session = Conversation(Path(directory), planner=planner, runner=runner)
            session.pending = object()
            message = '仿真fireware/sample.bin' + '\udcff\udcfe'
            with self.assertRaisesRegex(ValueError, 'UTF-8'):
                session.interact(message)
            planner.assert_not_called()
            runner.assert_not_called()
            self.assertIsNone(session.pending)
            record = json.loads((session.directory / 'turn-0001/turn.json').read_text(encoding='utf-8'))
            self.assertEqual(record['state'], 'FAILED')
            self.assertEqual(record['stage'], 'input')
            self.assertEqual(record['message'], message)
            self.assertEqual(session.current_goal, '')
            planner.return_value = {'explanation': '请指定正确路径。'}
            self.assertEqual(session.interact('仿真 firmware/sample.bin')['state'], 'ANSWERED')

    def test_lone_high_surrogate_is_rejected_without_replacement(self):
        with self.assertRaisesRegex(ValueError, 'UTF-8'):
            input_text('path/\ud800.bin')

    def test_diagnostic_json_and_stdout_preserve_surrogate_as_escape(self):
        data = {'state': 'FAILED', 'error': '路径\udcff无法访问', 'literal': r'\udcff'}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'result.json'
            save(path, data)
            self.assertEqual(json.loads(path.read_text(encoding='utf-8')), data)
        stream = io.BytesIO()
        output = io.TextIOWrapper(stream, encoding='utf-8', errors='strict')
        with contextlib.redirect_stdout(output):
            show(data)
        output.flush()
        self.assertEqual(json.loads(stream.getvalue().decode('utf-8')), data)

    def test_model_request_serializes_unusual_context_safely(self):
        with tempfile.TemporaryDirectory() as directory:
            planner = Mock(return_value={'explanation': '继续使用已确认的目标。'})
            session = Conversation(Path(directory), planner=planner)
            session.remember('execution', '工具诊断包含\udcff')
            session.propose('查看结果')
            prompt = planner.call_args.args[1]
            prompt.encode('utf-8', errors='strict')
            self.assertIn('工具诊断包含\udcff', json.loads(prompt)['recent_context'][0]['content'])


if __name__ == '__main__':
    unittest.main()
