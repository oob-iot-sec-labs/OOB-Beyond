import contextlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from orchestration.display import Presenter
from orchestration.models import Plan


class ChatDisplayTests(unittest.TestCase):
    def test_readiness_reason_is_visible_without_json(self):
        text = self.capture(lambda: Presenter().result({'state': 'WAITING_ADAPTATION',
            'readiness': {'reason': 'HTTP probe failed: timed out'}}))
        self.assertIn('等待服务验收', text)
        self.assertIn('HTTP probe failed: timed out', text)

    def capture(self, fn):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            fn()
        return output.getvalue()

    def test_progress_is_human_readable(self):
        text = self.capture(lambda: Presenter().event({'type': 'plan', 'step': 1, 'plan': {
            'explanation': '先识别固件格式。', 'action': {'kind': 'firmware', 'operation': 'inspect',
                                                     'source': 'firmware/a.bin'}}}))
        self.assertIn('第 1 步：识别固件', text)
        self.assertIn('目标：firmware/a.bin', text)
        self.assertNotIn('"action"', text)

    def test_manual_preview_keeps_execution_parameters(self):
        text = self.capture(lambda: Presenter().plan({'explanation': '准备仿真。', 'action': {
            'kind': 'emulation', 'operation': 'start', 'task': {'firmware': 'a.bin',
            'network': 'tap', 'tap_ifname': 'tap9', 'adapt': False}}}, preview=True))
        self.assertIn('尚未执行', text)
        self.assertIn('网络模式：tap', text)
        self.assertIn('TAP 网卡：tap9', text)
        self.assertIn('启用适配：否', text)

    def test_clarification_only_printed_in_final_once(self):
        display = Presenter()
        def run():
            display.plan({'explanation': '缺少参数', 'clarification': '哪个固件？', 'action': None})
            display.finish({'state': 'NEEDS_INPUT', 'answer': '哪个固件？'})
        self.assertEqual(self.capture(run).count('哪个固件？'), 1)

    def test_cleanup_failure_does_not_hide_verified_observation(self):
        text = self.capture(lambda: Presenter().result({'state': 'FAILED',
            'verification_state': 'VERIFIED', 'error': '清理失败', 'run_file': '/reports/run.json'}))
        self.assertIn('结果：执行失败', text)
        self.assertIn('标记观察：标记验证成功', text)
        self.assertIn('/reports/run.json', text)

    def test_external_prepare_shows_marker_and_wait_without_duplicate_result(self):
        display = Presenter()
        result = {'state': 'PREPARED', 'marker': '/tmp/marker', 'run_file': '/reports/run.json'}
        def run():
            display.result(result)
            display.finish({'state': 'WAITING_USER', 'result': result, 'message': '请先发送请求。'})
        text = self.capture(run)
        self.assertEqual(text.count('结果：准备完成'), 1)
        self.assertIn('需创建的标记文件：/tmp/marker', text)
        self.assertIn('请先发送请求。', text)

    def test_json_mode_preserves_payload_and_each_line_is_json(self):
        display = Presenter(True)
        result = {'state': 'FAILED', 'error': '异常\udcff', 'tool_results': [{'stdout': '完整输出'}]}
        def run():
            display.info('开始')
            display.result(result)
            display.finish({'state': 'FAILED', 'result': result})
            display.error('错误')
        rows = [json.loads(line) for line in self.capture(run).splitlines()]
        self.assertEqual([r['type'] for r in rows], ['info', 'result', 'final', 'error'])
        self.assertEqual(rows[1]['result'], result)

    def test_cli_defaults_to_readable_preview_and_json_is_opt_in(self):
        from orchestration.cli import main
        with patch('orchestration.cli.Conversation') as factory, patch('orchestration.cli.load_env_file'):
            factory.return_value.propose.return_value = Plan(explanation='请提供固件。', clarification='哪个固件？')
            factory.return_value.directory = '/reports/chat/test'
            text = self.capture(lambda: main(['--message', '分析']))
            self.assertIn('哪个固件？', text)
            self.assertNotIn('"plan"', text)
            rows = [json.loads(line) for line in self.capture(
                lambda: main(['--message', '分析', '--json'])).splitlines()]
            self.assertEqual(rows[0]['type'], 'plan')


if __name__ == '__main__':
    unittest.main()
