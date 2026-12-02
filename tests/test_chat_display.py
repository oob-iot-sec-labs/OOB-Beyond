import contextlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from orchestration.display import Presenter
from orchestration.models import Plan


class ChatDisplayTests(unittest.TestCase):
    def test_usage_is_summed_once_after_final_answer(self):
        display = Presenter()
        first = [{'input_tokens': 100, 'output_tokens': 10, 'cached_tokens': 80}]
        second = [{'phase': 'compaction', 'input_tokens': 40, 'output_tokens': 5, 'cached_tokens': 0},
                  {'input_tokens': 200, 'output_tokens': 20, 'cached_tokens': 100}]
        def run():
            display.begin_turn([])
            display.event({'type': 'usage', 'usage': first})
            display.event({'type': 'usage', 'usage': second})
            display.finish({'answer': '已完成'})
            display.end_turn(second)
        text = self.capture(run)
        self.assertEqual(text.count('本轮用量'), 1)
        self.assertNotIn('模型用量', text)
        self.assertIn('输入 340 / 输出 35 tokens；缓存读取 180', text)
        self.assertLess(text.index('已完成'), text.index('本轮用量'))

    def test_usage_unknown_is_not_zero_and_turns_are_isolated(self):
        display = Presenter()
        previous = [{'input_tokens': 10, 'output_tokens': None, 'cached_tokens': None}]
        def run():
            display.begin_turn([])
            display.usage(previous)
            display.end_turn(previous)
            display.begin_turn(previous)
            current = [{'input_tokens': 3, 'output_tokens': 0, 'cached_tokens': 0}]
            display.usage(current)
            display.end_turn(current)
            display.begin_turn(current)  # No model call: no repeated totals.
            display.end_turn(current)
        text = self.capture(run)
        self.assertEqual(text.count('本轮用量'), 2)
        self.assertIn('输入 10 / 输出 未知 tokens；缓存读取 未知', text)
        self.assertIn('输入 3 / 输出 0 tokens；缓存读取 0', text)

    def test_verbose_usage_and_context_do_not_double_count(self):
        display = Presenter(verbose_usage=True)
        batch = [{'input_tokens': 10, 'output_tokens': 2, 'cached_tokens': 0}]
        def run():
            display.context({'history_chars': 0, 'budget_chars': 48000, 'history_entries': 0,
                             'summary_chars': 0, 'compaction_pending': False, 'last_usage': batch})
            display.begin_turn(batch)
            current = [{'input_tokens': 4, 'output_tokens': 1, 'cached_tokens': 0}]
            display.usage(current)
            display.end_turn(current)
        text = self.capture(run)
        self.assertEqual(text.count('模型用量'), 2)
        self.assertEqual(text.count('本轮用量'), 1)
        self.assertIn('本轮用量：输入 4 / 输出 1', text)

    def test_json_usage_payloads_are_unchanged(self):
        display = Presenter(True, verbose_usage=True)
        entries = [{'phase': 'planner', 'input_tokens': 1, 'raw_usage_metadata': {'x': 2}}]
        def run():
            display.begin_turn([])
            display.event({'type': 'usage', 'usage': entries})
            display.finish({'answer': 'done'})
            display.end_turn(entries)
        rows = [json.loads(line) for line in self.capture(run).splitlines()]
        self.assertEqual(rows, [{'type': 'usage', 'usage': entries}, {'type': 'final', 'answer': 'done'}])

    def test_partial_unknown_total_is_unknown(self):
        display = Presenter()
        entries = [{'input_tokens': 10, 'output_tokens': 2, 'cached_tokens': 8},
                   {'input_tokens': None, 'output_tokens': 1, 'cached_tokens': None}]
        def run():
            display.begin_turn([])
            display.usage(entries)
            display.end_turn(entries)
        self.assertIn('输入 未知 / 输出 3 tokens；缓存读取 未知', self.capture(run))

    def test_cli_one_shot_execute_summarizes_after_answer(self):
        from orchestration.cli import main
        with patch('orchestration.cli.Conversation') as factory, patch('orchestration.cli.load_env_file'):
            session = factory.return_value
            session.directory = '/reports/chat/test'
            session.last_usage = []
            def interact(message, *, max_steps, on_event):
                session.last_usage = [{'input_tokens': 10, 'output_tokens': 2, 'cached_tokens': 0}]
                on_event({'type': 'usage', 'usage': session.last_usage})
                return {'state': 'ANSWERED', 'answer': '已完成'}
            session.interact.side_effect = interact
            text = self.capture(lambda: main(['--message', 'hello', '--execute']))
            self.assertEqual(text.count('本轮用量'), 1)
            self.assertLess(text.index('已完成'), text.index('本轮用量'))

    def test_cli_failed_planning_and_interrupt_report_usage_without_repeating_it(self):
        from orchestration.cli import main
        for error in (ValueError('bad plan'), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__), \
                 patch('orchestration.cli.Conversation') as factory, \
                 patch('orchestration.cli.load_env_file'), \
                 patch('builtins.input', side_effect=['first', 'second', '/quit']):
                session = factory.return_value
                session.directory = '/reports/chat/test'
                session.last_usage = []
                def failed(*args, **kwargs):
                    session.last_usage = [{'input_tokens': 7, 'output_tokens': 1, 'cached_tokens': None}]
                    raise error
                calls = []
                def interact(*args, **kwargs):
                    if not calls:
                        calls.append(True)
                        return failed()
                    # No provider response on the next turn.
                    session.last_usage = []
                    raise ValueError('network error')
                session.interact.side_effect = interact
                text = self.capture(lambda: main([]))
                self.assertEqual(text.count('本轮用量'), 1)
                self.assertIn('本轮用量：输入 7 / 输出 1', text)

    def test_cli_manual_and_one_shot_usage(self):
        from orchestration.cli import main
        for argv, messages in ((['--message', 'hello'], []),
                               (['--manual'], ['hello', '/run', '/quit'])):
            with self.subTest(argv=argv), patch('orchestration.cli.Conversation') as factory, \
                 patch('orchestration.cli.load_env_file'), patch('builtins.input', side_effect=messages):
                session = factory.return_value
                session.directory = '/reports/chat/test'
                session.last_usage = []
                def propose(*args):
                    session.last_usage = [{'input_tokens': 10, 'output_tokens': 2, 'cached_tokens': 0}]
                    return Plan(explanation='完成')
                session.propose.side_effect = propose
                session.run.return_value = {'state': 'COMPLETED'}
                text = self.capture(lambda: main(argv))
                self.assertEqual(text.count('本轮用量'), 1)
                self.assertNotIn('模型用量', text)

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

    def test_human_blocks_are_separated(self):
        text = self.capture(lambda: (
            Presenter().event({'type': 'progress', 'message': '开始执行工具', 'elapsed_seconds': 0}),
            Presenter().result({'state': 'COMPLETED'})))
        self.assertIn('[进度] 开始执行工具', text)
        self.assertIn('\n\n结果：处理完成', text)

    def test_blank_is_noop_in_json_mode(self):
        text = self.capture(lambda: Presenter(True).blank())
        self.assertEqual(text, '')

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
