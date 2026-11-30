import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from agent.states import EmulationResult
from orchestration.display import Presenter
from orchestration.progress import ProgressFollower, capture_progress
from orchestration.runtime import wait_for_emulation
from orchestration.session import Conversation
from tools.progress import PROGRESS_ENV, emit_progress


class FakeClock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class ChatProgressTests(unittest.TestCase):
    def test_worker_and_waiter_duplicate_snapshot_is_displayed_once(self):
        seen = []
        follower = ProgressFollower(self.root, clock=self.clock)
        snapshot = {'session_id': 'emu-123456789abc', 'state': 'BOOTING', 'evidence': '/report'}
        with capture_progress(seen.append):
            follower.publish({'stage': 'emulation.state', 'message': '正在启动', **snapshot})
            follower.publish({'stage': 'emulation.wait', 'message': 'BOOTING', 'readiness': {}, **snapshot})
            follower.publish({'stage': 'emulation.wait', 'message': 'READY', **snapshot, 'state': 'READY'})
        self.assertEqual([event['state'] for event in seen], ['BOOTING', 'READY'])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'progress.jsonl'
        self.clock = FakeClock()

    def append(self, event):
        with self.source.open('a') as stream:
            stream.write(json.dumps(event) + '\n')

    def test_emitter_is_disabled_without_environment(self):
        with patch.dict(os.environ, {}, clear=True), patch('tools.progress.os.open') as opened:
            emit_progress('stage', '消息')
        opened.assert_not_called()

    def test_emitter_write_failure_does_not_fail_work(self):
        with patch.dict(os.environ, {PROGRESS_ENV: str(self.source)}), \
                patch('tools.progress.os.write', side_effect=OSError('disk full')):
            emit_progress('stage', '消息')
        self.assertEqual(self.source.read_bytes(), b'')

    def test_emitter_filters_sensitive_fields_and_bounds_records(self):
        with patch.dict(os.environ, {PROGRESS_ENV: str(self.source)}):
            emit_progress('stage', '正在验收\x1b\n', token='secret', ssh='private-key',
                          output='guest-secret', readiness={
                              'ok': False, 'healthy': True, 'reason': '等待服务',
                              'stable_seconds': 1.25, 'required_seconds': float('inf'),
                              'criteria': {'command': 'secret'}, 'output': 'secret'})
        event = json.loads(self.source.read_text())
        self.assertEqual(event['message'], '正在验收')
        self.assertEqual(event['readiness'], {'ok': False, 'healthy': True,
                                             'reason': '等待服务', 'stable_seconds': 1.2})
        self.assertNotIn('secret', self.source.read_text())
        self.assertNotIn('ssh', event)

    def test_follower_handles_partial_invalid_duplicate_and_changed_records(self):
        events = []
        follower = ProgressFollower(self.root, clock=self.clock)
        first = {'stage': 'emulation.wait', 'message': '等待服务', 'state': 'STARTING'}
        self.source.write_bytes(b'broken json\n[]\n' + json.dumps(first).encode())
        with capture_progress(events.append):
            follower.poll()
            self.assertEqual(events, [])
            with self.source.open('ab') as stream:
                stream.write(b'\n')
            follower.poll()
            self.append(first)
            follower.poll()
            self.append({**first, 'state': 'READY'})
            follower.poll()
        self.assertEqual([event['state'] for event in events], ['STARTING', 'READY'])
        recorded = [json.loads(line) for line in
                    (self.root / 'progress-display.jsonl').read_text().splitlines()]
        self.assertEqual(events, recorded)

    def test_heartbeat_uses_elapsed_time_and_latest_real_state(self):
        events = []
        follower = ProgressFollower(self.root, clock=self.clock)
        self.append({'stage': 'emulation.wait', 'message': '连接失败，等待重试',
                     'state': 'WAITING_ADAPTATION'})
        with capture_progress(events.append):
            follower.poll()
            self.clock.now = 9.9
            follower.poll()
            self.assertEqual(len(events), 1)
            self.clock.now = 10
            follower.poll()
            self.clock.now = 19.9
            follower.poll()
        self.assertEqual(len(events), 2)
        self.assertEqual(events[-1]['elapsed_seconds'], 10)
        self.assertTrue(events[-1]['heartbeat'])
        self.assertEqual(events[-1]['state'], 'WAITING_ADAPTATION')
        self.assertEqual(events[-1]['message'], events[0]['message'])

    def test_callback_scope_is_restored_after_exception(self):
        outer, inner = [], []
        follower = ProgressFollower(self.root, clock=self.clock)
        with capture_progress(outer.append):
            with self.assertRaises(RuntimeError), capture_progress(inner.append):
                follower.publish({'stage': 'a', 'message': '内部'})
                raise RuntimeError('test')
            follower.publish({'stage': 'b', 'message': '外部'})
        self.assertEqual([item['message'] for item in inner], ['内部'])
        self.assertEqual([item['message'] for item in outer], ['外部'])

    def test_follower_io_and_callback_failures_do_not_abort_work(self):
        follower = ProgressFollower(self.root, clock=self.clock)
        callback = Mock(side_effect=RuntimeError('terminal unavailable'))
        with capture_progress(callback), patch.object(Path, 'open', side_effect=PermissionError('denied')):
            follower.publish({'stage': 'a', 'message': '执行中'})
            self.clock.now = 10
            follower.poll()
        self.assertEqual(callback.call_count, 2)
        self.assertTrue(callback.call_args.args[0]['heartbeat'])

    def test_follower_does_not_swallow_user_interrupt(self):
        follower = ProgressFollower(self.root, clock=self.clock)
        with capture_progress(Mock(side_effect=KeyboardInterrupt)), self.assertRaises(KeyboardInterrupt):
            follower.publish({'stage': 'a', 'message': '执行中'})

    def test_oversized_incomplete_record_does_not_block_later_events(self):
        follower = ProgressFollower(self.root, clock=self.clock)
        events = []
        self.source.write_bytes(b'x' * 70000)
        with capture_progress(events.append):
            follower.poll()
            self.assertEqual(follower.offset, 70000)
            self.assertEqual(events, [])
            with self.source.open('ab') as stream:
                stream.write(b'ignored remainder\n')
            self.append({'stage': 'a', 'message': '有效后续状态'})
            follower.poll()
        self.assertEqual([event['message'] for event in events], ['有效后续状态'])

    def result(self, status, readiness=None):
        return EmulationResult(status=status, session_id='emu-123456789abc', readiness=readiness)

    def test_wait_observes_start_waiting_and_ready_without_stopping(self):
        started = self.result('STARTING')
        waiting = self.result('WAITING_ADAPTATION', {
            'criteria': {'http': True}, 'reason': 'HTTP 暂不可达', 'ok': False})
        ready = self.result('READY', {'ok': True, 'reason': '稳定观察已通过'})
        agent = Mock()
        agent.status.side_effect = [waiting, ready]
        with patch('orchestration.runtime.time.monotonic', self.clock), \
                patch('orchestration.runtime.time.sleep', self.clock.sleep), \
                patch('orchestration.runtime.emit_progress') as emit:
            result, timed_out = wait_for_emulation(agent, started, 10)
        self.assertIs(result, ready)
        self.assertFalse(timed_out)
        self.assertEqual([call.kwargs['state'] for call in emit.call_args_list],
                         ['STARTING', 'WAITING_ADAPTATION', 'READY'])
        self.assertNotIn('criteria', emit.call_args_list[1].kwargs['readiness'])
        agent.stop.assert_not_called()

    def test_wait_timeout_preserves_running_session(self):
        started = self.result('STARTING')
        agent = Mock()
        agent.status.return_value = started
        with patch('orchestration.runtime.time.monotonic', self.clock), \
                patch('orchestration.runtime.time.sleep', self.clock.sleep), \
                patch('orchestration.runtime.emit_progress') as emit:
            result, timed_out = wait_for_emulation(agent, started, 2)
        self.assertTrue(timed_out)
        self.assertIs(result, started)
        self.assertEqual(agent.status.call_count, 2)
        agent.stop.assert_not_called()
        self.assertIn('继续运行', emit.call_args.args[1])

    def test_wait_returns_immediately_without_any_acceptance_criteria(self):
        waiting = self.result('WAITING_ADAPTATION', {'criteria': {'ports': [], 'http': False}})
        agent = Mock()
        result, timed_out = wait_for_emulation(agent, waiting, 100)
        self.assertIs(result, waiting)
        self.assertFalse(timed_out)
        agent.status.assert_not_called()
        agent.stop.assert_not_called()

    def test_presenter_progress_remains_json_lines_and_chinese_is_readable(self):
        event = {'type': 'progress', 'stage': 'emulation.wait', 'message': '稳定观察中：20 / 60 秒',
                 'session_id': 'emu-123456789abc', 'elapsed_seconds': 42, 'evidence': 'reports/detail'}
        output = io.StringIO()
        with redirect_stdout(output):
            Presenter(json_mode=True).event(event)
            Presenter(json_mode=True).event({**event, 'heartbeat': True})
        self.assertEqual([json.loads(line)['message'] for line in output.getvalue().splitlines()],
                         [event['message'], event['message']])
        output = io.StringIO()
        with redirect_stdout(output):
            Presenter().event(event)
        self.assertIn(event['message'], output.getvalue())
        self.assertIn('42 秒', output.getvalue())
        self.assertIn('reports/detail', output.getvalue())
        output = io.StringIO()
        with redirect_stdout(output):
            Presenter().event({**event, 'heartbeat': True})
        self.assertIn('最近状态', output.getvalue())

    def test_real_inspection_worker_delivers_events_to_parent(self):
        fixture = self.root / 'sample.bin'
        fixture.write_bytes(b'harmless opaque firmware fixture')
        planner = Mock(return_value={'explanation': '只读识别', 'action': {
            'kind': 'firmware', 'source': str(fixture)}})
        session = Conversation(self.root, planner=planner)
        self.addCleanup(session.close)
        events = []
        session.propose('识别文件')
        result = session.run(on_event=events.append)
        self.assertEqual(result['state'], 'INSPECTED')
        self.assertTrue(any(event['stage'] == 'firmware.inspect' for event in events))
        self.assertTrue(all(event['type'] == 'progress' for event in events))
        persisted = session.directory / 'turn-0001/progress-display.jsonl'
        self.assertEqual([json.loads(line) for line in persisted.read_text().splitlines()], events)


if __name__ == '__main__':
    unittest.main()
