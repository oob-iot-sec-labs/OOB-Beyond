import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from agent.agents.trace_session import TraceSession
from agent.dynamic_models import TraceTask


class TraceSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.emulation = Mock()
        self.emulation.status.return_value = Mock(status='READY')
        self.emulation.status.return_value.model_dump.return_value = {'status': 'READY'}
        self.collector = Mock()
        self.collector.start.return_value = {'status': 'STARTED', 'id': 'a' * 32}
        self.collector.collect.return_value = {'status': 'COLLECTED', 'trace': '+++ killed by SIGSEGV +++\n'}
        self.collector.stop.return_value = {'status': 'STOPPED'}
        self.clock = Mock(return_value=100)
        self.agent = TraceSession(self.emulation, reports=self.tmp.name, collector=self.collector, clock=self.clock)
        self.task = TraceTask(session_id='emu-' + 'a' * 12, pid=42, duration=30)

    def begin(self):
        return self.agent.begin(self.task, 'chat-one')

    def test_begin_returns_without_collecting_and_finish_is_idempotent(self):
        started = self.begin()
        self.assertEqual(started['state'], 'WAITING_USER')
        self.collector.collect.assert_not_called()
        self.assertEqual(started['deadline'], 130)
        finished = self.agent.finish(started['trace_id'], 'chat-one')
        self.assertEqual(finished['state'], 'COMPLETED')
        self.assertEqual(finished['observation']['state'], 'CRASH_OBSERVED')
        raw = Path(finished['trace_path']).read_bytes()
        self.assertEqual(finished['trace_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.agent.finish(started['trace_id'], 'chat-one'), finished)
        self.collector.collect.assert_called_once()
        self.emulation.stop.assert_not_called()

    def test_deadline_and_owner_enforcement(self):
        started = self.begin()
        self.clock.return_value = 131
        self.assertEqual(self.agent.status(started['trace_id'], 'chat-one')['state'], 'WINDOW_ELAPSED')
        self.assertEqual(self.agent.list_owner('chat-one')[0]['state'], 'WINDOW_ELAPSED')
        self.assertEqual(self.agent.list_owner('chat-two'), [])
        for method in (self.agent.status, self.agent.finish):
            with self.assertRaises(ValueError):
                method(started['trace_id'], 'chat-two')
            with self.assertRaises(ValueError):
                method('../report', 'chat-one')
        self.collector.collect.assert_not_called()

    def test_cross_instance_close_collects_but_never_stops_borrowed_emulation(self):
        self.begin()
        other = TraceSession(self.emulation, reports=self.tmp.name, collector=self.collector, clock=self.clock)
        result = other.close_owner('chat-one')
        self.assertEqual(result['state'], 'CLEANED')
        self.collector.collect.assert_called_once()
        self.emulation.stop.assert_not_called()

    def test_failed_collection_detaches_and_can_retry(self):
        started = self.begin()
        self.collector.collect.side_effect = RuntimeError('transport interrupted')
        result = self.agent.finish(started['trace_id'], 'chat-one')
        self.assertEqual(result['state'], 'FAILED')
        self.assertNotIn('observation', result)
        self.collector.stop.assert_called_once()
        self.collector.collect.side_effect = None
        self.assertEqual(self.agent.finish(started['trace_id'], 'chat-one')['state'], 'COMPLETED')

    def test_missing_handle_is_not_successful_cleanup(self):
        started = self.begin()
        (Path(started['evidence']) / 'handle.json').unlink()
        self.assertEqual(self.agent.close_owner('chat-one')['state'], 'CLEANUP_FAILED')
        self.collector.collect.assert_not_called()

    def test_dependencies_not_reported_as_observation(self):
        self.collector.start.return_value = {'status': 'NEEDS_DEPENDENCIES'}
        started = self.begin()
        self.assertEqual(started['state'], 'NEEDS_DEPENDENCIES')
        # Even if handle persistence was lost, confirmed dependency preflight did not launch.
        (Path(started['evidence']) / 'handle.json').unlink()
        self.assertEqual(self.agent.close_owner('chat-one')['state'], 'CLEANED')
        self.collector.collect.assert_not_called()

    def test_duplicate_begin_rejected_until_finished(self):
        started = self.begin()
        with self.assertRaisesRegex(ValueError, 'unfinished trace'):
            self.begin()
        self.clock.return_value = 200
        self.agent.status(started['trace_id'], 'chat-one')
        with self.assertRaises(ValueError):
            self.begin()
        self.collector.start.assert_called_once()
        self.agent.finish(started['trace_id'], 'chat-one')
        self.assertEqual(self.begin()['state'], 'WAITING_USER')

    def test_recent_list_is_bounded_and_keeps_active(self):
        for tick in range(12):
            self.clock.return_value = 100 + tick
            started = self.begin()
            self.agent.finish(started['trace_id'], 'chat-one')
        self.clock.return_value = 200
        active = self.begin()
        tasks = self.agent.list_owner('chat-one')
        self.assertEqual(len(tasks), 11)
        self.assertEqual(tasks[0]['trace_id'], active['trace_id'])
        self.assertEqual(sum(item['state'] == 'COMPLETED' for item in tasks), 10)

    def test_interrupted_start_without_handle_is_uncertain(self):
        started = self.begin()
        directory = Path(started['evidence'])
        started['state'] = 'STARTING'
        started.pop('collection_start')
        (directory / 'report.json').write_text(json.dumps(started))
        (directory / 'handle.json').unlink()
        self.assertEqual(self.agent.close_owner('chat-one')['state'], 'CLEANUP_FAILED')

    def test_unconfirmed_detachment_fails_close(self):
        self.begin()
        self.collector.stop.return_value = {'status': 'STILL_RUNNING'}
        self.assertEqual(self.agent.close_owner('chat-one')['state'], 'CLEANUP_FAILED')

    def test_expected_identity_passed_to_collector(self):
        self.agent.begin(self.task, 'chat-one', expected_starttime=1234)
        self.collector.start.assert_called_once_with(self.task.session_id, 42, 30, expected_starttime=1234)


if __name__ == '__main__':
    unittest.main()
