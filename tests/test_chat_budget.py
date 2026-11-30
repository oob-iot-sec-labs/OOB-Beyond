import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from orchestration.budget import TaskTimeLimit, request_budget, remaining_timeout
from orchestration.session import Conversation
from orchestration.lifecycle import ChatTasks


class ChatBudgetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_deadline_is_shared_by_nested_calls(self):
        with patch('orchestration.budget.time.monotonic', return_value=100) as clock:
            with request_budget(10):
                self.assertEqual(remaining_timeout(60), 10)
                clock.return_value = 107
                with request_budget(100):
                    self.assertEqual(remaining_timeout(60), 3)
                clock.return_value = 110
                with self.assertRaises(TaskTimeLimit):
                    remaining_timeout(60)
            self.assertEqual(remaining_timeout(60), 60)

    def test_runner_timeout_is_recorded_without_followup_action(self):
        planner = Mock(return_value={'explanation': 'run', 'action': {
            'kind': 'session', 'operation': 'status', 'session_id': 'emu-000000000000'}})
        def runner(*args):
            raise TaskTimeLimit()
        session = Conversation(self.root, planner=planner, runner=runner, task_timeout=10)
        result = session.interact('check', max_steps=3)
        self.assertEqual(result['state'], 'TIME_LIMIT')
        self.assertEqual(planner.call_count, 1)
        records = list((session.directory).glob('turn-*/turn.json'))
        self.assertEqual(json.loads(records[0].read_text())['state'], 'TIME_LIMIT')

    def test_task_timeout_validation(self):
        with self.assertRaises(ValueError):
            Conversation(self.root, task_timeout=0)
        with self.assertRaises(ValueError):
            Conversation(self.root, task_timeout=True)
        with self.assertRaises(ValueError):
            Conversation(self.root, task_timeout=float('nan'))

    def test_compaction_and_planner_share_budget_and_late_plan_is_not_executed(self):
        with patch('orchestration.budget.time.monotonic', return_value=100) as clock:
            def compact(*args, timeout):
                self.assertEqual(timeout, 10)
                clock.return_value = 106
                return {'summary': 'older context'}

            def plan(*args, timeout):
                self.assertEqual(timeout, 4)
                clock.return_value = 111
                return {'explanation': 'run', 'action': {
                    'kind': 'session', 'operation': 'status', 'session_id': 'emu-000000000000'}}

            runner = Mock()
            session = Conversation(self.root, planner=plan, runner=runner,
                                   compactor=compact, context_chars=16000, task_timeout=10)
            for _ in range(3):
                session.remember('user', 'x' * 8000)
            result = session.interact('check')
            self.assertEqual(result['state'], 'TIME_LIMIT')
            runner.assert_not_called()
            self.assertIsNone(session.pending)
            self.assertEqual(json.loads(Path(result['evidence']).read_text())['state'], 'TIME_LIMIT')

    def test_manual_run_gets_fresh_budget_after_user_wait(self):
        with patch('orchestration.budget.time.monotonic', return_value=100) as clock:
            planner = Mock(return_value={'explanation': 'check', 'action': {
                'kind': 'session', 'operation': 'status', 'session_id': 'emu-000000000000'}})
            def runner(*args):
                self.assertEqual(remaining_timeout(60), 10)
                return {'state': 'READY'}
            session = Conversation(self.root, planner=planner, runner=runner, task_timeout=10)
            session.propose('check')
            clock.return_value = 1000
            self.assertEqual(session.run()['state'], 'READY')

    def test_worker_poll_terminates_when_deadline_expires(self):
        from subprocess import TimeoutExpired
        action = {'kind': 'session', 'operation': 'status', 'session_id': 'emu-000000000000'}
        evidence = self.root / 'turn'
        evidence.mkdir()
        proc = Mock(pid=4242)
        proc.wait.side_effect = [TimeoutExpired('worker', 0.25), 0]
        with patch('orchestration.lifecycle.subprocess.Popen', return_value=proc), \
             patch('orchestration.lifecycle.os.killpg') as killpg, \
             patch('orchestration.budget.time.monotonic', side_effect=[100, 100, 102, 102]):
            tasks = ChatTasks(self.root, self.root / 'chat')
            with self.assertRaises(TaskTimeLimit):
                with request_budget(1):
                    tasks.execute(Mock(model_dump=Mock(return_value=action)), self.root, evidence)
        killpg.assert_called()
        self.assertGreaterEqual(proc.wait.call_count, 2)


if __name__ == '__main__':
    unittest.main()
