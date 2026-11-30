import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from agent.dynamic_models import TraceTask
from orchestration.models import TraceAction, Plan
from orchestration.session import Conversation
from orchestration.runtime import execute


class TraceChatTests(unittest.TestCase):
    def test_trace_action_is_in_plan_schema(self):
        action = TraceAction(kind='trace', task=TraceTask(session_id='emu-' + 'a' * 12, pid=37215, duration=2))
        self.assertEqual(action.kind, 'trace')
        self.assertIn('trace', str(Plan.model_json_schema()))

    def test_chat_routes_trace_result_without_external_request(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        action = TraceAction(kind='trace', task=TraceTask(session_id='emu-' + 'a' * 12, pid=37215, duration=2))
        calls = []
        def planner(system, user, timeout=None):
            calls.append(user)
            return ({'explanation': '观察已有 Guest 进程。', 'action': action.model_dump()}
                    if len(calls) == 1 else {'explanation': '观察完成。', 'action': None})
        session = Conversation(root, planner=planner,
                               runner=lambda action, root, evidence: {
                                   'state': 'COMPLETED', 'session_id': action.task.session_id,
                                   'observation': {'state': 'NO_CRASH_OBSERVED',
                                                   'counts': {'syscalls': 3}}})
        try:
            result = session.interact('跟踪会话 emu-' + 'a' * 12 + ' 的 37215 进程 2 秒')
            self.assertEqual(result['state'], 'ANSWERED')
        finally:
            session.close()

    def test_real_runtime_dispatches_to_trace_agent(self):
        action = TraceAction(kind='trace', task=TraceTask(session_id='emu-' + 'a' * 12, pid=123, duration=2))
        with patch('agent.agents.trace.TraceAgent') as agent:
            agent.return_value.run.return_value = {'state': 'NEEDS_DEPENDENCIES'}
            self.assertEqual(execute(action, Path.cwd(), Path.cwd())['state'], 'NEEDS_DEPENDENCIES')
            agent.return_value.run.assert_called_once_with(action.task)

    def test_invalid_trace_cannot_enter_action_union(self):
        for task in ({'session_id': 'bad', 'pid': 123},
                     {'session_id': 'emu-' + 'a' * 12, 'pid': '123; id'},
                     {'session_id': 'emu-' + 'a' * 12, 'pid': 123, 'duration': 301}):
            with self.subTest(task=task), self.assertRaises(ValueError):
                Plan.model_validate({'explanation': 'trace', 'action': {'kind': 'trace', 'task': task}})


if __name__ == '__main__':
    unittest.main()
