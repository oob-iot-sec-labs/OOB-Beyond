import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from orchestration.models import TraceBeginAction, TraceControlAction
from orchestration.runtime import execute
from orchestration.session import Conversation


SID = 'emu-' + 'a' * 12
TID = 'trace-' + 'b' * 32


class TraceWorkflowTests(unittest.TestCase):
    def test_target_contract(self):
        for values in ({}, {'port': 0}, {'service': 'mic;id'}, {'port': 80, 'pid': 42}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                TraceBeginAction(kind='trace_begin', session_id=SID, **values)

    def test_port_discovery_identity_is_passed_to_attachment(self):
        action = TraceBeginAction(kind='trace_begin', session_id=SID, port=37215)
        with patch.dict(os.environ, IOT_CHAT_OWNER='chat-test'), \
                patch('tools.service_discovery.GuestServiceDiscovery') as discovery, \
                patch('agent.agents.trace_session.TraceSession') as traces:
            traces.return_value.list_owner.return_value = []
            discovery.return_value.discover.return_value = {
                'status': 'FOUND', 'candidates': [{'pid': 91, 'starttime': 123}]}
            traces.return_value.begin.return_value = {'state': 'WAITING_USER'}
            result = execute(action, Path('/tmp'), Path('/tmp'))
            self.assertEqual(result['state'], 'WAITING_USER')
            args, kwargs = traces.return_value.begin.call_args
            self.assertEqual(args[0].pid, 91)
            self.assertEqual(kwargs['expected_starttime'], 123)

    def test_ambiguity_never_attaches(self):
        with patch.dict(os.environ, IOT_CHAT_OWNER='chat-test'), \
                patch('tools.service_discovery.GuestServiceDiscovery') as discovery, \
                patch('agent.agents.trace_session.TraceSession') as traces:
            traces.return_value.list_owner.return_value = []
            discovery.return_value.discover.return_value = {'status': 'AMBIGUOUS', 'candidates': []}
            result = execute(TraceBeginAction(kind='trace_begin', session_id=SID, port=80),
                             Path('/tmp'), Path('/tmp'))
            self.assertEqual(result['state'], 'NEEDS_SERVICE')
            traces.return_value.begin.assert_not_called()

    def test_finish_resolves_only_owned_active_observation(self):
        with patch.dict(os.environ, IOT_CHAT_OWNER='chat-test'), \
                patch('agent.agents.trace_session.TraceSession') as traces:
            traces.return_value.list_owner.return_value = [{'state': 'FAILED', 'active': True, 'trace_id': TID}]
            traces.return_value.finish.return_value = {'state': 'COMPLETED'}
            execute(TraceControlAction(kind='trace_control', operation='finish'), Path('/tmp'), Path('/tmp'))
            traces.return_value.finish.assert_called_once_with(TID, 'chat-test')

    def test_wait_returns_prompt_then_next_utterance_finishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            requests, actions = [], []
            def planner(system, user, **kwargs):
                requests.append(json.loads(user))
                if len(requests) == 1:
                    return {'explanation': '观察服务', 'action': {
                        'kind': 'trace_begin', 'session_id': SID, 'port': 37215}}
                if len(requests) == 2:
                    return {'explanation': '收集证据', 'action': {
                        'kind': 'trace_control', 'operation': 'finish'}}
                return {'explanation': '未观察到崩溃，不能据此排除漏洞'}
            def runner(action, root, evidence):
                actions.append(action.kind)
                return ({'state': 'WAITING_USER', 'trace_id': TID} if action.kind == 'trace_begin'
                        else {'state': 'COMPLETED'})
            chat = Conversation(root, planner=planner, runner=runner)
            self.assertEqual(chat.interact('观察37215，等我发送请求')['state'], 'WAITING_USER')
            self.assertEqual(len(requests), 1)
            chat.history.clear()  # Operational state must not depend on the prose summary.
            with patch.object(chat.tasks, 'context', return_value={'observations': [
                    {'trace_id': TID, 'state': 'WAITING_USER', 'session_id': SID}]}):
                self.assertEqual(chat.interact('请求已发送')['state'], 'ANSWERED')
            self.assertEqual(actions, ['trace_begin', 'trace_control'])
            self.assertEqual(requests[1]['task_state']['observations'][0]['trace_id'], TID)
            chat.close()


if __name__ == '__main__':
    unittest.main()
