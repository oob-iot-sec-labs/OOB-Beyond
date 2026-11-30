import json
from pathlib import Path
import tempfile
import unittest
import subprocess
import sys
from unittest.mock import Mock, patch

from pydantic import ValidationError

from orchestration.models import Plan
from orchestration.runtime import execute
from orchestration.session import Conversation
from agent.agents.emulation import EmulationAgent
from agent.states import EmulationTask


class ConversationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'firmware').mkdir()
        (self.root / 'firmware/sample.bin').write_bytes(b'fixture')
        self.proposal = {'explanation': '识别文件，不解包。', 'action': {
            'kind': 'firmware', 'source': 'firmware/sample.bin'}}
        self.planner = Mock(return_value=self.proposal)
        self.session = Conversation(self.root, planner=self.planner)

    def test_proposal_does_not_execute_and_real_inspection_requires_run(self):
        self.session.propose('识别固件')
        record = json.loads((self.session.directory / 'turn-0001/turn.json').read_text())
        self.assertEqual(record['state'], 'PLANNED')
        self.assertNotIn('result', record)
        result = self.session.run()
        self.assertEqual(result['state'], 'INSPECTED')
        self.assertEqual(result['source'], str(self.root / 'firmware/sample.bin'))
        self.assertEqual(len(result['sha256']), 64)
        with self.assertRaises(ValueError):
            self.session.run()

    def test_unknown_operation_or_shell_fields_cannot_execute(self):
        for action in ({'kind': 'shell', 'command': 'id'},
                       {'kind': 'firmware', 'source': 'x', 'command': 'id'},
                       {'kind': 'emulation', 'operation': 'exec', 'task': {'firmware': 'x'}}):
            with self.subTest(action=action), self.assertRaises(ValidationError):
                Plan.model_validate({'explanation': 'test', 'action': action})

    def test_missing_parameters_and_clarification_action_conflict(self):
        for payload in (
            {'explanation': 'test', 'action': {'kind': 'dynamic_prepare', 'task': {'base_url': 'http://localhost'}}},
            {**self.proposal, 'clarification': '哪个文件？'},
            {'explanation': 'test', 'action': {'kind': 'firmware', 'source': 'x', 'operation': 'extract'}}):
            with self.assertRaises(ValidationError):
                Plan.model_validate(payload)

    def test_clarification_preserves_context_without_execution(self):
        self.planner.return_value = {'explanation': '需要目标文件', 'clarification': '哪个文件？'}
        self.session.propose('分析一下')
        self.assertIsNone(self.session.pending)
        self.planner.return_value = self.proposal
        self.session.propose('firmware/sample.bin')
        request = json.loads(self.planner.call_args.args[1])
        self.assertIn('分析一下', str(request['recent_context']))
        self.assertEqual(request['firmware_candidates'], ['firmware/sample.bin'])

    def test_new_invalid_plan_clears_previous_pending_action(self):
        self.session.propose('inspect')
        self.planner.return_value = {'unexpected': 'invalid'}
        with self.assertRaises(ValidationError):
            self.session.propose('change task')
        with self.assertRaises(ValueError):
            self.session.run()
        record = json.loads((self.session.directory / 'turn-0002/turn.json').read_text())
        self.assertEqual(record['state'], 'FAILED')

    def test_failed_execution_is_recorded_and_not_retried(self):
        runner = Mock(side_effect=OSError('tool unavailable'))
        self.session.runner = runner
        self.session.propose('inspect')
        self.assertEqual(self.session.run()['state'], 'FAILED')
        with self.assertRaises(ValueError):
            self.session.run()
        runner.assert_called_once()

    def test_interruption_is_recorded_and_requires_new_plan(self):
        self.session.runner = Mock(side_effect=KeyboardInterrupt)
        self.session.propose('inspect')
        with self.assertRaises(KeyboardInterrupt):
            self.session.run()
        record = json.loads((self.session.directory / 'turn-0001/turn.json').read_text())
        self.assertEqual(record['state'], 'INTERRUPTED')
        self.assertIsNone(self.session.pending)

    def test_context_is_bounded_and_reset_clears_pending(self):
        self.session.compactor = Mock(return_value={'summary': '保留原目标和限制。'})
        for _ in range(20):
            self.session.remember('user', 'x' * 10000)
        self.session.propose('inspect')
        request = json.loads(self.planner.call_args.args[1])
        self.assertEqual(request['summary'], '保留原目标和限制。')
        self.assertLessEqual(len(json.dumps({k: request[k] for k in ('summary', 'recent_context')},
                                           ensure_ascii=False)), self.session.context_chars)
        self.session.reset()
        self.assertEqual(self.session.history, [])
        self.assertEqual(self.session.summary, '')
        self.assertIsNone(self.session.pending)

    def test_raw_tool_output_is_not_forwarded_to_model(self):
        self.session.runner = Mock(return_value={'state': 'VERIFIED', 'run_file': 'reports/run.json',
                                                'output': 'untrusted large payload' * 10000})
        self.session.propose('inspect')
        self.session.run()
        self.session.propose('接下来呢')
        prompt = self.planner.call_args.args[1]
        self.assertNotIn('untrusted large payload', prompt)
        self.assertIn('reports/run.json', prompt)

    def test_dynamic_prepare_does_not_verify_or_generate_requests(self):
        action = Plan.model_validate({'explanation': '准备标记', 'action': {
            'kind': 'dynamic_prepare', 'task': {'session_id': 'emu-123456789abc',
                                               'base_url': 'http://192.168.100.2'}}}).action
        with patch('agent.agents.dynamic.DynamicAnalysisAgent') as agent:
            agent.return_value.prepare_external.return_value = {'state': 'PREPARED'}
            result = execute(action, self.root, self.session.directory)
            self.assertEqual(result['state'], 'PREPARED')
            agent.return_value.prepare_external.assert_called_once()
            agent.return_value.verify_external.assert_not_called()
            agent.return_value.run.assert_not_called()

    def test_dynamic_verify_retains_deterministic_result(self):
        run_file = self.root / 'run.json'
        run_file.write_text('{}')
        action = Plan.model_validate({'explanation': '验证', 'action': {
            'kind': 'dynamic_verify', 'run_file': 'run.json'}}).action
        with patch('agent.agents.dynamic.DynamicAnalysisAgent') as agent:
            agent.return_value.verify_external.return_value = {'state': 'NOT_REPRODUCED'}
            self.assertEqual(execute(action, self.root, self.session.directory)['state'], 'NOT_REPRODUCED')
            agent.return_value.verify_external.assert_called_once_with(run_file)

    def test_model_unavailable_has_no_execution(self):
        self.planner.side_effect = RuntimeError('model unavailable')
        with self.assertRaises(RuntimeError):
            self.session.propose('inspect')
        self.assertIsNone(self.session.pending)

    def test_firmware_destination_is_relative_to_workspace(self):
        action = Plan.model_validate({'explanation': '解包', 'action': {
            'kind': 'firmware', 'operation': 'extract', 'source': 'firmware/sample.bin',
            'destination': 'reports/extracted'}}).action
        with patch('firmware_analysis.service.analyze') as analyze:
            analyze.return_value.to_dict.return_value = {'state': 'EXTRACTED'}
            execute(action, self.root, self.session.directory)
            self.assertEqual(analyze.call_args.args[1], self.root / 'reports/extracted')

    def test_candidate_paths_are_available_for_followup_selection(self):
        self.session.runner = Mock(return_value={'state': 'NEEDS_ROOTFS',
            'candidates': [f'/rootfs/{i}' for i in range(50)]})
        self.session.propose('inspect')
        self.session.run()
        self.session.propose('选第一个')
        context = json.loads(self.planner.call_args.args[1])['recent_context']
        result = json.loads([entry['content'] for entry in context if entry['role'] == 'execution'][0])
        self.assertEqual(result['candidates'], [f'/rootfs/{i}' for i in range(10)])

    def test_chat_help_does_not_import_audit_or_emulation_runtime(self):
        script = '''
import importlib.abc, runpy, sys
class Reject(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {'agent.graph', 'emulation.session', 'langchain_openai'}:
            raise AssertionError(fullname)
sys.meta_path.insert(0, Reject())
sys.argv = ['main.py', 'chat', '--help']
runpy.run_path('main.py', run_name='__main__')
'''
        result = subprocess.run([sys.executable, '-c', script],
                                cwd=Path(__file__).resolve().parents[1],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--message', result.stdout)

    def test_one_shot_cli_only_executes_with_explicit_flag(self):
        from orchestration.cli import main
        with patch('orchestration.cli.Conversation') as factory, patch('builtins.print'):
            factory.return_value.propose.return_value = Plan.model_validate(self.proposal)
            factory.return_value.interact.return_value = {'state': 'ANSWERED'}
            self.assertEqual(main(['--message', 'inspect']), 0)
            factory.return_value.interact.assert_not_called()
            self.assertEqual(main(['--message', 'inspect', '--execute']), 0)
            factory.return_value.interact.assert_called_once()

    def test_one_shot_cli_reports_unresolved_requirements(self):
        from orchestration.cli import main
        with patch('orchestration.cli.Conversation') as factory, patch('builtins.print'):
            factory.return_value.propose.return_value = Plan.model_validate(self.proposal)
            factory.return_value.interact.return_value = {'state': 'NEEDS_ROOTFS'}
            self.assertEqual(main(['--message', 'prepare', '--execute']), 1)

    def test_more_than_six_records_are_retained_without_compression(self):
        self.session.compactor = Mock()
        for i in range(30):
            self.session.remember('user', f'第 {i} 条约束')
        self.assertEqual(len(self.session.context()['recent_context']), 30)
        self.session.compactor.assert_not_called()

    def test_failed_compaction_preserves_memory_and_does_not_plan(self):
        self.session.compactor = Mock(return_value={'summary': 123})
        for _ in range(10):
            self.session.remember('user', '约束' * 4000)
        before = list(self.session.history)
        with self.assertRaises(ValueError):
            self.session.propose('继续')
        self.assertEqual(self.session.history, before)
        self.planner.assert_not_called()
        self.assertIsNone(self.session.pending)

    def test_loop_observes_real_inspection_then_answers(self):
        self.planner.side_effect = [self.proposal, {'explanation': '已完成识别。'}]
        events = []
        result = self.session.interact('识别固件', on_event=events.append)
        self.assertEqual(result['state'], 'ANSWERED')
        self.assertEqual([e['type'] for e in events if e['type'] != 'progress'], ['plan', 'result', 'plan'])
        self.assertTrue(any(e.get('stage') == 'firmware.inspect' for e in events))
        request = json.loads(self.planner.call_args.args[1])
        self.assertTrue(request['continuation'])
        self.assertIn('INSPECTED', str(request['recent_context']))
        self.assertIn('sha256', str(request['recent_context']))
        self.assertEqual(sum(x['role'] == 'user' for x in self.session.history), 1)

    def test_loop_rejects_duplicate_actions(self):
        self.session.runner = Mock(return_value={'state': 'INSPECTED'})
        self.assertEqual(self.session.interact('inspect')['state'], 'REPEATED_ACTION')
        self.session.runner.assert_called_once()
        self.assertIsNone(self.session.pending)

    def test_loop_stops_at_budget(self):
        self.assertEqual(self.session.interact('inspect', max_steps=1)['state'], 'STEP_LIMIT')
        self.planner.assert_called_once()

    def test_loop_stops_for_tool_failure_or_running_task(self):
        for state, expected in [('FAILED', 'FAILED'), ('NEEDS_REVIEW', 'NEEDS_REVIEW'),
                                ('BOOTING', 'WAITING_TASK')]:
            with self.subTest(state=state):
                self.planner.reset_mock()
                self.session.runner = Mock(return_value={'state': state})
                self.assertEqual(self.session.interact('inspect')['state'], expected)
                self.planner.assert_called_once()

    def test_dynamic_prepare_always_waits_for_external_request(self):
        self.planner.return_value = {'explanation': '准备', 'action': {'kind': 'dynamic_prepare',
            'task': {'session_id': 'emu-123456789abc', 'base_url': 'http://192.168.100.2'}}}
        self.session.runner = Mock(return_value={'state': 'PREPARED', 'run_file': '/tmp/run.json'})
        self.assertEqual(self.session.interact('准备验证')['state'], 'WAITING_USER')
        self.planner.assert_called_once()
        self.session.runner.assert_called_once()

    def test_loop_clarification_does_not_call_tools(self):
        self.planner.return_value = {'explanation': '需要目标', 'clarification': '哪个固件？'}
        self.session.runner = Mock()
        self.assertEqual(self.session.interact('分析')['state'], 'NEEDS_INPUT')
        self.session.runner.assert_not_called()

    def test_malformed_tool_state_is_structured_failure(self):
        self.session.runner = Mock(return_value={'state': 123})
        result = self.session.interact('inspect')
        self.assertEqual(result['state'], 'FAILED')
        self.assertEqual(result['result']['error_type'], 'ValidationError')
        self.assertFalse(result['result']['automatic_retry'])

    def test_current_goal_survives_history_compaction(self):
        self.session.compactor = Mock(return_value={'summary': '较早任务摘要'})
        for _ in range(10):
            self.session.remember('plan', '旧信息' * 2500)
        self.planner.side_effect = [self.proposal, {'explanation': '已完成'}]
        self.session.interact('只识别，不解包，不启动仿真。')
        request = json.loads(self.planner.call_args.args[1])
        self.assertEqual(request['current_goal'], '只识别，不解包，不启动仿真。')


class EmulationFacadeTests(unittest.TestCase):
    def test_plan_prepare_use_flags_and_preserve_candidate_diagnostics(self):
        payload = {'state': 'NEEDS_ROOTFS', 'candidates': ['/tmp/rootfs'],
                   'requirements': {'architecture': 'mips'}, 'diagnostics': ['partial extraction']}
        with patch('agent.agents.emulation.subprocess.run') as run:
            run.return_value.stdout = json.dumps(payload)
            run.return_value.stderr = ''
            run.return_value.returncode = 1
            agent = EmulationAgent(Path('/workspace'))
            task = EmulationTask(firmware='/tmp/sample.bin')
            result = agent.plan(task)
            self.assertIn('--plan', run.call_args.args[0])
            self.assertNotIn('--prepare', run.call_args.args[0])
            self.assertEqual(result.candidates, ['/tmp/rootfs'])
            self.assertEqual(result.requirements, {'architecture': 'mips'})
            self.assertEqual(result.status, 'NEEDS_ROOTFS')
            agent.prepare(task)
            self.assertIn('--prepare', run.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
