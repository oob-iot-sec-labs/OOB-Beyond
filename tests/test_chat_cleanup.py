"""Chat exit owns only its tasks, including detached Linux descendants."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from orchestration.cli import main
from orchestration.lifecycle import ChatTasks, OWNER_ENV, owned_processes
from orchestration.session import Conversation


class ChatExitTests(unittest.TestCase):
    def run_cli(self, argv, inputs=None, cleanup=None, interaction_error=None):
        with patch('orchestration.cli.Conversation') as factory, \
                patch('orchestration.cli.load_env_file'), \
                patch('builtins.input', side_effect=inputs), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            session = factory.return_value
            session.directory = '/reports/chat/test'
            session.close.return_value = cleanup or {'state': 'CLEANED'}
            if interaction_error:
                session.interact.side_effect = interaction_error
            code = main(argv)
            session.close.assert_called_once_with()
            return code, output.getvalue(), session

    def test_all_quit_aliases_close(self):
        for command in ('quit', 'exit', '/quit', '/exit'):
            with self.subTest(command=command):
                code, _, session = self.run_cli([], inputs=[command])
                self.assertEqual(code, 0)
                session.interact.assert_not_called()

    def test_eof_closes(self):
        code, _, _ = self.run_cli([], inputs=EOFError())
        self.assertEqual(code, 0)

    def test_one_shot_execution_failure_still_closes(self):
        code, output, _ = self.run_cli(['--message', 'inspect firmware', '--execute'],
                                      interaction_error=RuntimeError('tool failed'))
        self.assertEqual(code, 1)
        self.assertIn('tool failed', output)

    def test_cleanup_failure_changes_successful_exit_code(self):
        code, output, _ = self.run_cli([], inputs=['quit'],
                                      cleanup={'state': 'CLEANUP_FAILED'})
        self.assertEqual(code, 1)
        self.assertIn('cleanup.json', output)
        self.assertIn('清理未完成', output)

    def test_signal_exit_closes_and_restores_handlers(self):
        before = {sig: signal.getsignal(sig) for sig in
                  (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
        with patch('orchestration.cli.Conversation') as factory, \
                patch('orchestration.cli.load_env_file'), \
                patch('orchestration.cli._interact', side_effect=SystemExit(143)), \
                contextlib.redirect_stdout(io.StringIO()):
            factory.return_value.directory = '/reports/chat/test'
            factory.return_value.close.return_value = {'state': 'CLEANED'}
            with self.assertRaises(SystemExit) as caught:
                main([])
            self.assertEqual(caught.exception.code, 143)
            factory.return_value.close.assert_called_once_with()
        self.assertEqual(before, {sig: signal.getsignal(sig) for sig in before})


class ChatTaskCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.conversation = Conversation(self.root, planner=Mock(), runner=Mock())
        self.tasks = self.conversation.tasks

    def config(self, session_id, owner):
        directory = self.root / 'reports/emulation' / session_id
        directory.mkdir(parents=True)
        (directory / 'config.json').write_text(json.dumps({'chat_owner': owner}))

    def test_reset_retains_task_scope(self):
        owner = self.tasks.owner
        self.conversation.remember('user', 'a task')
        self.conversation.reset()
        self.assertIs(self.conversation.tasks, self.tasks)
        self.assertEqual(self.tasks.owner, owner)
        self.assertEqual(self.conversation.history, [])

    def test_config_discovery_stops_owned_session_without_returned_id(self):
        self.config('emu-owned', self.tasks.owner)
        self.config('emu-borrowed', 'another-chat')
        self.config('emu-legacy', None)
        status = {'session_id': 'emu-owned', 'status': 'STOPPED', 'cleaned': True}
        with patch('agent.agents.emulation.EmulationAgent') as factory:
            agent = factory.return_value
            agent.stop.return_value.model_dump.return_value = status
            agent.status.return_value.model_dump.return_value = status
            result = self.tasks.close()
            self.assertEqual(result['state'], 'CLEANED')
            agent.stop.assert_called_once_with('emu-owned')
            agent.status.assert_called_once_with('emu-owned')
            self.assertIsNone(self.tasks.close())
            agent.stop.assert_called_once()
        saved = json.loads((self.tasks.directory / 'cleanup.json').read_text())
        self.assertEqual(saved, result)

    def test_failed_stop_is_reported_and_other_owned_sessions_still_cleaned(self):
        self.config('emu-a', self.tasks.owner)
        self.config('emu-b', self.tasks.owner)
        status = {'session_id': 'emu-b', 'status': 'STOPPED', 'cleaned': True}
        with patch('agent.agents.emulation.EmulationAgent') as factory:
            agent = factory.return_value
            agent.stop.side_effect = [RuntimeError('stop unavailable'),
                                      Mock(model_dump=Mock(return_value=status))]
            agent.status.return_value.model_dump.return_value = status
            result = self.tasks.close()
        self.assertEqual(result['state'], 'CLEANUP_FAILED')
        self.assertIn('stop unavailable', ' '.join(result['errors']))
        self.assertEqual(agent.stop.call_count, 2)
        self.assertFalse(self.tasks.closed)

    def test_stop_request_alone_is_not_cleaned(self):
        self.config('emu-owned', self.tasks.owner)
        status = {'session_id': 'emu-owned', 'status': 'STOPPED', 'cleaned': False}
        with patch('agent.agents.emulation.EmulationAgent') as factory:
            agent = factory.return_value
            agent.stop.return_value.model_dump.return_value = status
            agent.status.return_value.model_dump.return_value = status
            result = self.tasks.close()
        self.assertEqual(result['state'], 'CLEANUP_FAILED')

    def test_stop_result_missing_id_still_refreshes_known_session(self):
        self.config('emu-owned', self.tasks.owner)
        with patch('agent.agents.emulation.EmulationAgent') as factory:
            agent = factory.return_value
            agent.stop.return_value.model_dump.return_value = {'status': 'STOPPING'}
            agent.status.return_value.model_dump.return_value = {
                'session_id': 'emu-owned', 'status': 'STOPPED', 'cleaned': True}
            result = self.tasks.close()
            agent.status.assert_called_once_with('emu-owned')
        self.assertEqual(result['state'], 'CLEANED')

    def test_unreadable_unowned_config_warns_without_stopping(self):
        self.config('emu-corrupt', None)
        (self.root / 'reports/emulation/emu-corrupt/config.json').write_text('{')
        with patch('agent.agents.emulation.EmulationAgent') as factory:
            result = self.tasks.close()
            factory.return_value.stop.assert_not_called()
        self.assertEqual(result['state'], 'CLEANED')
        self.assertTrue(result['warnings'])

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux /proc ownership')
    def test_stubborn_detached_owned_process_escalates_to_sigkill(self):
        env = os.environ.copy()
        env[OWNER_ENV] = self.tasks.owner
        child = subprocess.Popen(
            [sys.executable, '-u', '-c',
             'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
             'print("ready", flush=True); time.sleep(60)'],
            env=env, start_new_session=True, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), 'ready')
            with patch('agent.agents.emulation.EmulationAgent'):
                result = self.tasks.close()
            self.assertEqual(result['state'], 'CLEANED')
            self.assertIn(child.pid, result['terminated_pids'])
            self.assertEqual(child.wait(timeout=3), -signal.SIGKILL)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
            child.stdout.close()

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux /proc ownership')
    def test_detached_owned_process_terminated_unrelated_survives(self):
        children = []
        try:
            for owner in (self.tasks.owner, self.tasks.owner + '-unrelated'):
                env = os.environ.copy()
                env[OWNER_ENV] = owner
                child = subprocess.Popen(
                    [sys.executable, '-u', '-c',
                     'import time; print("ready", flush=True); time.sleep(60)'],
                    env=env, start_new_session=True, stdout=subprocess.PIPE, text=True)
                children.append(child)
                self.assertEqual(child.stdout.readline().strip(), 'ready')
            owned, unrelated = children
            self.assertIn(owned.pid, owned_processes(self.tasks.owner))
            with patch('agent.agents.emulation.EmulationAgent'):
                result = self.tasks.close()
            self.assertEqual(result['state'], 'CLEANED')
            self.assertEqual(result['remaining_pids'], [])
            self.assertIn(owned.pid, result['terminated_pids'])
            owned.wait(timeout=3)
            self.assertIsNone(unrelated.poll())
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)
                child.stdout.close()


if __name__ == '__main__':
    unittest.main()
