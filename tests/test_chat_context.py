import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orchestration.session import Conversation
from orchestration.display import Presenter


class ContextTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_fixed_schema_and_append_only_history_precede_changing_input(self):
        planner = Mock(return_value={'explanation': 'answer'})
        session = Conversation(self.root, planner=planner)
        session.propose('first')
        first = planner.call_args.args
        session.propose('second')
        second = planner.call_args.args
        session.propose('third')
        third = planner.call_args.args
        self.assertEqual(first[0], third[0])
        self.assertIn('Plan JSON schema:', first[0])
        self.assertNotIn('schema', json.loads(second[1]))
        earlier = json.loads(second[1])['recent_context']
        self.assertEqual(json.loads(third[1])['recent_context'][:len(earlier)], earlier)
        for prompt in (second[1], third[1]):
            self.assertLess(prompt.index('"summary"'), prompt.index('"recent_context"'))
            self.assertLess(prompt.index('"recent_context"'), prompt.index('"current_goal"'))
            self.assertLess(prompt.index('"current_goal"'), prompt.index('"message"'))

    def test_usage_is_recorded_even_when_json_is_invalid(self):
        sdk = Mock()
        sdk.ChatOpenAI.return_value.invoke.return_value = SimpleNamespace(
            content='invalid', usage_metadata={'input_tokens': 99,
                'input_token_details': {'cache_read': 0}}, response_metadata={})
        session = Conversation(self.root)
        with patch.dict(sys.modules, {'langchain_openai': sdk}), \
             patch.dict('os.environ', {'OPENAI_API_KEY': 'test-only'}):
            with self.assertRaisesRegex(RuntimeError, 'invalid JSON'):
                session.propose('question')
        record = json.loads((session.directory / 'turn-0001/turn.json').read_text())
        self.assertEqual(record['state'], 'FAILED')
        self.assertEqual(record['llm_usage'][0]['cached_tokens'], 0)
        self.assertEqual(record['llm_usage'][0]['phase'], 'planner')

    def test_context_view_does_not_compress_or_call_model(self):
        planner, compactor = Mock(), Mock()
        session = Conversation(self.root, planner=planner, compactor=compactor, context_chars=16000)
        for _ in range(3):
            session.remember('user', 'x' * 8000)
        stats = session.context_stats()
        self.assertTrue(stats['compaction_pending'])
        self.assertEqual(stats['history_entries'], 3)
        planner.assert_not_called()
        compactor.assert_not_called()
        session.reset()
        self.assertEqual(session.context_stats()['history_entries'], 0)
        self.assertFalse(session.context_stats()['compaction_pending'])

    def test_compaction_and_planning_usage_are_separate(self):
        sdk = Mock()
        sdk.ChatOpenAI.return_value.invoke.side_effect = [
            SimpleNamespace(content=json.dumps({'summary': 'retained goal'}),
                            usage_metadata={'input_tokens': 900}, response_metadata={}),
            SimpleNamespace(content=json.dumps({'explanation': 'answer'}),
                            usage_metadata={'input_tokens': 300}, response_metadata={})]
        session = Conversation(self.root, context_chars=16000)
        for _ in range(3):
            session.remember('user', 'x' * 8000)
        with patch.dict(sys.modules, {'langchain_openai': sdk}), \
             patch.dict('os.environ', {'OPENAI_API_KEY': 'test-only'}):
            session.propose('question')
        self.assertEqual([x['phase'] for x in session.last_usage], ['compaction', 'planner'])
        self.assertEqual(session.summary, 'retained goal')

    def test_usage_display_distinguishes_missing_and_zero(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            Presenter(verbose_usage=True).usage([{'cached_tokens': None}, {'cached_tokens': 0}])
        self.assertIn('缓存读取 未知', stream.getvalue())
        self.assertIn('缓存读取 0', stream.getvalue())

    def test_context_command_does_not_plan(self):
        from orchestration.cli import main
        with patch('orchestration.cli.Conversation') as factory, \
             patch('orchestration.cli.load_env_file'), \
             patch('builtins.input', side_effect=['/context', '/quit']), \
             contextlib.redirect_stdout(io.StringIO()) as stream:
            factory.return_value.context_stats.return_value = {
                'history_chars': 100, 'budget_chars': 48000, 'history_entries': 2,
                'summary_chars': 0, 'compaction_pending': False, 'last_usage': []}
            factory.return_value.close.return_value = None
            self.assertEqual(main([]), 0)
            factory.return_value.propose.assert_not_called()
            factory.return_value.interact.assert_not_called()
        self.assertIn('100 / 48000', stream.getvalue())


if __name__ == '__main__':
    unittest.main()
