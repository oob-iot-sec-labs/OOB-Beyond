import contextlib
import io
import unittest
from unittest.mock import patch

from orchestration.cli import main


class ChatCLIArgumentTests(unittest.TestCase):
    def test_help_is_compact_and_does_not_start_a_session(self):
        stream = io.StringIO()
        with patch('orchestration.cli.Conversation') as factory, \
             contextlib.redirect_stdout(stream), self.assertRaises(SystemExit) as raised:
            main(['--help'])
        self.assertEqual(raised.exception.code, 0)
        self.assertLess(len(stream.getvalue()), 4000)
        self.assertIn('1–86400', stream.getvalue())
        self.assertIn('--max-steps N', stream.getvalue())
        factory.assert_not_called()

    def test_invalid_ranges_and_nonintegers_have_compact_errors(self):
        for flag, limit in (('--max-steps', 20), ('--task-timeout', 86400)):
            for value in ('0', '-1', str(limit + 1), '1.5', 'invalid'):
                with self.subTest(flag=flag, value=value):
                    stream = io.StringIO()
                    with patch('orchestration.cli.Conversation') as factory, \
                         contextlib.redirect_stderr(stream), self.assertRaises(SystemExit) as raised:
                        main([flag, value])
                    self.assertEqual(raised.exception.code, 2)
                    self.assertLess(len(stream.getvalue()), 2000)
                    self.assertIn(flag, stream.getvalue())
                    self.assertIn(f'between 1 and {limit}', stream.getvalue())
                    factory.assert_not_called()

    def test_inclusive_boundaries_are_accepted_and_forwarded(self):
        for steps, timeout in ((1, 1), (20, 86400)):
            with self.subTest(steps=steps, timeout=timeout), \
                 patch('orchestration.cli.Conversation') as factory, \
                 patch('orchestration.cli.load_env_file'), \
                 contextlib.redirect_stdout(io.StringIO()):
                session = factory.return_value
                session.directory = '/reports/chat/test'
                session.last_usage = []
                session.interact.return_value = {'state': 'ANSWERED', 'answer': 'done'}
                self.assertEqual(main(['--message', 'hello', '--execute', '--max-steps', str(steps),
                                       '--task-timeout', str(timeout)]), 0)
                self.assertEqual(factory.call_args.kwargs['task_timeout'], timeout)
                self.assertEqual(session.interact.call_args.kwargs['max_steps'], steps)


if __name__ == '__main__':
    unittest.main()
