import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock

from agent.agents.trace import TraceAgent
from agent.dynamic_models import TraceTask


class TraceAgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.emulation = Mock()
        status = Mock(status='READY', evidence=str(self.root))
        status.model_dump.return_value = {'status': 'READY', 'evidence': str(self.root)}
        self.emulation.status.return_value = status
        self.collector = Mock()
        self.collector.start.return_value = {'id': 'a' * 32, 'status': 'STARTED'}
        self.collector.collect.return_value = {'status': 'COLLECTED', 'trace': '123 12:00:00 openat(3) = 4\n'}
        self.collector.stop.return_value = {'status': 'STOPPED'}
        self.agent = TraceAgent(self.emulation, runtime=Mock(), reports=self.root,
                                collector=self.collector, clock=Mock(side_effect=[0, 2]),
                                sleep=Mock())
        self.addCleanup(self.tmp.cleanup)

    def test_collects_and_preserves_external_request_boundary(self):
        result = self.agent.run(TraceTask(session_id='emu-' + 'a' * 12, pid=42, duration=1))
        self.assertEqual(result['state'], 'COMPLETED')
        self.assertEqual(result['observation']['syscall_counts'], {'openat': 1})
        self.collector.start.assert_called_once()
        self.collector.stop.assert_called_once()
        self.assertIn('trace.log', result['trace_path'])

    def test_missing_attach_is_not_reported_as_observation(self):
        self.collector.start.return_value = {'id': 'b' * 32, 'status': 'NEEDS_DEPENDENCIES'}
        result = self.agent.run(TraceTask(session_id='emu-' + 'a' * 12, pid=42))
        self.assertEqual(result['state'], 'NEEDS_DEPENDENCIES')
        self.assertNotIn('observation', result)


if __name__ == '__main__':
    unittest.main()
