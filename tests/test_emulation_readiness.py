import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from emulation.readiness import ReadinessMonitor


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.report = Path(directory.name)
        self.now = 0
        self.config = {"adapt": False, "network": "local", "http_port": 18080,
                       "expect_process": ["mic"], "expect_port": [], "observe_seconds": 10,
                       "profile": {"adaptation_required": True}}
        self.guest = MagicMock()
        self.guest.execute.return_value = {"exit_code": 0, "output": "123\n"}
        self.monitor = ReadinessMonitor(self.config, self.report, "127.0.0.1", clock=lambda: self.now)

    def test_without_adaptation_checks_actual_service_over_window(self):
        first = self.monitor.sample(self.guest)
        self.assertEqual(first["state"], "WAITING_ADAPTATION")
        self.assertTrue(first["readiness"]["healthy"])
        self.now = 10
        self.assertEqual(self.monitor.sample(self.guest)["state"], "READY")
        self.guest.execute.assert_called_with("pidof mic", timeout=10)

    def test_empty_criteria_never_ready(self):
        self.config["expect_process"] = []
        self.monitor.sample(self.guest)
        self.now = 1000
        result = self.monitor.sample(self.guest)
        self.assertEqual(result["state"], "WAITING_ADAPTATION")
        self.assertIn("No service acceptance", result["readiness"]["reason"])
        self.guest.execute.assert_not_called()

    def test_readiness_survives_facade_and_controls_dynamic_wait(self):
        from agent.agents.dynamic import DynamicAnalysisAgent
        from agent.agents.emulation import EmulationAgent
        from agent.states import EmulationResult

        payload = self.monitor.sample(self.guest)
        completed = MagicMock(returncode=0, stdout=json.dumps(payload), stderr="")
        with patch("agent.agents.emulation.subprocess.run", return_value=completed):
            status = EmulationAgent().status("emu-123456789abc")
        self.assertEqual(status.readiness, payload["readiness"])
        self.assertTrue(DynamicAnalysisAgent._readiness_pending(status))
        self.assertFalse(DynamicAnalysisAgent._readiness_pending(
            EmulationResult(status="WAITING_ADAPTATION")))
        self.config["expect_process"] = []
        payload = self.monitor.sample(self.guest)
        completed.stdout = json.dumps(payload)
        with patch("agent.agents.emulation.subprocess.run", return_value=completed):
            status = EmulationAgent().status("emu-123456789abc")
        self.assertFalse(DynamicAnalysisAgent._readiness_pending(status))

    def test_failure_resets_window_and_degraded_recovers(self):
        self.monitor.sample(self.guest)
        self.now = 10
        self.assertEqual(self.monitor.sample(self.guest)["state"], "READY")
        self.guest.execute.return_value = {"exit_code": 1, "output": ""}
        self.now = 11
        self.assertEqual(self.monitor.sample(self.guest)["state"], "DEGRADED")
        self.guest.execute.return_value = {"exit_code": 0, "output": "123"}
        self.now = 20
        result = self.monitor.sample(self.guest)
        self.assertEqual(result["state"], "DEGRADED")
        self.assertEqual(result["readiness"]["stable_seconds"], 0)
        self.now = 30
        self.assertEqual(self.monitor.sample(self.guest)["state"], "READY")
        self.monitor.reset()
        self.assertEqual(self.monitor.sample(self.guest)["state"], "DEGRADED")

    def test_all_process_and_port_requirements_must_pass(self):
        self.config["expect_port"] = [80, 443]
        self.guest.execute.side_effect = [{"exit_code": 1, "output": ""},
            {"exit_code": 0, "output": "tcp 0 0 0.0.0.0:80 0.0.0.0:* LISTEN\n"}]
        result = self.monitor.sample(self.guest)
        self.assertFalse(result["readiness"]["healthy"])
        self.assertEqual(result["health_failures"], ["Missing process: mic", "Missing TCP listener: 443"])

    @patch("emulation.readiness.http.client.HTTPConnection")
    def test_http_retries_refresh_evidence_and_can_be_only_condition(self, connection):
        self.config["expect_process"] = []
        self.config["profile"]["http_probe"] = {"port": 80, "path": "/"}
        client = connection.return_value
        response = client.getresponse.return_value
        response.status = 307
        response.getheaders.return_value = [("Location", "/login")]
        response.read.return_value = b"redirect"
        client.request.side_effect = [ConnectionResetError("reset"), None, None, OSError("gone")]
        first = self.monitor.sample(self.guest)
        self.assertIsNone(first["http"])
        self.assertIn("reset", json.loads((self.report / "http.json").read_text())["error"])
        self.now = 5
        result = self.monitor.sample(self.guest)
        self.assertEqual(result["http_status"], 307)
        self.assertEqual(result["state"], "WAITING_ADAPTATION")
        self.now = 15
        self.assertEqual(self.monitor.sample(self.guest)["state"], "READY")
        self.now = 16
        failed = self.monitor.sample(self.guest)
        self.assertEqual(failed["state"], "DEGRADED")
        self.assertIsNone(failed["http"])
        self.assertIsNone(failed["http_status"])
        self.assertIsNone(json.loads((self.report / "http.json").read_text())["status"])
        connection.assert_called_with("127.0.0.1", 18080, timeout=10)
        self.assertEqual(client.close.call_count, 4)
        self.assertEqual(len((self.report / "readiness.jsonl").read_text().splitlines()), 4)

    @patch("emulation.readiness.http.client.HTTPConnection")
    def test_tap_uses_guest_port_and_http_does_not_override_missing_process(self, connection):
        self.config["network"] = "tap"
        self.config["profile"]["http_probe"] = {"port": 8080, "path": "/status"}
        response = connection.return_value.getresponse.return_value
        response.status = 401
        response.getheaders.return_value = []
        response.read.return_value = b"auth required"
        self.guest.execute.return_value = {"exit_code": 1, "output": ""}
        self.monitor.host = "192.168.100.2"
        result = self.monitor.sample(self.guest)
        self.assertEqual(result["http"], "http://192.168.100.2:8080/status")
        self.assertFalse(result["readiness"]["healthy"])
        connection.assert_called_with("192.168.100.2", 8080, timeout=10)


if __name__ == "__main__":
    unittest.main()
