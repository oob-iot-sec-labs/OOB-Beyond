import json
from pathlib import Path
import unittest
from unittest.mock import patch

from agent.agents.emulation import EmulationAgent
from agent.states import EmulationTask, FirmwareAuditState
from agent.nodes.emulation import emulation_node


class EmulationAgentTests(unittest.TestCase):
    def setUp(self):
        self.agent = EmulationAgent(Path("/workspace"))

    def test_local_command_uses_forwarding_ports(self):
        command = self.agent.command(EmulationTask(firmware="firmware/sample.bin"))
        self.assertIn("--network", command)
        self.assertIn("local", command)
        self.assertIn("--http-port", command)
        self.assertIn("--https-port", command)
        self.assertIn("--ssh-port", command)

    def test_tap_command_does_not_use_forwarding_ports(self):
        command = self.agent.command(EmulationTask(
            firmware="firmware/sample.bin", network="tap", tap_ifname="labtap1"
        ))
        self.assertIn("--tap-ifname", command)
        self.assertIn("labtap1", command)
        self.assertNotIn("--http-port", command)
        self.assertNotIn("--https-port", command)
        self.assertNotIn("--ssh-port", command)

    def test_adaptation_requires_goal_and_acceptance(self):
        with self.assertRaisesRegex(ValueError, "goal"):
            self.agent.command(EmulationTask(firmware="sample.bin", adapt=True))
        with self.assertRaisesRegex(ValueError, "acceptance"):
            self.agent.command(EmulationTask(
                firmware="sample.bin", adapt=True, goal="start service"
            ))

    @patch("agent.agents.emulation.subprocess.run")
    def test_run_maps_session_state_and_ignores_extra_cli_metadata(self, run):
        run.return_value.stdout = "Preparing firmware...\n" + json.dumps({
            "state": "READY", "session_id": "emu-test", "created": 1.0,
            "worker_pid": 123, "ssh_verified": True,
            "access_mode": "ssh", "next_steps": ["connect"],
        }, indent=2)
        run.return_value.stderr = ""
        run.return_value.returncode = 0
        result = self.agent.run(EmulationTask(firmware="sample.bin"))
        self.assertEqual(result.status, "READY")
        self.assertEqual(result.session_id, "emu-test")
        self.assertTrue(result.ssh_verified)
        self.assertEqual(result.access_mode, "ssh")

    @patch("agent.agents.emulation.subprocess.run")
    def test_run_without_json_returns_failed_result(self, run):
        run.return_value.stdout = "not json"
        run.return_value.stderr = "startup failed"
        run.return_value.returncode = 1
        result = self.agent.run(EmulationTask(firmware="sample.bin"))
        self.assertEqual(result.status, "FAILED")
        self.assertIn("startup failed", result.error)

    @patch("agent.nodes.emulation.EmulationAgent.run")
    def test_node_keeps_audit_flow_for_failed_emulation(self, run):
        from agent.states import EmulationResult
        run.return_value = EmulationResult(status="FAILED", error="guest failed")
        state = FirmwareAuditState(
            task_id="test", emulation_task=EmulationTask(firmware="sample.bin"),
            status="AUDITED"
        )
        result = emulation_node(state)
        self.assertEqual(result["status"], "AUDITED")
        self.assertEqual(result["error_message"], "guest failed")

    @patch("agent.agents.emulation.subprocess.run")
    def test_nonzero_exit_cannot_report_ready(self, run):
        run.return_value.stdout = '{"state": "READY"}'
        run.return_value.stderr = "failure"
        run.return_value.returncode = 1
        self.assertEqual(self.agent.run(EmulationTask(firmware="sample.bin")).status, "FAILED")

    @patch("agent.agents.emulation.subprocess.run")
    def test_preparation_blocker_and_unknown_state(self, run):
        run.return_value.stderr = ""
        run.return_value.returncode = 1
        run.return_value.stdout = json.dumps({"state": "AMBIGUOUS_ADAPTER", "next_steps": ["select adapter"]}, indent=2)
        result = self.agent.run(EmulationTask(firmware="sample.bin"))
        self.assertEqual(result.status, "AMBIGUOUS_ADAPTER")
        self.assertEqual(result.next_steps, ["select adapter"])
        run.return_value.returncode = 0
        run.return_value.stdout = '{"state": "INVALID"}'
        self.assertEqual(self.agent.run(EmulationTask(firmware="sample.bin")).status, "FAILED")

    @patch("agent.agents.emulation.subprocess.run")
    def test_session_controls_and_invalid_identifier(self, run):
        run.return_value.stdout = '{"state": "STOPPED", "cleaned": true}'
        run.return_value.stderr = ""
        run.return_value.returncode = 0
        for action in ("status", "resume", "stop"):
            result = getattr(self.agent, action)("emu-123456789abc")
            self.assertEqual(result.status, "STOPPED")
            self.assertEqual(run.call_args.args[0][-2:], [action, "emu-123456789abc"])
        run.reset_mock()
        self.assertEqual(self.agent.stop("../bad").status, "FAILED")
        run.assert_not_called()

    def test_graph_routing_is_opt_in(self):
        from agent.graph import _after_audit, app
        state = FirmwareAuditState(task_id="test", status="AUDITED")
        self.assertEqual(_after_audit(state), "report")
        state.emulation_task = EmulationTask(firmware="sample.bin")
        self.assertEqual(_after_audit(state), "emulation")
        self.assertIn("emulation", app.get_graph().nodes)
        state.status = "FAILED"
        self.assertEqual(_after_audit(state), "stop")

    def test_report_includes_emulation_snapshot(self):
        from agent.nodes.report import readable_report
        from agent.states import EmulationResult
        state = FirmwareAuditState(task_id="test", emulation_result=EmulationResult(status="STARTING", session_id="emu-123456789abc"))
        report = readable_report(state, "test")
        self.assertIn("emu-123456789abc", report)
        self.assertIn("STARTING 不代表服务就绪", report)


if __name__ == "__main__":
    unittest.main()
