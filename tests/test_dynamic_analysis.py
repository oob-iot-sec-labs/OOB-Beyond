import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from agent.agents.dynamic import DynamicAnalysisAgent
from agent.dynamic_models import DynamicTask, ExternalMarkerTask, HttpStep, VerificationCase
from agent.states import EmulationResult, EmulationTask
from tools.dynamic_runtime import DynamicRuntime, NoRedirect


def marker_case(identifier="marker"):
    return VerificationCase(id=identifier, title="Synthetic marker verification", kind="command_marker",
                            requests=[HttpStep(method="POST", path="/fixture", body="{{token}} {{marker}}")])


class DynamicTests(unittest.TestCase):
    def test_external_wait_allows_independent_readiness_observation(self):
        waiting = EmulationResult(status='WAITING_ADAPTATION', readiness={
            'criteria': {'http': {'port': 80, 'path': '/'}}})
        self.emulation.status.side_effect = [waiting, EmulationResult(status='READY')]
        with patch('agent.agents.dynamic.time.sleep'):
            self.agent._wait_ready('emu-123456789abc', 10)
        self.assertEqual(self.emulation.status.call_count, 2)
        self.runtime.request.assert_not_called()

    def test_batch_waits_for_independent_readiness_before_requests(self):
        ready = EmulationResult(status='READY')
        self.emulation.status.side_effect = [EmulationResult(status='WAITING_ADAPTATION',
            readiness={'criteria': {'tcp_ports': [80]}}), ready, ready, ready]
        with patch('agent.agents.dynamic.time.sleep'):
            result = self.agent.run(self.task())
        self.assertEqual(result['state'], 'COMPLETED')

    def test_empty_checks_do_not_keep_dynamic_waiting(self):
        status = EmulationResult(status='WAITING_ADAPTATION', readiness={
            'criteria': {'processes': [], 'tcp_ports': [], 'http': None}})
        self.assertFalse(self.agent._readiness_pending(status))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.emulation = MagicMock()
        self.emulation.status.return_value = EmulationResult(status="READY")
        self.runtime = MagicMock()
        self.runtime.request.return_value = {"status": 200, "body": "ok"}
        self.runtime.guest.return_value = {"exit_code": 0, "output": ""}
        self.agent = DynamicAnalysisAgent(self.emulation, self.runtime, self.root)

    def task(self, cases=None):
        return DynamicTask(session_id="emu-123456789abc", base_url="http://127.0.0.1:18080",
                           cases=cases or [marker_case()])

    def test_marker_success_has_absence_check_and_independent_verification(self):
        result = self.agent.run(self.task())
        self.assertEqual(result["cases"][0]["status"], "VERIFIED")
        self.assertEqual(result["state"], "COMPLETED")
        calls = self.runtime.guest.call_args_list
        self.assertIn("test ! -e", calls[0].args[1])
        self.assertIn("cat /firmware/tmp/oob-check-", calls[1].args[1])
        self.assertIn("rm -f", calls[2].args[1])
        self.assertNotIn("printf", " ".join(call.args[1] for call in calls))
        self.emulation.stop.assert_not_called()
        self.assertTrue((Path(result["evidence"]) / "report.md").exists())

    def test_no_marker_is_not_reproduced_not_safe(self):
        self.runtime.guest.side_effect = [{"exit_code": code, "output": ""} for code in (0, 1, 0)]
        result = self.agent.run(self.task())
        self.assertEqual(result["cases"][0]["status"], "NOT_REPRODUCED")

    def test_http_200_alone_never_confirms_vulnerability(self):
        case = VerificationCase(id="http", title="HTTP observation", kind="http_observation", requests=[HttpStep(path="/")])
        result = self.agent.run(self.task([case]))
        self.assertEqual(result["cases"][0]["status"], "OBSERVED")
        self.runtime.guest.assert_not_called()

    def test_prerequisite_mismatch_skips_payload(self):
        case = marker_case()
        case.prerequisites = [HttpStep(path="/login", expected_status=[401])]
        result = self.agent.run(self.task([case]))
        self.assertEqual(result["cases"][0]["status"], "NOT_APPLICABLE")
        self.assertEqual(self.runtime.request.call_count, 1)

    def test_timeout_can_still_have_independent_marker_evidence(self):
        self.runtime.request.side_effect = TimeoutError("fixture")
        result = self.agent.run(self.task())
        self.assertEqual(result["cases"][0]["status"], "VERIFIED")

    def test_cleanup_failure_stops_remaining_cases(self):
        self.runtime.guest.side_effect = [{"exit_code": code, "output": ""} for code in (0, 0, 1)]
        result = self.agent.run(self.task([marker_case(), marker_case("second")]))
        self.assertEqual(result["state"], "FAILED")
        self.assertEqual(result["cases"][1]["status"], "NOT_EXECUTED")

    def test_unready_emulation_still_produces_report(self):
        self.emulation.status.return_value = EmulationResult(status="WAITING_ADAPTATION")
        result = self.agent.run(self.task())
        self.assertEqual(result["cases"][0]["status"], "NOT_EXECUTED")
        self.runtime.request.assert_not_called()
        self.assertEqual(json.loads((Path(result["evidence"]) / "report.json").read_text())["state"], "FAILED")

    def test_new_session_is_stopped_but_reused_session_is_not(self):
        self.emulation.run.return_value = EmulationResult(status="STARTING", session_id="emu-123456789abc")
        self.emulation.stop.return_value = EmulationResult(status="STOPPED", cleaned=True)
        task = DynamicTask(emulation=EmulationTask(firmware="fixture.bin"), base_url="http://127.0.0.1:18080", cases=[marker_case()])
        result = self.agent.run(task)
        self.assertEqual(result["state"], "COMPLETED")
        self.emulation.stop.assert_called_once_with("emu-123456789abc")

    def test_origin_and_task_validation(self):
        with self.assertRaises(ValueError):
            HttpStep(path="http://another.test/")
        with self.assertRaises(ValueError):
            DynamicTask(base_url="http://localhost", cases=[marker_case()])
        with self.assertRaises(ValueError):
            self.task([marker_case(), marker_case()])
        with self.assertRaises(ValueError):
            VerificationCase(id="bad", title="bad", kind="command_marker", requests=[HttpStep(path="/")])

    @patch("tools.dynamic_runtime.subprocess.run")
    def test_guest_nonzero_exit_is_evidence_not_transport_failure(self, run):
        run.return_value.returncode = 1
        run.return_value.stdout = '{"exit_code":1,"output":"absent"}'
        self.assertEqual(DynamicRuntime().guest("emu-123456789abc", "test false")["exit_code"], 1)

    def test_redirects_are_not_followed(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "http://another.test/"))

    def test_runtime_expands_only_fixed_origin_and_bounds_body(self):
        runtime = DynamicRuntime()
        runtime.opener = MagicMock()
        response = runtime.opener.open.return_value
        response.read.return_value = b"a" * 65537
        response.code = 200
        response.headers = {}
        result = runtime.request("http://127.0.0.1:18080", HttpStep(method="POST", path="/probe", body="{{token}}"), {"token": "unique"}, 10)
        request = runtime.opener.open.call_args.args[0]
        self.assertEqual(request.data, b"unique")
        self.assertEqual(request.full_url, "http://127.0.0.1:18080/probe")
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["body"]), 65536)

    def test_external_prepare_does_not_send_http_request(self):
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://127.0.0.1:18080")
        descriptor = self.agent.prepare_external(task, self.root / "run.json")
        self.assertEqual(descriptor["state"], "PREPARED")
        self.assertTrue(descriptor["token"].startswith("oob-check-"))
        self.assertEqual(descriptor["marker"], "/tmp/" + descriptor["token"])
        self.runtime.request.assert_not_called()
        self.assertTrue((self.root / "run.json").exists())

    def test_external_prepare_derives_base_url_after_ready(self):
        self.emulation.status.return_value = EmulationResult(
            status="READY", http="http://192.168.100.2:80/")
        task = ExternalMarkerTask(session_id="emu-123456789abc")
        descriptor = self.agent.prepare_external(task, self.root / "derived.json")
        self.assertEqual(descriptor["base_url"], "http://192.168.100.2:80/")
        self.runtime.request.assert_not_called()

    def test_external_verify_checks_and_cleans_marker(self):
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://127.0.0.1:18080")
        self.agent.prepare_external(task, self.root / "run.json")
        result = self.agent.verify_external(self.root / "run.json")
        self.assertEqual(result["state"], "VERIFIED")
        calls = self.runtime.guest.call_args_list
        self.assertIn("test -f", calls[-2].args[1])
        self.assertIn("rm -f", calls[-1].args[1])
        self.runtime.request.assert_not_called()

    def test_external_guest_command_failure_is_not_negative_evidence(self):
        for code in (2, 127):
            with self.subTest(exit_code=code):
                self.runtime.guest.side_effect = None
                descriptor = self.agent.prepare_external(ExternalMarkerTask(
                    session_id="emu-123456789abc", base_url="http://localhost"))
                self.runtime.guest.side_effect = [
                    {"exit_code": code, "output": "Guest check failed"},
                    {"exit_code": 0, "output": ""}]
                result = self.agent.verify_external(descriptor["run_file"])
                self.assertEqual(result["state"], "FAILED")
                self.assertEqual(result["verification_state"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(result["errors"][0]["stage"], "verification")
                self.assertFalse(result["cleanup_failed"])

    def test_prepare_guest_check_failure_never_prepares_run(self):
        self.runtime.guest.return_value = {"exit_code": 127, "output": "check unavailable"}
        result = self.agent.prepare_external(ExternalMarkerTask(
            session_id="emu-123456789abc", base_url="http://localhost"))
        self.assertEqual(result["state"], "FAILED")
        self.assertIn("Guest exit code 127", result["error"])
        self.runtime.request.assert_not_called()

    def test_batch_guest_check_failure_stops_further_requests(self):
        self.runtime.guest.side_effect = [
            {"exit_code": code, "output": ""} for code in (0, 2, 0)]
        result = self.agent.run(self.task([marker_case(), marker_case("second")]))
        self.assertEqual(result["cases"][0]["status"], "EXECUTION_FAILED")
        self.assertEqual(result["cases"][1]["status"], "NOT_EXECUTED")
        self.assertEqual(self.runtime.request.call_count, 1)

    def test_marker_shell_protocol_preserves_read_errors_and_transport(self):
        marker = self.root / "marker with spaces"
        command = self.agent._marker_command(str(marker), "expected-token")
        def execute(prefix=""):
            # The suffix models the transport's completion delimiter, which
            # must survive both ordinary negatives and read failures.
            result = subprocess.run(["/bin/sh", "-c", prefix + command +
                                     '; oob_rc=$?; printf "DONE:%s" "$oob_rc"'],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            return result.stdout
        self.assertEqual(execute(), "DONE:1")
        marker.write_text("wrong-token")
        self.assertEqual(execute(), "DONE:1")
        marker.write_text("expected-token\n")
        self.assertEqual(execute(), "DONE:0")
        self.assertEqual(execute("cat() { return 1; }; "), "DONE:2")
        self.assertEqual(execute("test() { return 127; }; "), "DONE:127")

    def test_external_transport_failure_preserves_report_and_attempts_cleanup(self):
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://localhost")
        descriptor = self.agent.prepare_external(task, "run.json")
        self.runtime.guest.side_effect = [RuntimeError("serial unavailable"), {"exit_code": 0, "output": ""}]
        result = self.agent.verify_external(descriptor["run_file"])
        self.assertEqual(result["state"], "FAILED")
        self.assertEqual(result["errors"][0]["stage"], "verification")
        self.assertFalse(result["cleanup_failed"])
        self.assertTrue((Path(descriptor["evidence"]) / "report.json").exists())

    def test_external_invalid_marker_path_is_rejected_before_guest_execution(self):
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://localhost")
        descriptor = self.agent.prepare_external(task, "run.json")
        descriptor["observed_path"] = "/etc/passwd"
        Path(descriptor["run_file"]).write_text(json.dumps(descriptor))
        self.runtime.guest.reset_mock()
        with self.assertRaises(ValueError):
            self.agent.verify_external(descriptor["run_file"])
        self.runtime.guest.assert_not_called()

    def test_external_relative_run_file_is_kept_under_report_directory(self):
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://127.0.0.1:18080")
        descriptor = self.agent.prepare_external(task, "external-run.json")
        run_file = Path(descriptor["run_file"])
        self.assertEqual(run_file.parent, Path(descriptor["evidence"]))
        self.assertTrue(run_file.exists())

    def test_external_session_cleanup_failure_preserves_verified_evidence(self):
        self.emulation.run.return_value = EmulationResult(status="STARTING", session_id="emu-123456789abc")
        task = ExternalMarkerTask(emulation=EmulationTask(firmware="fixture.bin"), base_url="http://localhost")
        descriptor = self.agent.prepare_external(task, "run.json")
        self.emulation.stop.return_value = EmulationResult(status="FAILED", cleaned=False)
        result = self.agent.verify_external(descriptor["run_file"])
        self.assertEqual(result["state"], "FAILED")
        self.assertEqual(result["verification_state"], "VERIFIED")
        self.assertEqual(result["errors"][0]["stage"], "session_cleanup")

    def test_external_prepare_failure_is_saved(self):
        self.emulation.status.return_value = EmulationResult(status="FAILED")
        task = ExternalMarkerTask(session_id="emu-123456789abc", base_url="http://localhost")
        result = self.agent.prepare_external(task)
        self.assertEqual(result["state"], "FAILED")
        saved = json.loads((Path(result["evidence"]) / "report.json").read_text())
        self.assertEqual(saved["stage"], "prepare")
        self.runtime.guest.assert_not_called()

    @patch("agent.dynamic_cli.DynamicAnalysisAgent")
    def test_cli_explicit_run_and_conflicting_sources(self, agent_class):
        from agent.dynamic_cli import main
        from contextlib import redirect_stdout, redirect_stderr
        import io
        path = self.root / "task.json"
        path.write_text(self.task().model_dump_json())
        agent_class.return_value.run.return_value = {"state": "COMPLETED"}
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["run", str(path)]), 0)
        agent_class.return_value.run.assert_called_once()
        agent_class.reset_mock()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(["prepare", "--session-id", "emu-123456789abc", "--firmware", "fixture.bin"])
        self.assertEqual(raised.exception.code, 2)
        agent_class.assert_not_called()


if __name__ == "__main__":
    unittest.main()
