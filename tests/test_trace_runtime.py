import base64
import re
import unittest
from tools.trace_runtime import GuestTrace, MAX_TRACE_BYTES


class Runtime:
    def __init__(self, mode="ok", trace=b"123 execve(...) = 0\n", control=b"", code="0"):
        self.commands = []
        self.mode, self.trace, self.control, self.code = mode, trace, control, code

    def guest(self, session_id, command):
        self.commands.append(command)
        token = re.search(r"OOBTRACE_[a-f0-9]{32}", command).group()
        if ":TRACE_BEGIN" in command:
            output = "\n".join((token + ":TRACE_BEGIN", base64.b64encode(self.trace).decode(),
                                token + ":TRACE_END", token + ":CONTROL_BEGIN",
                                base64.b64encode(self.control).decode(), token + ":CONTROL_END",
                                token + ":EXIT:" + self.code))
        elif "mkdir /tmp/" in command:
            if self.mode == "missing":
                output = token + ":STATE:NEEDS_DEPENDENCIES:strace,timeout\n"
            elif self.mode == "echo":
                output = "printf '" + token + ":STATE:STARTED'\n"
            else:
                output = "\n".join((token + ":STATE:STARTED", token + ":TARGET:900",
                                    token + ":PID:456", token + ":BIRTH:901"))
        else:
            output = token + ":STATE:STOPPED\n"
        return {"exit_code": 0, "output": output}


class TraceRuntimeTests(unittest.TestCase):
    def test_lifecycle(self):
        runtime = Runtime()
        collector = GuestTrace(runtime)
        handle = collector.start("emu-test", 123, 5)
        self.assertEqual(handle["status"], "STARTED")
        self.assertIn("TracerPid", runtime.commands[0])
        self.assertIn("ulimit -f 2048", runtime.commands[0])
        self.assertIn("timeout -s INT -k 2 5", runtime.commands[0])
        result = collector.collect("emu-test", handle)
        self.assertEqual(result["status"], "COLLECTED")
        self.assertTrue(result["cleanup"]["stopped"])
        self.assertIn("execve", result["trace"])
        self.assertIn("kill -INT 456", runtime.commands[1])
        self.assertNotIn("kill -INT 123", runtime.commands[1])
        self.assertIn("/cmdline", runtime.commands[1])
        self.assertTrue(collector.stop("emu-test", handle)["stopped"])

    def test_dependencies_and_echo_not_evidence(self):
        result = GuestTrace(Runtime("missing")).start("s", 123)
        self.assertEqual(result["status"], "NEEDS_DEPENDENCIES")
        self.assertEqual(result["missing_dependencies"], ["strace", "timeout"])
        self.assertEqual(GuestTrace(Runtime("echo")).start("s", 123)["status"], "FAILED")

    def test_validation_before_guest_execution(self):
        runtime = Runtime()
        collector = GuestTrace(runtime)
        for pid in (True, "123; reboot", 0, -1):
            with self.assertRaises(ValueError):
                collector.start("s", pid)
        for duration in (0, 301, True):
            with self.assertRaises(ValueError):
                collector.start("s", 123, duration)
        with self.assertRaises(ValueError):
            collector.stop("s", {"id": "../../etc"})
        self.assertFalse(runtime.commands)

    def test_attach_failure_cannot_be_completed(self):
        runtime = Runtime(control=b"strace: attach: ptrace: Operation not permitted", code="1")
        collector = GuestTrace(runtime)
        result = collector.collect("s", collector.start("s", 123))
        self.assertEqual(result["status"], "FAILED")

    def test_truncation_and_timeout_exit(self):
        runtime = Runtime(trace=b"x" * (MAX_TRACE_BYTES + 1), code="124")
        collector = GuestTrace(runtime)
        result = collector.collect("s", collector.start("s", 123))
        self.assertEqual(result["status"], "COLLECTED")
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["trace"]), MAX_TRACE_BYTES)
        self.assertLess(len(result["raw"]["output"]), 128 * 1024)

    def test_stop_transport_error(self):
        runtime = Runtime()
        collector = GuestTrace(runtime)
        handle = collector.start("s", 123)
        def fail(*args):
            raise RuntimeError("connection lost")
        runtime.guest = fail
        self.assertFalse(collector.stop("s", handle)["stopped"])

    def test_missing_raw_files_are_not_empty_success(self):
        import subprocess
        from unittest.mock import patch
        class ShellRuntime:
            def guest(self, session, command):
                result = subprocess.run(['sh', '-c', command], capture_output=True, text=True)
                return {'exit_code': result.returncode, 'output': result.stdout}
        collector = GuestTrace(ShellRuntime())
        import uuid
        handle = {'id': uuid.uuid4().hex, 'pid': 123, 'duration': 5,
                  'target_starttime': 1, 'tracer_pid': 456, 'tracer_starttime': 2}
        with patch.object(collector, 'stop', return_value={'stopped': True, 'status': 'STOPPED'}):
            self.assertEqual(collector.collect('s', handle)['status'], 'FAILED')

    def test_discovered_identity_checked_before_attachment(self):
        runtime = Runtime()
        GuestTrace(runtime).start('s', 123, expected_starttime=900)
        command = runtime.commands[0]
        self.assertLess(command.index('[ "$target" = 900 ]'), command.index('mkdir /tmp/'))


if __name__ == "__main__":
    unittest.main()
