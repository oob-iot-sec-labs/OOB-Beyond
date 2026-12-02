import base64
import re
import socket
import subprocess
import unittest

from tools.service_discovery import GuestServiceDiscovery


SESSION = "emu-0123456789ab"


class Runtime:
    def __init__(self, rows=(), done="0", code=0, dependency=False):
        self.rows, self.done, self.code = rows, done, code
        self.dependency = dependency
        self.commands = []

    def guest(self, session, command):
        self.commands.append(command)
        token = re.search(r"OOBDISC_[a-f0-9]{32}", command)[0]
        output = [f"{token}:ROW:{pid}:{birth}:{base64.b64encode(name.encode()).decode()}" for pid, birth, name in self.rows]
        if self.dependency:
            output.append(token + ":DEPENDENCY")
        elif self.done is not None:
            output.append(token + ":DONE:" + self.done)
        return {"exit_code": self.code, "output": "\r\n".join(output)}


class ServiceDiscoveryTests(unittest.TestCase):
    def test_unique_and_multiple_owners(self):
        runtime = Runtime([(42, 1700, "mic")])
        result = GuestServiceDiscovery(runtime).discover(SESSION, port=37215)
        self.assertEqual(result["status"], "FOUND")
        self.assertEqual(result["candidates"], [{"pid": 42, "starttime": 1700, "service": "mic", "port": 37215}])
        self.assertIn("915F", runtime.commands[0])
        result = GuestServiceDiscovery(Runtime([(42, 1700, "mic"), (43, 1800, "mic")])).discover(SESSION, service="mic")
        self.assertEqual(result["status"], "AMBIGUOUS")

    def test_incomplete_never_auto_selects(self):
        result = GuestServiceDiscovery(Runtime([(42, 1700, "mic")], done="1")).discover(SESSION, port=80)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertTrue(result["truncated"])

    def test_missing_failure_and_dependency(self):
        self.assertEqual(GuestServiceDiscovery(Runtime()).discover(SESSION, port=80)["status"], "NOT_FOUND")
        for runtime in (Runtime(done=None), Runtime(code=124)):
            self.assertEqual(GuestServiceDiscovery(runtime).discover(SESSION, port=80)["status"], "FAILED")
        result = GuestServiceDiscovery(Runtime(dependency=True)).discover(SESSION, port=80)
        self.assertEqual(result["status"], "NEEDS_DEPENDENCIES")
        self.assertEqual(result["missing_dependencies"], [])

    def test_inputs_rejected_before_execution(self):
        runtime = Runtime()
        finder = GuestServiceDiscovery(runtime)
        for kwargs in ({}, {"port": True}, {"port": 0}, {"port": 65536}, {"service": "mic;id"}, {"service": "$(id)"}, {"service": "/bin/mic"}):
            with self.assertRaises(ValueError):
                finder.discover(SESSION, **kwargs)
        with self.assertRaises(ValueError):
            finder.discover("emu-x;id", port=80)
        self.assertFalse(runtime.commands)

    def test_duplicate_identity_rejected(self):
        result = GuestServiceDiscovery(Runtime([(42, 1, "mic"), (42, 2, "mic")])).discover(SESSION, port=80)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["candidates"], [])

    def test_shell_script_discovers_real_local_listener(self):
        # Exercise real procfs parsing and inode -> fd ownership, without any firmware.
        import os
        class LocalRuntime:
            def guest(self, session, command):
                completed = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=20)
                return {"exit_code": completed.returncode, "output": completed.stdout}
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            result = GuestServiceDiscovery(LocalRuntime()).discover(SESSION, port=listener.getsockname()[1])
        self.assertIn(result["status"], ("FOUND", "INCOMPLETE"), result)
        self.assertIn(os.getpid(), [row["pid"] for row in result["candidates"]], result)


if __name__ == "__main__":
    unittest.main()
