"""Structured EmulationAgent facade over the reusable emulation CLI Skill."""

import json
import re
from pathlib import Path
import subprocess
import sys

from agent.states import EmulationResult, EmulationTask


ROOT = Path(__file__).resolve().parents[2]


class EmulationAgent:
    """Coordinate preparation and a managed session without owning QEMU logic."""

    def __init__(self, root: Path = ROOT):
        self.root = root

    def command(self, task: EmulationTask) -> list[str]:
        command = [sys.executable, str(self.root / "main.py"), "emulate", task.firmware]
        if task.rootfs:
            command += ["--rootfs", task.rootfs]
        if task.service:
            command += ["--service", task.service]
        if task.http_guest_port:
            command += ["--http-guest-port", str(task.http_guest_port)]
        command += ["--network", task.network]
        if task.network == "tap":
            command += ["--tap-ifname", task.tap_ifname]
        else:
            command += ["--http-port", str(task.http_port), "--https-port", str(task.https_port), "--ssh-port", str(task.ssh_port)]
        command += ["--timeout", str(task.timeout)]
        for process in task.expect_processes:
            command += ["--expect-process", process]
        for port in task.expect_ports:
            command += ["--expect-port", str(port)]
        if task.adapt:
            if not task.goal.strip() or not (task.expect_processes or task.expect_ports):
                raise ValueError("adaptation requires a goal and an independent acceptance condition")
            command += ["--adapt", "--goal", task.goal]
        if task.build_environment:
            command.append("--build-environment")
        return command

    def run(self, task: EmulationTask) -> EmulationResult:
        try:
            command = self.command(task)
        except ValueError as error:
            return EmulationResult(status="FAILED", error=str(error))
        return self._invoke(command, timeout=None)

    def status(self, session_id: str) -> EmulationResult:
        return self._session("status", session_id)

    def plan(self, task: EmulationTask) -> EmulationResult:
        return self._prepare_operation(task, "--plan")

    def prepare(self, task: EmulationTask) -> EmulationResult:
        return self._prepare_operation(task, "--prepare")

    def _prepare_operation(self, task: EmulationTask, flag: str) -> EmulationResult:
        try:
            command = self.command(task) + [flag]
        except ValueError as error:
            return EmulationResult(status="FAILED", error=str(error))
        return self._invoke(command, timeout=None if flag == "--prepare" else 60)

    def resume(self, session_id: str) -> EmulationResult:
        return self._session("resume", session_id)

    def stop(self, session_id: str) -> EmulationResult:
        return self._session("stop", session_id)

    def _session(self, action: str, session_id: str) -> EmulationResult:
        if not re.fullmatch(r"emu-[0-9a-f]{12}", session_id):
            return EmulationResult(status="FAILED", error="Invalid session ID")
        return self._invoke([sys.executable, str(self.root / "main.py"), "emulate", action, session_id], timeout=60)

    def _invoke(self, command: list[str], timeout: int | None) -> EmulationResult:
        try:
            completed = subprocess.run(
                command, cwd=self.root, capture_output=True, text=True, timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as error:
            return EmulationResult(status="FAILED", error=str(error))
        payload = None
        decoder = json.JSONDecoder()
        for match in re.finditer(r"(?m)^\s*\{", completed.stdout):
            try:
                candidate, end = decoder.raw_decode(completed.stdout[match.start():].lstrip())
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict) and "state" in candidate:
                payload = candidate
        if payload is None:
            return EmulationResult(status="FAILED", error=(completed.stderr or completed.stdout)[-2000:])
        payload = dict(payload)
        payload["status"] = payload.pop("state")
        if completed.returncode:
            if payload["status"] not in {"NEEDS_ADAPTER", "AMBIGUOUS_ADAPTER", "NEEDS_ENVIRONMENT", "UNSUPPORTED_BACKEND", "NEEDS_ROOTFS", "NEEDS_SERVICE", "NEEDS_DEPENDENCIES", "BUILD_FAILED"}:
                payload["status"] = "FAILED"
            payload["error"] = payload.get("error") or completed.stderr[-2000:] or f"Emulation command exited with code {completed.returncode}"
        fields = EmulationResult.model_fields
        try:
            return EmulationResult.model_validate(
                {key: value for key, value in payload.items() if key in fields}
            )
        except ValueError as error:
            return EmulationResult(status="FAILED", error=f"Invalid emulation response: {error}")
