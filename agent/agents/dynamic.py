"""Serial dynamic verification with explicit evidence and cleanup boundaries."""

from datetime import datetime, timezone
import json
import re
import sys
from pathlib import Path
import shlex
import time
import uuid

from agent.agents.emulation import EmulationAgent
from agent.dynamic_models import DynamicTask, ExternalMarkerTask
from tools.dynamic_runtime import DynamicRuntime, ROOT


class DynamicAnalysisAgent:
    def __init__(self, emulation=None, runtime=None, reports=None):
        self.emulation = emulation or EmulationAgent()
        self.runtime = runtime or DynamicRuntime()
        self.reports = Path(reports or ROOT / "reports" / "dynamic")

    def run(self, task: DynamicTask):
        identifier = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "-" + uuid.uuid4().hex[:8]
        directory = self.reports / ("动态验证报告_" + identifier)
        directory.mkdir(parents=True, mode=0o700)
        result = {"schema_version": 1, "session_id": task.session_id, "state": "RUNNING",
                  "cases": [], "evidence": str(directory), "limitations": [
                      "未复现不等于不存在漏洞；HTTP 响应本身不能证明命令执行。",
                      "用例必须可清理；当前不支持自动快照恢复、崩溃取证或令牌提取。"]}
        owned = False
        session_id = task.session_id
        try:
            if task.emulation:
                launch = self.emulation.run(task.emulation)
                session_id = launch.session_id
                owned = bool(session_id)
                result["launch"] = launch.model_dump()
                result["session_id"] = session_id
                if not session_id:
                    raise RuntimeError(launch.error or launch.status)
            deadline = time.monotonic() + task.ready_timeout
            while True:
                status = self.emulation.status(session_id)
                result["session_status"] = status.model_dump()
                if status.status == "READY":
                    break
                if not self._readiness_pending(status):
                    raise RuntimeError("Session is not ready: " + status.status)
                if time.monotonic() >= deadline:
                    raise RuntimeError("Timed out waiting for READY")
                time.sleep(1)
            for case in task.cases:
                if self.emulation.status(session_id).status != "READY":
                    raise RuntimeError("Session lost readiness; remaining cases were not executed")
                record = self._case(task, case, session_id, directory)
                result["cases"].append(record)
                self._save(directory, result)
                if record["status"] in {"EXECUTION_FAILED", "INSUFFICIENT_EVIDENCE"} or record.get("cleanup_failed"):
                    raise RuntimeError("Batch stopped; inspect case evidence before continuing")
                if self.emulation.status(session_id).status != "READY":
                    raise RuntimeError("Session lost readiness after verification")
            result["state"] = "COMPLETED"
        except KeyboardInterrupt:
            result.update(state="FAILED", error="Cancelled by user")
        except Exception as error:
            result.update(state="FAILED", error=str(error))
        finally:
            if owned and task.stop_created_session:
                try:
                    stopped = self.emulation.stop(session_id)
                    result["cleanup"] = stopped.model_dump()
                    if not stopped.cleaned:
                        result.update(state="FAILED", cleanup_error="Session cleanup was not confirmed")
                except Exception as error:
                    result.update(state="FAILED", cleanup_error=str(error))
            completed_ids = {record["id"] for record in result["cases"]}
            for case in task.cases:
                if case.id not in completed_ids:
                    result["cases"].append({"id": case.id, "status": "NOT_EXECUTED"})
            self._save(directory, result)
        return result

    def prepare_external(self, task: ExternalMarkerTask, run_file=None):
        """Prepare evidence state; the HTTP request is sent by the operator."""
        identifier = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "-" + uuid.uuid4().hex[:8]
        directory = self.reports / ("外部标记验证_" + identifier)
        directory.mkdir(parents=True, mode=0o700)
        session_id = task.session_id
        owned = False
        try:
            if task.emulation:
                launch = self.emulation.run(task.emulation)
                session_id = launch.session_id
                owned = bool(session_id)
                if not session_id:
                    raise RuntimeError(launch.error or launch.status)
            self._wait_ready(session_id, task.ready_timeout)
            status = self.emulation.status(session_id)
            base_url = task.base_url or status.http
            if not base_url:
                raise RuntimeError("READY session did not provide an HTTP address; specify base_url explicitly")
            # Reuse the same origin validation as the task contract after
            # deriving it from the deterministic emulation result.
            from urllib.parse import urlsplit
            parsed = urlsplit(base_url)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query
                    or parsed.fragment or parsed.path not in {"", "/"}):
                raise RuntimeError("Derived HTTP address is not a valid HTTP(S) origin")
            token = "oob-check-" + uuid.uuid4().hex
            marker = "/tmp/" + token
            observed = task.marker_root + "/" + token
            quoted = shlex.quote(observed)
            before = self.runtime.guest(session_id, f"test ! -e {quoted} && test ! -L {quoted}")
            if not self._marker_matches(before):
                raise RuntimeError("Marker absence could not be established")
            descriptor = {
                "schema_version": 1, "state": "PREPARED", "session_id": session_id,
                "base_url": base_url, "case_id": task.case_id, "title": task.title,
                "token": token, "marker": marker, "observed_path": observed,
                "marker_root": task.marker_root, "owned_session": owned,
                "stop_created_session": task.stop_created_session,
                "evidence": str(directory), "prepared_at": datetime.now(timezone.utc).isoformat(),
                "before": before,
                "limitations": ["请求由外部客户端发送；本工具不生成或发送载荷。"],
            }
            requested = Path(run_file) if run_file else None
            if requested is None:
                output = directory / "run.json"
            elif requested.is_absolute():
                output = requested
            else:
                output = directory / requested.name
            output.parent.mkdir(parents=True, exist_ok=True)
            descriptor["run_file"] = str(output)
            output.write_text(json.dumps(descriptor, ensure_ascii=False, indent=2), encoding="utf-8")
            return descriptor
        except Exception as error:
            failure = {"state": "FAILED", "stage": "prepare", "session_id": session_id,
                       "error": str(error), "error_type": type(error).__name__,
                       "evidence": str(directory)}
            if owned and task.stop_created_session and session_id:
                try:
                    failure["session_cleanup"] = self.emulation.stop(session_id).model_dump()
                except Exception as cleanup_error:
                    failure["cleanup_error"] = str(cleanup_error)
            (directory / "report.json").write_text(json.dumps(failure, ensure_ascii=False, indent=2), encoding="utf-8")
            return failure

    def verify_external(self, run_file):
        """Verify and clean a prepared external marker run."""
        descriptor = json.loads(Path(run_file).read_text(encoding="utf-8"))
        if descriptor.get("state") != "PREPARED":
            raise ValueError("External run is not in PREPARED state")
        if not re.fullmatch(r"emu-[0-9a-f]{12}", str(descriptor.get("session_id", ""))):
            raise ValueError("Invalid session ID in run descriptor")
        if not re.fullmatch(r"oob-check-[0-9a-f]{32}", str(descriptor.get("token", ""))):
            raise ValueError("Invalid marker token in run descriptor")
        root = descriptor.get("marker_root")
        if root not in {"/tmp", "/firmware/tmp"} or descriptor.get("observed_path") != root + "/" + descriptor["token"]:
            raise ValueError("Invalid observed marker path in run descriptor")
        if not isinstance(descriptor.get("evidence"), str):
            raise ValueError("Missing evidence directory")
        for flag in ("owned_session", "stop_created_session"):
            if type(descriptor.get(flag)) is not bool:
                raise ValueError("Invalid session ownership/cleanup flag")
        session_id = descriptor["session_id"]
        observed = descriptor["observed_path"]
        token = descriptor["token"]
        quoted = shlex.quote(observed)
        directory = Path(descriptor["evidence"])
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        result = dict(descriptor, state="INSUFFICIENT_EVIDENCE", errors=[])
        try:
            verification = self.runtime.guest(
                session_id, self._marker_command(observed, token))
            result["verification"] = verification
            result["state"] = "VERIFIED" if self._marker_matches(verification) else "NOT_REPRODUCED"
        except Exception as error:
            result["errors"].append({"stage": "verification", "type": type(error).__name__, "message": str(error)})
        result["verification_state"] = result["state"]
        try:
            cleanup = self.runtime.guest(session_id, f"rm -f {quoted} && test ! -e {quoted} && test ! -L {quoted}")
            result["cleanup"] = cleanup
            result["cleanup_failed"] = cleanup["exit_code"] != 0
            if result["cleanup_failed"]:
                result["errors"].append({"stage": "marker_cleanup", "message": "Guest cleanup returned nonzero"})
        except Exception as error:
            result["cleanup_failed"] = True
            result["errors"].append({"stage": "marker_cleanup", "type": type(error).__name__, "message": str(error)})
        if descriptor.get("owned_session") and descriptor.get("stop_created_session"):
            try:
                stopped = self.emulation.stop(session_id)
                result["session_cleanup"] = stopped.model_dump()
                if stopped.status != "STOPPED" or stopped.cleaned is not True:
                    result["errors"].append({"stage": "session_cleanup", "message": "Session stop/cleanup not confirmed"})
            except Exception as error:
                result["errors"].append({"stage": "session_cleanup", "type": type(error).__name__, "message": str(error)})
        if result["errors"]:
            result["state"] = "FAILED"
        result["verified_at"] = datetime.now(timezone.utc).isoformat()
        Path(run_file).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        (directory / "report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        (directory / "report.md").write_text(
            "# 外部触发动态验证报告\n\n状态：" + result["state"] + "\n"
            "\n请求由外部客户端发送；本工具只执行 Guest 取证和清理。\n",
            encoding="utf-8",
        )
        return result

    @staticmethod
    def _marker_command(observed, token):
        quoted = shlex.quote(observed)
        # A subshell keeps exit local: the Guest transport must still emit its
        # completion delimiter. 1 means a condition was not met; read errors
        # use 2 instead of being swallowed by command substitution in test.
        return (f'( test -f {quoted} || exit $?; '
                f'test ! -L {quoted} || exit $?; '
                f'oob_marker_value=$(cat {quoted}) || exit 2; '
                f'test "$oob_marker_value" = {shlex.quote(token)} )')

    @staticmethod
    def _marker_matches(observation):
        code = observation["exit_code"]
        if type(code) is not int or code not in (0, 1):
            raise RuntimeError(f"Marker observation failed (Guest exit code {code}); inspect verification output")
        return code == 0

    @staticmethod
    def _readiness_pending(status):
        if status.status in {"STARTING", "BOOTING", "INITIALIZING", "ADAPTING"}:
            return True
        criteria = (status.readiness or {}).get("criteria", {})
        return status.status in {"WAITING_ADAPTATION", "DEGRADED"} and any(criteria.values())

    def _wait_ready(self, session_id, timeout):
        from tools.progress import emit_progress, summarize_readiness
        deadline = time.monotonic() + timeout
        previous = None
        previous_progress = None
        while True:
            status = self.emulation.status(session_id)
            readiness = summarize_readiness(status.readiness)
            snapshot = (status.status, readiness)
            if snapshot != previous_progress:
                emit_progress('dynamic.wait', '动态验证等待服务：' + status.status +
                              ('；' + readiness['reason'] if readiness.get('reason') else ''),
                              session_id=session_id, state=status.status,
                              evidence=status.evidence, readiness=readiness)
                previous_progress = snapshot
            if status.status != previous:
                print(f"[{session_id}] {status.status}; evidence: {status.evidence or 'reports/emulation/' + session_id}", file=sys.stderr, flush=True)
                previous = status.status
            if status.status == "READY":
                return
            if not self._readiness_pending(status):
                raise RuntimeError("Session is not ready: " + status.status)
            if time.monotonic() >= deadline:
                raise RuntimeError("Timed out waiting for READY")
            time.sleep(1)

    def _case(self, task, case, session_id, directory):
        token = "oob-check-" + uuid.uuid4().hex
        marker = "/tmp/" + token
        observed = case.marker_root + "/" + token
        quoted = shlex.quote(observed)
        record = {"id": case.id, "title": case.title, "status": "EXECUTION_FAILED",
                  "kind": case.kind, "evidence_refs": case.evidence_refs, "events": [], "token": token,
                  "started_at": datetime.now(timezone.utc).isoformat(),
                  "base_url": task.base_url, "definition": case.model_dump()}
        marker_checked = False
        try:
            self.runtime.begin_case(task.verify_tls)
            if case.kind == "command_marker":
                before = self.runtime.guest(session_id, f"test ! -e {quoted} && test ! -L {quoted}")
                record["events"].append({"before": before, "observed_path": observed})
                if not self._marker_matches(before):
                    raise RuntimeError("Marker absence could not be established")
                marker_checked = True
            replacements = {"token": token, "marker": marker}
            for step in case.prerequisites:
                response = self.runtime.request(task.base_url, step, replacements, task.request_timeout)
                record["events"].append({"prerequisite": response})
                if not step.expected_status:
                    raise ValueError("Prerequisites require expected_status")
                if response["status"] not in step.expected_status:
                    record["status"] = "NOT_APPLICABLE"
                    return record
            request_failed = False
            for step in case.requests:
                try:
                    response = self.runtime.request(task.base_url, step, replacements, task.request_timeout)
                    record["events"].append({"request": response})
                    if step.expected_status and response["status"] not in step.expected_status:
                        request_failed = True
                        break
                except Exception as error:
                    record["events"].append({"request_error": str(error)})
                    request_failed = True
                    break
            if case.kind == "command_marker":
                after = self.runtime.guest(session_id, self._marker_command(observed, token))
                record["events"].append({"verification": after})
                record["status"] = "VERIFIED" if self._marker_matches(after) else ("INSUFFICIENT_EVIDENCE" if request_failed else "NOT_REPRODUCED")
            else:
                record["status"] = "EXECUTION_FAILED" if request_failed else "OBSERVED"
        except Exception as error:
            record.update(status="EXECUTION_FAILED", error=str(error))
        finally:
            if marker_checked:
                try:
                    cleanup = self.runtime.guest(session_id, f"rm -f {quoted} && test ! -e {quoted} && test ! -L {quoted}")
                    record["events"].append({"cleanup": cleanup})
                    record["cleanup_failed"] = cleanup["exit_code"] != 0
                except Exception as error:
                    record.update(cleanup_failed=True, cleanup_error=str(error))
            (directory / (case.id + ".json")).write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        return record

    def _save(self, directory, result):
        (directory / "report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        lines = ["# 动态验证报告", "", "状态：" + result["state"], "",
                 "VERIFIED 仅表示满足用例的验证规则；OBSERVED 仅表示完成 HTTP 观察。", ""]
        lines += [f"- {record['id']}: {record['status']}" for record in result["cases"]]
        if result.get("error"):
            lines += ["", "错误：" + result["error"]]
        (directory / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
