"""Standalone dynamic verification entrypoint."""

import argparse
import json
import sys
from pathlib import Path

from agent.agents.dynamic import DynamicAnalysisAgent
from agent.dynamic_models import DynamicTask, ExternalMarkerTask
from agent.states import EmulationTask


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'trace':
        from agent.trace_cli import main as trace_main
        return trace_main(argv[1:])
    parser = argparse.ArgumentParser(description="Run deterministic dynamic verification")
    parser.add_argument("command_or_task", type=Path)
    parser.add_argument("task", type=Path, nargs="?")
    parser.add_argument("--output", type=Path, help="external run descriptor for prepare")
    parser.add_argument("--session-id", help="reuse an existing emulation session for prepare")
    parser.add_argument("--base-url", help="target HTTP origin for prepare")
    parser.add_argument("--marker-root", choices=["/tmp", "/firmware/tmp"], default="/firmware/tmp")
    parser.add_argument("--ready-timeout", type=int, default=600)
    parser.add_argument("--emulation-task", type=Path, help="EmulationTask JSON for prepare")
    parser.add_argument("--keep-session", action="store_true", help="keep a newly created session after verify")
    parser.add_argument("--firmware", help="firmware path for a new session")
    parser.add_argument("--service", help="firmware service path for a new session")
    parser.add_argument("--goal", default="", help="bounded guest adaptation goal")
    parser.add_argument("--network", choices=["local", "tap"], default="local")
    parser.add_argument("--tap-ifname", default="oobtap0")
    parser.add_argument("--rootfs")
    parser.add_argument("--expect-process", action="append", default=[])
    parser.add_argument("--expect-port", action="append", type=int, default=[])
    parser.add_argument("--http-guest-port", type=int)
    parser.add_argument("--adapt", action="store_true")
    parser.add_argument("--build-environment", action="store_true")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--ssh-port", type=int, default=12222)
    args = parser.parse_args(argv)
    explicit = str(args.command_or_task) in {"run", "prepare", "verify"}
    command = str(args.command_or_task) if explicit else "run"
    task_path = args.task if explicit else args.command_or_task
    if not explicit and args.task is not None:
        parser.error("unexpected second task file")
    if sum(bool(value) for value in (args.session_id, args.emulation_task, args.firmware)) > 1:
        parser.error("choose only one of --session-id, --emulation-task, --firmware")
    if command == "prepare" and task_path is not None:
        if not task_path.is_file():
            parser.error("task file does not exist: " + str(task_path))
        if any((args.session_id, args.emulation_task, args.firmware, args.base_url)):
            parser.error("do not combine task JSON with session/firmware/base-url options")
    if task_path is None and command in {"run", "verify"}:
        parser.error("a task file is required")
    try:
        if command == "verify":
            result = DynamicAnalysisAgent().verify_external(task_path)
        elif command == "prepare":
            if task_path is not None and task_path.is_file():
                task = ExternalMarkerTask.model_validate_json(task_path.read_text(encoding="utf-8"))
            else:
                if not args.base_url or (
                    not args.session_id and not args.emulation_task and not args.firmware
                ):
                    parser.error("prepare requires a task JSON, or --base-url with --session-id/--emulation-task")
                emulation = None
                if args.emulation_task:
                    emulation = EmulationTask.model_validate_json(
                        args.emulation_task.read_text(encoding="utf-8")
                    )
                elif args.firmware:
                    emulation = EmulationTask(
                        firmware=args.firmware, service=args.service, goal=args.goal,
                        network=args.network, tap_ifname=args.tap_ifname, rootfs=args.rootfs,
                        http_guest_port=args.http_guest_port,
                        expect_processes=args.expect_process,
                        expect_ports=args.expect_port, adapt=args.adapt,
                        build_environment=args.build_environment, timeout=args.timeout,
                        http_port=args.http_port, https_port=args.https_port,
                        ssh_port=args.ssh_port,
                    )
                task = ExternalMarkerTask(
                    session_id=args.session_id, emulation=emulation,
                    base_url=args.base_url, marker_root=args.marker_root,
                    ready_timeout=args.ready_timeout,
                    stop_created_session=not args.keep_session,
                )
            result = DynamicAnalysisAgent().prepare_external(task, args.output)
        else:
            task = DynamicTask.model_validate_json(task_path.read_text(encoding="utf-8"))
            result = DynamicAnalysisAgent().run(task)
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("state") in {"COMPLETED", "PREPARED", "VERIFIED", "NOT_REPRODUCED"} else 1
