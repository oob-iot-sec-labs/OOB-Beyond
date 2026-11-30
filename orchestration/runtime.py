"""Deterministic adapters; no shell, payload generation or LLM verdicts."""
from pathlib import Path
import os
import subprocess
import sys
import time

from tools.progress import emit_progress, summarize_readiness

from .models import (FirmwareAction, AuditAction, EmulationAction, SessionAction,
                     DynamicPrepareAction, DynamicVerifyAction)
from .models import TraceAction, TraceBeginAction, TraceControlAction


def existing(root, value, directory=False):
    path = Path(value).expanduser()
    path = (root / path).resolve() if not path.is_absolute() else path.resolve()
    if not path.exists() or (directory and not path.is_dir()):
        raise ValueError(f'Input does not exist or has wrong type: {path}')
    return path


def emulation_task(root, task):
    updates = {'firmware': str(existing(root, task.firmware))}
    if task.rootfs:
        updates['rootfs'] = str(existing(root, task.rootfs, directory=True))
    return task.model_copy(update=updates)


def wait_for_emulation(agent, launched, timeout):
    """Chat-only foreground observation, bounded without stopping the session."""
    deadline = time.monotonic() + timeout
    result = launched
    previous = None
    while result.session_id:
        readiness = summarize_readiness(result.readiness)
        snapshot = (result.status, readiness)
        if snapshot != previous:
            emit_progress('emulation.wait', '仿真状态：' + result.status +
                          ('；' + readiness['reason'] if readiness.get('reason') else ''),
                          session_id=result.session_id, state=result.status,
                          evidence=result.evidence, readiness=readiness)
            previous = snapshot
        if result.status not in {'STARTING', 'BOOTING', 'INITIALIZING', 'ADAPTING',
                                  'WAITING_ADAPTATION', 'DEGRADED'}:
            return result, False
        if result.status in {'WAITING_ADAPTATION', 'DEGRADED'} and result.readiness is not None:
            if not any(result.readiness.get('criteria', {}).values()):
                return result, False
        if time.monotonic() >= deadline:
            emit_progress('emulation.wait', '本轮等待时间已到，会话继续运行；可继续查询状态',
                          session_id=result.session_id, state=result.status, evidence=result.evidence)
            return result, True
        time.sleep(1)
        result = agent.status(result.session_id)
    return result, False


def execute(action, root: Path, evidence: Path) -> dict:
    if isinstance(action, (TraceBeginAction, TraceControlAction)):
        from agent.agents.trace_session import TraceSession
        from agent.dynamic_models import TraceTask
        from tools.dynamic_runtime import DynamicRuntime
        from tools.service_discovery import GuestServiceDiscovery
        owner = os.environ.get('IOT_CHAT_OWNER')
        if not owner:
            raise ValueError('Cross-turn observation requires a chat task owner')
        traces = TraceSession(reports=root / 'reports/dynamic')
        if isinstance(action, TraceControlAction):
            trace_id = action.trace_id
            if trace_id is None:
                active = [row for row in traces.list_owner(owner)
                          if row.get('active')]
                if len(active) != 1:
                    return {'state': 'NEEDS_SELECTION', 'candidates': active,
                            'error': 'Cannot uniquely identify the observation to continue'}
                trace_id = active[0]['trace_id']
            return getattr(traces, action.operation)(trace_id, owner)
        active = [row for row in traces.list_owner(owner)
                  if row.get('active')]
        if active:
            return {'state': 'NEEDS_SELECTION', 'candidates': active,
                    'error': 'Finish the existing observation before starting another'}
        pid, birth = action.pid, None
        discovery = None
        if pid is None:
            discovery = GuestServiceDiscovery(DynamicRuntime()).discover(
                action.session_id, port=action.port, service=action.service)
            if discovery['status'] != 'FOUND':
                return {**discovery, 'state': 'NEEDS_SERVICE',
                        'session_id': action.session_id,
                        'error': 'Service discovery did not identify one confirmed process'}
            candidate = discovery['candidates'][0]
            pid, birth = candidate['pid'], candidate['starttime']
        result = traces.begin(TraceTask(session_id=action.session_id, pid=pid,
                                       duration=action.duration), owner,
                              expected_starttime=birth)
        if discovery:
            result['discovery'] = discovery
        return result
    if isinstance(action, FirmwareAction):
        from firmware_analysis.service import analyze
        source = existing(root, action.source)
        destination = None
        if action.destination:
            destination = Path(action.destination).expanduser()
            if not destination.is_absolute():
                destination = root / destination
        return analyze(source, destination).to_dict()
    if isinstance(action, AuditAction):
        source = existing(root, action.source)
        command = [sys.executable, str(root / 'main.py'), '--input', str(source),
                   '--input-type', action.input_type]
        log = evidence / 'audit.log'
        with log.open('w') as output:
            result = subprocess.run(command, cwd=root, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=3600)
        return {'state': 'COMPLETED' if result.returncode == 0 else 'FAILED',
                'exit_code': result.returncode, 'evidence': str(log),
                'limitations': ['Audit completion is not a vulnerability verdict; inspect the generated report.']}
    if isinstance(action, (EmulationAction, SessionAction)):
        from agent.agents.emulation import EmulationAgent
        agent = EmulationAgent(root)
        if isinstance(action, SessionAction):
            result = getattr(agent, action.operation)(action.session_id)
            timed_out = False
        else:
            task = emulation_task(root, action.task)
            method = {'start': 'run', 'plan': 'plan', 'prepare': 'prepare'}[action.operation]
            result = getattr(agent, method)(task)
            timed_out = False
            if action.operation == 'start' and result.session_id:
                result, timed_out = wait_for_emulation(agent, result, min(600, task.timeout))
        payload = result.model_dump()
        payload['state'] = payload.pop('status')
        if timed_out:
            payload['wait_timed_out'] = True
            payload['next_steps'].append('本轮等待结束；会话仍运行，请继续查询其状态。')
        return payload
    if isinstance(action, DynamicPrepareAction):
        from agent.agents.dynamic import DynamicAnalysisAgent
        task = action.task
        if task.emulation:
            task = task.model_copy(update={'emulation': emulation_task(root, task.emulation)})
        return DynamicAnalysisAgent().prepare_external(task)
    if isinstance(action, DynamicVerifyAction):
        from agent.agents.dynamic import DynamicAnalysisAgent
        return DynamicAnalysisAgent().verify_external(existing(root, action.run_file))
    if isinstance(action, TraceAction):
        from agent.agents.trace import TraceAgent
        return TraceAgent().run(action.task)
    raise ValueError('Unsupported action')
