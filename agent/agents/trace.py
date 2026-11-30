"""Collect bounded runtime evidence from an existing emulation session."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
import uuid

from agent.agents.emulation import EmulationAgent
from agent.dynamic_models import TraceTask
from tools.dynamic_runtime import DynamicRuntime, ROOT
from tools.trace_runtime import GuestTrace
from tools.trace_evidence import parse_strace
from tools.progress import emit_progress


def _save(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def _now():
    return datetime.now(timezone.utc).isoformat()


class TraceAgent:
    def __init__(self, emulation=None, runtime=None, reports=None, collector=None,
                 clock=time.monotonic, sleep=time.sleep):
        self.emulation = emulation or EmulationAgent()
        self.collector = collector or GuestTrace(runtime or DynamicRuntime())
        self.reports = Path(reports or ROOT / 'reports/dynamic')
        self.clock, self.sleep = clock, sleep

    def run(self, task: TraceTask):
        task = TraceTask.model_validate(task)
        directory = self.reports / ('trace-' + uuid.uuid4().hex)
        directory.mkdir(parents=True, mode=0o700)
        result = {'schema_version': 1, 'state': 'RUNNING', 'session_id': task.session_id,
                  'pid': task.pid, 'label': task.label, 'duration': task.duration,
                  'started_at': _now(), 'evidence': str(directory), 'request_evidence': [],
                  'limitations': [
                      'Requests are supplied externally; no requests or payloads are generated.',
                      'ptrace can change target timing; collection is not transparent.',
                      'Fatal termination is an observation, not proof of request causation or a vulnerability.',
                      'Only the selected PID and descendants traced after attachment are covered.',
                      'The borrowed emulation session and target process are never stopped by this observer.',
                  ]}
        handle = None
        _save(directory / 'report.json', result)
        try:
            # Only metadata/hashes are linked. Raw request files stay local and are not sent to an LLM.
            for value in task.evidence_refs:
                path = Path(value).expanduser().resolve()
                if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                    raise ValueError('Evidence reference must be a regular file of at most 16 MiB')
                with path.open('rb') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                result['request_evidence'].append({'path': str(path), 'sha256': digest,
                                                   'relationship': 'user-supplied reference; causation unverified'})
            status = self.emulation.status(task.session_id)
            result['session_before'] = status.model_dump()
            if status.status not in {'READY', 'WAITING_ADAPTATION', 'DEGRADED'}:
                raise RuntimeError('Session must have an active guest control channel: ' + status.status)
            handle = self.collector.start(task.session_id, task.pid, task.duration)
            _save(directory / 'handle.json', handle)
            result['collection_start'] = handle
            if handle['status'] != 'STARTED':
                result['state'] = handle['status'] if handle['status'] == 'NEEDS_DEPENDENCIES' else 'FAILED'
                result['error'] = 'Trace did not attach; inspect collection_start and guest dependencies/permissions.'
            else:
                result['attached_at'] = _now()
                _save(directory / 'report.json', result)
                emit_progress('dynamic.trace', '已附加跟踪；现在可使用外部客户端发送请求',
                              session_id=task.session_id, evidence=str(directory))
                deadline = self.clock() + task.duration
                while self.clock() < deadline:
                    self.sleep(min(1, max(0, deadline - self.clock())))
                collected = self.collector.collect(task.session_id, handle)
                trace = collected.pop('trace', '')
                (directory / 'trace.log').write_text(trace, encoding='utf-8')
                result['trace_sha256'] = hashlib.sha256(trace.encode()).hexdigest()
                result['trace_path'] = str(directory / 'trace.log')
                result['collection'] = collected
                result['observation'] = parse_strace(trace)
                result['state'] = 'COMPLETED' if collected['status'] == 'COLLECTED' else 'FAILED'
                if collected.get('truncated'):
                    result['limitations'].append('Raw trace was truncated; later events may be missing.')
        except KeyboardInterrupt:
            result.update(state='INTERRUPTED', error='Observation interrupted; partial evidence retained.')
        except Exception as error:
            result.update(state='FAILED', error=str(error), error_type=type(error).__name__)
        finally:
            if handle and handle.get('status') == 'STARTED':
                try:
                    cleanup = self.collector.stop(task.session_id, handle)
                    result['tracer_cleanup'] = cleanup
                    if cleanup.get('status') != 'STOPPED':
                        result['observation_state'] = result['state']
                        result.update(state='FAILED', cleanup_error='Tracer detachment was not confirmed')
                except Exception as error:
                    result.update(state='FAILED', cleanup_error=str(error))
            result['finished_at'] = _now()
            _save(directory / 'report.json', result)
            observation = result.get('observation', {})
            (directory / 'report.md').write_text(
                '# 动态进程取证\n\n状态：' + result['state'] + '\n\n观察：' +
                observation.get('state', '未取得有效观察') +
                '\n\n原始跟踪：trace.log；详细证据：report.json。\n\n'
                '请求由外部客户端发送。崩溃观察不等于漏洞确认，也不证明请求因果关系。\n', encoding='utf-8')
        return result
