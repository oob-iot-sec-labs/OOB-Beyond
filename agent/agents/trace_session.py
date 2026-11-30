"""Bounded trace tasks spanning chat turns; no chat restoration or guest shutdown."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import re
import time
import uuid

from agent.agents.trace import TraceAgent, _save
from agent.dynamic_models import TraceTask
from tools.trace_evidence import parse_strace


class TraceSession(TraceAgent):
    def __init__(self, emulation=None, runtime=None, reports=None, collector=None, clock=time.time):
        super().__init__(emulation, runtime, reports, collector)
        self.clock = clock

    @contextmanager
    def _locked(self):
        self.reports.mkdir(parents=True, exist_ok=True)
        with (self.reports / '.trace-sessions.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @staticmethod
    def _owner(owner):
        if not isinstance(owner, str) or not owner or len(owner) > 200:
            raise ValueError('An explicit chat owner is required')

    def _load(self, trace_id, owner):
        self._owner(owner)
        if not isinstance(trace_id, str) or not re.fullmatch(r'trace-[0-9a-f]{32}', trace_id):
            raise ValueError('Invalid trace ID')
        directory = self.reports / trace_id
        result = json.loads((directory / 'report.json').read_text(encoding='utf-8'))
        if result.get('owner') != owner:
            raise ValueError('Trace belongs to a different chat')
        return directory, result

    def _timestamp(self):
        return datetime.fromtimestamp(self.clock(), timezone.utc).isoformat()

    def _expire(self, directory, result):
        if result['state'] == 'WAITING_USER' and self.clock() >= result['deadline']:
            result.update(state='WINDOW_ELAPSED', waiting_for='finish',
                          notice='Capture window elapsed; finish to collect evidence. Send no new request for this window.')
            _save(directory / 'report.json', result)
        return result

    def begin(self, task, owner, *, expected_starttime=None):
        self._owner(owner)
        task = TraceTask.model_validate(task)
        with self._locked():
            if any(self._active(result) for _, result in self._owned_records(owner)):
                raise ValueError('This chat already owns an unfinished trace; finish it before beginning another.')
            trace_id = 'trace-' + uuid.uuid4().hex
            directory = self.reports / trace_id
            directory.mkdir(mode=0o700)
            result = dict(schema_version=1, trace_id=trace_id, owner=owner, state='STARTING',
                          session_id=task.session_id, pid=task.pid, label=task.label,
                          duration=task.duration, evidence=str(directory), started_at=self._timestamp(),
                          request_evidence=[], limitations=[
                              'Requests are sent by the external client; no payload is generated.',
                              'Guest watchdog bounds capture; status is not a live tracer health check.',
                              'Only the selected PID and descendants after attachment are observed.',
                              'ptrace changes timing; a crash does not prove request causation or vulnerability.',
                              'Borrowed emulation sessions and target processes are never stopped.',
                          ])
            _save(directory / 'report.json', result)
            handle = None
            try:
                for value in task.evidence_refs:
                    path = Path(value).expanduser().resolve()
                    if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                        raise ValueError('Evidence reference must be a regular file of at most 16 MiB')
                    with path.open('rb') as stream:
                        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                    result['request_evidence'].append(dict(path=str(path), sha256=digest,
                        relationship='user-supplied reference; causation unverified'))
                status = self.emulation.status(task.session_id)
                result['session_before'] = status.model_dump()
                if status.status not in {'READY', 'WAITING_ADAPTATION', 'DEGRADED'}:
                    raise RuntimeError('Session has no active guest control channel: ' + status.status)
                # Record a conservative deadline before transport: attachment can consume time.
                result['deadline'] = self.clock() + task.duration
                _save(directory / 'report.json', result)
                kwargs = {} if expected_starttime is None else {'expected_starttime': expected_starttime}
                handle = self.collector.start(task.session_id, task.pid, task.duration, **kwargs)
                _save(directory / 'handle.json', handle)
                result['collection_start'] = handle
                if handle.get('status') == 'STARTED':
                    result.update(state='WAITING_USER', attached_at=self._timestamp(), waiting_for='external_request_then_finish',
                                  notice='Trace attached. Send your external request within the window, then finish observation.')
                else:
                    result.update(state='NEEDS_DEPENDENCIES' if handle.get('status') == 'NEEDS_DEPENDENCIES' else 'FAILED',
                                  error='Trace did not attach; inspect guest dependencies and permissions.')
            except (Exception, KeyboardInterrupt) as error:
                result.update(state='INTERRUPTED' if isinstance(error, KeyboardInterrupt) else 'FAILED',
                              error=str(error), error_type=type(error).__name__)
                if handle and handle.get('status') == 'STARTED':
                    result['tracer_cleanup'] = self._stop(task.session_id, handle)
                else:
                    result['limitations'].append('If attachment transport was interrupted, handle may be unavailable; guest watchdog bounds any tracer lifetime.')
            _save(directory / 'report.json', result)
            return self._expire(directory, result)

    def _stop(self, session_id, handle):
        try:
            return self.collector.stop(session_id, handle)
        except Exception as error:
            return dict(status='FAILED', error=str(error))

    def status(self, trace_id, owner):
        with self._locked():
            directory, result = self._load(trace_id, owner)
            return self._expire(directory, result)

    def finish(self, trace_id, owner):
        with self._locked():
            directory, result = self._load(trace_id, owner)
            if result.get('state') == 'COMPLETED':
                return result
            handle_path = directory / 'handle.json'
            if not handle_path.exists():
                result.update(state='FAILED', error='No durable trace handle; cannot collect or confirm detachment. Guest watchdog remains the lifetime bound.')
                _save(directory / 'report.json', result)
                return result
            handle = json.loads(handle_path.read_text(encoding='utf-8'))
            if handle.get('status') != 'STARTED':
                return result
            result.update(state='COLLECTING', waiting_for=None)
            result.pop('observation', None)
            _save(directory / 'report.json', result)
            try:
                collected = dict(self.collector.collect(result['session_id'], handle))
                trace = collected.pop('trace', '')
                (directory / 'trace.log').write_text(trace, encoding='utf-8')
                result.update(collection=collected, trace_path=str(directory / 'trace.log'),
                              trace_sha256=hashlib.sha256(trace.encode()).hexdigest(),
                              state='COMPLETED' if collected.get('status') == 'COLLECTED' else 'FAILED')
                # Failed transport/attachment is not evidence of no crash.
                if collected.get('status') == 'COLLECTED':
                    result['observation'] = parse_strace(trace)
                    result.pop('error', None)
                if collected.get('truncated'):
                    result['limitations'].append('Raw trace truncated; later events may be missing.')
            except (Exception, KeyboardInterrupt) as error:
                result.update(state='INTERRUPTED' if isinstance(error, KeyboardInterrupt) else 'FAILED',
                              error=str(error), error_type=type(error).__name__)
            finally:
                cleanup = self._stop(result['session_id'], handle)
                result['tracer_cleanup'] = cleanup
                if cleanup.get('status') != 'STOPPED':
                    result.update(state='FAILED', cleanup_error='Tracer detachment was not confirmed; finish may be retried.')
                else:
                    result.pop('cleanup_error', None)
                result['finished_at'] = self._timestamp()
                _save(directory / 'report.json', result)
                (directory / 'report.md').write_text('# 动态进程取证\n\n状态：' + result['state'] +
                    '\n\n观察：' + result.get('observation', {}).get('state', '未取得有效观察') +
                    '\n\n原始证据：trace.log；详情：report.json。\n\n崩溃观察不等于漏洞确认或请求因果。\n', encoding='utf-8')
            return result

    def list_owner(self, owner):
        self._owner(owner)
        with self._locked():
            records = [self._expire(directory, result) for directory, result in self._owned_records(owner)]
            records.sort(key=lambda result: result.get('started_at', ''), reverse=True)
            active = [result for result in records if self._active(result)]
            terminal = [result for result in records if not self._active(result)]
            # Context stays bounded. Cleanup separately scans every owned record.
            return [dict({key: result[key] for key in
                     ('trace_id', 'session_id', 'pid', 'label', 'state', 'deadline', 'waiting_for', 'evidence') if key in result},
                     active=self._active(result))
                    for result in active[:100] + terminal[:10]]

    @staticmethod
    def _active(result):
        return (result.get('state') in {'STARTING', 'COLLECTING', 'WAITING_USER', 'WINDOW_ELAPSED'} or
                (result.get('collection_start', {}).get('status') == 'STARTED' and
                 result.get('state') != 'COMPLETED' and result.get('tracer_cleanup', {}).get('status') != 'STOPPED'))

    def _owned_records(self, owner):
        records = []
        for path in self.reports.glob('trace-*/report.json'):
            try:
                result = json.loads(path.read_text(encoding='utf-8'))
                if result.get('owner') == owner:
                    records.append((path.parent, result))
            except (OSError, ValueError):
                continue
        return records

    def close_owner(self, owner):
        self._owner(owner)
        results = []
        with self._locked():
            records = self._owned_records(owner)
        for _, task in records:
            if task['state'] == 'COMPLETED':
                continue
            if task.get('collection_start', {}).get('status') == 'NEEDS_DEPENDENCIES':
                continue  # Dependency preflight returns before a guest tracer is launched.
            try:
                result = self.finish(task['trace_id'], owner)
                results.append(dict(trace_id=task['trace_id'], state=result['state'],
                                    tracer_cleanup=result.get('tracer_cleanup'), error=result.get('error')))
            except Exception as error:
                results.append(dict(trace_id=task['trace_id'], state='FAILED', error=str(error)))
        return dict(state='CLEANED' if all(item.get('tracer_cleanup', {}).get('status') == 'STOPPED'
                   for item in results if item.get('tracer_cleanup') is not None) and
                   not any(item['state'] in {'FAILED', 'INTERRUPTED'} and not item.get('tracer_cleanup') for item in results)
                   else 'CLEANUP_FAILED', traces=results)
