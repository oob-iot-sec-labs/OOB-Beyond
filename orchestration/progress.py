"""Read explicit tool progress; never infer status from arbitrary log output."""
from contextlib import contextmanager
from contextvars import ContextVar
import json
import time

from .text import json_text

_callback = ContextVar('chat_progress_callback', default=None)


@contextmanager
def capture_progress(callback):
    token = _callback.set(callback)
    try:
        yield
    finally:
        _callback.reset(token)


class ProgressFollower:
    def __init__(self, evidence, clock=time.monotonic, heartbeat=10):
        self.evidence = evidence
        self.clock = clock
        self.heartbeat = heartbeat
        self.started = self.last_display = clock()
        self.offset = 0
        self.discard_line = False
        self.last = {'stage': 'tool', 'message': '工具正在执行', 'evidence': str(evidence / 'tool.log')}
        self.signature = None

    def publish(self, event, *, heartbeat=False):
        data = {key: event[key] for key in
                ('stage', 'message', 'evidence', 'session_id', 'state', 'readiness') if key in event}
        if not isinstance(data.get('stage'), str) or not isinstance(data.get('message'), str):
            return
        signature = json_text(data)
        if data.get('session_id') and data.get('state'):
            # The emulation worker and its caller can report the same snapshot.
            signature = json_text({key: data.get(key) for key in ('session_id', 'state', 'evidence')} |
                                  {'readiness': data.get('readiness') or {}})
        if not heartbeat and signature == self.signature:
            return
        self.signature = signature
        self.last = data
        self.last_display = self.clock()
        displayed = {'type': 'progress', **data, 'elapsed_seconds': round(self.clock() - self.started, 1),
                     'heartbeat': heartbeat}
        try:
            with (self.evidence / 'progress-display.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json_text(displayed) + '\n')
        except OSError:
            pass
        callback = _callback.get()
        if callback:
            try:
                callback(displayed)
            except Exception:
                # Display failures must not terminate the actual task.
                pass

    def poll(self):
        source = self.evidence / 'progress.jsonl'
        try:
            with source.open('rb') as stream:
                stream.seek(self.offset)
                # Bound a single poll even if a worker produces excessive events.
                for _ in range(100):
                    line = stream.readline(65537)
                    if not line:
                        break
                    if self.discard_line or len(line) > 65536:
                        self.offset = stream.tell()
                        self.discard_line = not line.endswith(b'\n')
                        continue
                    if not line.endswith(b'\n'):
                        # Partial atomic record: consume only after the writer finishes.
                        break
                    self.offset = stream.tell()
                    try:
                        event = json.loads(line)
                        if isinstance(event, dict):
                            self.publish(event)
                    except (ValueError, UnicodeError):
                        continue
        except OSError:
            pass
        if self.clock() - self.last_display >= self.heartbeat:
            self.publish(self.last, heartbeat=True)
