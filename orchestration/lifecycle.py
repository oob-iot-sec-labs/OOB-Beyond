"""Linux process ownership for a chat, including detached tool descendants."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from .text import json_text
from .progress import ProgressFollower
from .budget import check_budget, remaining_timeout

OWNER_ENV = 'IOT_CHAT_OWNER'


def owned_processes(owner):
    """Read only this ownership marker; never expose process environments."""
    marker = (OWNER_ENV + '=' + owner).encode()
    found = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            if marker not in (entry / 'environ').read_bytes().split(b'\0'):
                continue
            fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
            if fields[0] != 'Z':
                found[int(entry.name)] = fields[19]  # Linux starttime, field 22.
        except (OSError, IndexError):
            continue
    return found


def signal_owned(owner, processes, sig):
    current = owned_processes(owner)
    errors = []
    for pid, started in processes.items():
        if current.get(pid) != started:
            continue
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass
        except OSError as error:
            errors.append(f'{pid}: {error}')
    return errors


class ChatTasks:
    def __init__(self, root, directory):
        self.root = root
        self.directory = directory
        self.owner = directory.name
        self.active = None
        self.closed = False

    def execute(self, action, root, evidence):
        check_budget()
        if self.closed:
            raise RuntimeError('Chat task scope is closed')
        request = evidence / 'tool-request.json'
        result = evidence / 'tool-result.json'
        request.write_text(json_text({'action': action.model_dump(), 'root': str(root),
                                     'evidence': str(evidence)}), encoding='utf-8')
        env = os.environ.copy()
        env[OWNER_ENV] = self.owner
        env['IOT_PROGRESS_FILE'] = str(evidence / 'progress.jsonl')
        progress = ProgressFollower(evidence)
        progress.publish({'stage': 'tool', 'message': '开始执行工具', 'evidence': str(evidence / 'tool.log')})
        code_root = Path(__file__).resolve().parents[1]
        with (evidence / 'tool.log').open('w', encoding='utf-8') as log:
            process = subprocess.Popen([sys.executable, '-m', 'orchestration.worker',
                                        str(request), str(result)], cwd=code_root, env=env,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       start_new_session=True)
            self.active = process
            try:
                while True:
                    try:
                        code = process.wait(timeout=remaining_timeout(0.25))
                        check_budget()
                        progress.poll()
                        break
                    except subprocess.TimeoutExpired:
                        check_budget()
                        progress.poll()
            finally:
                # Includes ordinary tool children on interruption; detached emulation
                # sessions remain registered for explicit cleanup on chat exit.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)
                self.active = None
        if not result.is_file():
            raise RuntimeError(f'Tool worker exited with code {code}; see {evidence / "tool.log"}')
        return json.loads(result.read_text(encoding='utf-8'))

    def context(self):
        from agent.agents.trace_session import TraceSession
        sessions = []
        for path in (self.root / 'reports/emulation').glob('emu-*/config.json'):
            try:
                config = json.loads(path.read_text())
                if config.get('chat_owner') == self.owner:
                    status = json.loads((path.parent / 'status.json').read_text())
                    sessions.append({key: status.get(key) for key in
                                     ('session_id', 'state', 'guest_ip', 'http', 'updated')})
            except (OSError, ValueError, AttributeError):
                continue
        return {'observations': TraceSession(reports=self.root / 'reports/dynamic').list_owner(self.owner),
                'owned_sessions': sorted(sessions, key=lambda row: row.get('updated') or 0)[-10:]}

    def close(self):
        if self.closed:
            return None
        from agent.agents.emulation import EmulationAgent
        sessions = []
        errors = []
        warnings = []
        # Detach/collect guest tracers before stopping owned emulation. Borrowed
        # sessions are left alive; their chat-owned tracer still needs cleanup.
        from agent.agents.trace_session import TraceSession
        try:
            traces = TraceSession(reports=self.root / 'reports/dynamic').close_owner(self.owner)
            if traces.get('state') != 'CLEANED':
                errors.append('Trace cleanup was not confirmed; inspect trace_cleanup')
        except Exception as error:
            traces = {'state': 'CLEANUP_FAILED', 'error': str(error)}
            errors.append(str(error))
        agent = EmulationAgent(self.root)
        for path in sorted((self.root / 'reports/emulation').glob('emu-*/config.json')):
            try:
                config = json.loads(path.read_text())
                if not isinstance(config, dict):
                    raise ValueError('Expected a configuration object')
            except Exception as error:
                warnings.append(f'Cannot determine ownership of {path}: {error}')
                continue
            if config.get('chat_owner') != self.owner:
                continue
            session_id = path.parent.name
            try:
                result = agent.stop(session_id).model_dump()
                result['session_id'] = session_id
                sessions.append(result)
            except Exception as error:
                sessions.append({'session_id': session_id, 'status': 'FAILED', 'cleaned': False})
                errors.append(f'{path}: {error}')
        # Also covers detached build processes, or a start interrupted before its
        # session ID reached the caller. Never select processes by name alone.
        remaining = owned_processes(self.owner)
        terminated = list(remaining)
        errors.extend(signal_owned(self.owner, remaining, signal.SIGTERM))
        deadline = time.monotonic() + 3
        while remaining and time.monotonic() < deadline:
            time.sleep(0.1)
            remaining = owned_processes(self.owner)
        if remaining:
            errors.extend(signal_owned(self.owner, remaining, signal.SIGKILL))
            deadline = time.monotonic() + 2
            while remaining and time.monotonic() < deadline:
                time.sleep(0.1)
                remaining = owned_processes(self.owner)
        # Refresh results after fallback termination; never report success merely
        # because stop was requested.
        for index, item in enumerate(sessions):
            try:
                sessions[index] = agent.status(item['session_id']).model_dump()
            except Exception as error:
                errors.append(str(error))
        unclean = [item for item in sessions if not item.get('cleaned') or
                   item.get('status') not in {'STOPPED', 'FAILED', 'EXPIRED'}]
        result = {'state': 'CLEANUP_FAILED' if errors or remaining or unclean else 'CLEANED',
                  'owner': self.owner, 'sessions': sessions, 'trace_cleanup': traces, 'terminated_pids': terminated,
                  'remaining_pids': list(remaining), 'errors': errors, 'warnings': warnings}
        path = self.directory / 'cleanup.json'
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json_text(result, indent=2), encoding='utf-8')
        temporary.replace(path)
        self.closed = not (errors or remaining or unclean)
        return result
