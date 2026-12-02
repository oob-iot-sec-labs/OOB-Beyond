"""Bounded, explicit guest ptrace collection; never generates target requests."""

import base64
import re
import uuid


MAX_TRACE_BYTES = 88 * 1024
LIMITATIONS = [
    "ptrace can change target timing and behavior; collection is invasive.",
    "Requires guest strace, timeout and compatible kernel permissions; no tools are installed.",
    "Trace output is bounded; absence of events does not prove absence of a vulnerability.",
]

_STAT = '''starttime() {
 s=$(cat /proc/"$1"/stat 2>/dev/null) || return 1
 s=${s##*) }; set -- $s; shift 19; printf '%s' "$1"
}
'''


class GuestTrace:
    def __init__(self, runtime):
        self.runtime = runtime

    @staticmethod
    def _integer(value, name, low=1, high=2147483647):
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"Invalid {name}")
        return value

    def _handle(self, handle):
        if not isinstance(handle, dict) or not re.fullmatch(r"[0-9a-f]{32}", str(handle.get("id", ""))):
            raise ValueError("Invalid trace handle")
        self._integer(handle.get("pid"), "pid")
        self._integer(handle.get("duration"), "duration", high=300)
        for name in ("target_starttime", "tracer_pid", "tracer_starttime"):
            self._integer(handle.get(name), name)
        return "/tmp/oob-trace-" + handle["id"], "OOBTRACE_" + handle["id"]

    @staticmethod
    def _value(output, token, key):
        match = re.search(r"^" + re.escape(token + ":" + key + ":") + r"([^\r\n]*)\r?$", output, re.M)
        return match.group(1) if match else None

    def start(self, session_id, pid, duration=30, expected_starttime=None):
        self._integer(pid, "pid")
        self._integer(duration, "duration", high=300)
        if expected_starttime is not None:
            self._integer(expected_starttime, 'expected_starttime', low=0, high=2**63-1)
        identity_check = (f'[ "$target" = {expected_starttime} ] || exit 1'
                          if expected_starttime is not None else '')
        ident = uuid.uuid4().hex
        token, directory = "OOBTRACE_" + ident, "/tmp/oob-trace-" + ident
        # The runner has redirected descriptors so guest command transport can return.
        # timeout bounds the actual tracer lifetime independently of the host client.
        inner = f'''echo $$ > {directory}/pid
exec strace -f -tt -s 128 -o {directory}/trace -p {pid}'''
        command = _STAT + f'''
missing=''
for tool in strace timeout base64 head awk grep tr; do
 command -v "$tool" >/dev/null 2>&1 || missing="${{missing}}${{missing:+,}}$tool"
done
if [ -n "$missing" ]; then
 printf '\\n{token}:STATE:NEEDS_DEPENDENCIES:%s\\n' "$missing"
else
target=$(starttime {pid}) || exit 1
{identity_check}
umask 077
mkdir {directory} || exit 1
(
 ulimit -f 2048 || exit 1
 timeout -s INT -k 2 {duration} sh -c '{inner}'
 code=$?
 printf '%s\\n' "$code" > {directory}/exit
) >{directory}/control 2>&1 </dev/null &
attempt=0
while [ "$attempt" -lt 20 ]; do
 tracer=$(cat {directory}/pid 2>/dev/null)
 attached=$(awk '/^TracerPid:/ {{print $2}}' /proc/{pid}/status 2>/dev/null)
 [ -n "$tracer" ] && [ "$attached" = "$tracer" ] && break
 [ ! -e {directory}/exit ] || break
 sleep 0.1
 attempt=$((attempt + 1))
done
tracer=$(cat {directory}/pid 2>/dev/null)
birth=$(starttime "$tracer")
comm=$(cat /proc/"$tracer"/comm 2>/dev/null)
attached=$(awk '/^TracerPid:/ {{print $2}}' /proc/{pid}/status 2>/dev/null)
if [ "$comm" != strace ] || [ -z "$birth" ] || [ "$attached" != "$tracer" ] || [ "$(starttime {pid})" != "$target" ]; then
 if [ "$comm" = strace ] && [ -n "$birth" ] && tr '\\000' '\\n' </proc/"$tracer"/cmdline | grep -Fx '{directory}/trace' >/dev/null; then
  kill -INT "$tracer" 2>/dev/null || true
 fi
 printf '\\n{token}:STATE:FAILED\\n'
else
 printf '\\n{token}:STATE:STARTED\\n{token}:TARGET:%s\\n{token}:PID:%s\\n{token}:BIRTH:%s\\n' "$target" "$tracer" "$birth"
fi
printf '\\n{token}:CONTROL_BEGIN\\n'
head -c 4096 {directory}/control | base64
printf '\\n{token}:CONTROL_END\\n'
fi
'''
        result = self.runtime.guest(session_id, command)
        output = result["output"]
        raw_state = self._value(output, token, "STATE") or "FAILED"
        state = raw_state.split(":", 1)[0]
        if state not in ("STARTED", "FAILED", "NEEDS_DEPENDENCIES"):
            state = "FAILED"
        handle = {"id": ident, "pid": pid, "duration": duration, "status": state,
                  "limitations": list(LIMITATIONS), "startup": result}
        if state == "NEEDS_DEPENDENCIES":
            dependency = re.search(r"^" + re.escape(token + ":STATE:NEEDS_DEPENDENCIES:") + r"([^\r\n]*)", output, re.M)
            handle["missing_dependencies"] = ((dependency.group(1) or "").split(",") if dependency else [])
        if state == "STARTED" and result["exit_code"] == 0:
            try:
                handle.update(target_starttime=int(self._value(output, token, "TARGET")),
                              tracer_pid=int(self._value(output, token, "PID")),
                              tracer_starttime=int(self._value(output, token, "BIRTH")))
                self._handle(handle)
            except (TypeError, ValueError):
                handle["status"] = "FAILED"
        elif state == "STARTED":
            handle["status"] = "FAILED"
        return handle

    def stop(self, session_id, handle):
        directory, token = self._handle(handle)
        tracer, birth = handle["tracer_pid"], handle["tracer_starttime"]
        command = _STAT + f'''
current=$(starttime {tracer})
comm=$(cat /proc/{tracer}/comm 2>/dev/null)
if [ "$current" = {birth} ] && [ "$comm" = strace ] && tr '\\000' '\\n' </proc/{tracer}/cmdline | grep -Fx '{directory}/trace' >/dev/null; then
 kill -INT {tracer} || exit 1
 sleep 1
 if [ "$(starttime {tracer})" = {birth} ] && [ "$(cat /proc/{tracer}/comm 2>/dev/null)" = strace ]; then
  printf '\\n{token}:STATE:STILL_RUNNING\\n'; exit 1
 fi
fi
printf '\\n{token}:STATE:STOPPED\\n'
'''
        try:
            result = self.runtime.guest(session_id, command)
            state = self._value(result["output"], token, "STATE") or "FAILED"
            return {"status": state, "stopped": state == "STOPPED" and result["exit_code"] == 0, "raw": result}
        except Exception as error:
            return {"status": "FAILED", "stopped": False, "error": str(error)}

    def _decode(self, output, token, key, limit):
        match = re.search(r"^" + re.escape(token + ":" + key + "_BEGIN") + r"\r?\n([A-Za-z0-9+/=\r\n]*)^"
                          + re.escape(token + ":" + key + "_END") + r"\r?$", output, re.M)
        if not match:
            raise ValueError("Missing trace transport framing")
        data = base64.b64decode(re.sub(r"\s", "", match.group(1)), validate=True)
        if len(data) > limit:
            raise ValueError("Oversized trace transport")
        return data

    def collect(self, session_id, handle):
        directory, token = self._handle(handle)
        cleanup = self.stop(session_id, handle)
        if not cleanup.get("stopped"):
            return {"status": "FAILED", "cleanup": cleanup, "trace": "", "limitations": list(LIMITATIONS)}
        command = f'''
[ -r {directory}/trace ] && [ -r {directory}/control ] || exit 1
printf '\\n{token}:TRACE_BEGIN\\n'
head -c {MAX_TRACE_BYTES + 1} {directory}/trace 2>/dev/null | base64
printf '\\n{token}:TRACE_END\\n{token}:CONTROL_BEGIN\\n'
head -c 4096 {directory}/control 2>/dev/null | base64
printf '\\n{token}:CONTROL_END\\n{token}:EXIT:'
cat {directory}/exit 2>/dev/null
printf '\\n'
'''
        result = self.runtime.guest(session_id, command)
        try:
            trace = self._decode(result["output"], token, "TRACE", MAX_TRACE_BYTES + 1)
            control = self._decode(result["output"], token, "CONTROL", 4096).decode(errors="replace")
            # Alive at startup is not enough: ptrace may fail immediately afterwards.
            failed = result["exit_code"] != 0 or bool(re.search(r"Operation not permitted|Permission denied|attach:|ptrace.*(?:failed|denied)", control, re.I))
            exit_code = self._value(result["output"], token, "EXIT")
            if exit_code and exit_code not in ("0", "124", "130"):
                failed = True
            return {"status": "FAILED" if failed else "COLLECTED", "trace": trace[:MAX_TRACE_BYTES].decode(errors="replace"),
                    "truncated": len(trace) > MAX_TRACE_BYTES, "control": control, "exit_code": exit_code,
                    "cleanup": cleanup, "limitations": list(LIMITATIONS), "raw": result}
        except ValueError as error:
            return {"status": "FAILED", "trace": "", "error": str(error), "cleanup": cleanup, "raw": result}
