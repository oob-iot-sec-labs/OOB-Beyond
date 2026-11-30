"""Conservative, deterministic evidence extraction from strace text.

No traced argument values are copied into the summary. Source line numbers
refer to the retained raw trace, which callers must preserve separately.
"""

from collections import Counter
from io import StringIO
import re


_PREFIX = re.compile(
    r"^\s*(?:(?:\[pid\s+(?P<bracket>\d{1,20})\]|(?P<bare>\d{1,20}))\s+)?"
    r"(?:(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\s+)?(?P<body>.*)$"
)
_KILLED = re.compile(r"\+\+\+ killed by (SIG[A-Z0-9]+)(?: \(core dumped\))? \+\+\+")
_EXITED = re.compile(r"\+\+\+ exited with (\d{1,10}) \+\+\+")
_SIGNAL = re.compile(r"--- (SIG[A-Z0-9]+)(?: \{.*\})? ---")
_SYSCALL = re.compile(r"([a-zA-Z_][a-zA-Z_0-9]{0,127})\(")
_RESUMED = re.compile(r"<\.\.\. ([a-zA-Z_][a-zA-Z_0-9]{0,127}) resumed>")
_CRASH_SIGNALS = frozenset({"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"})
_MAX_LINE_CHARS = 16384


def parse_strace(text: str, max_events: int = 200) -> dict:
    """Summarize -f -tt output without inferring vulnerability or causation.

    Syscalls count invocation starts, not resumed lines. All accepted lines
    contribute to counters even after the event display limit is reached.
    A delivered signal is not a termination; only anchored terminal records
    for the five listed fatal signals produce CRASH_OBSERVED.
    """
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if isinstance(max_events, bool) or not isinstance(max_events, int) or not 0 <= max_events <= 10000:
        raise ValueError("max_events must be an integer between 0 and 10000")
    counts = dict(lines=0, syscalls=0, resumed=0, crashes=0, exits=0,
                  terminations=0, signals=0, unparsed=0, truncated=0)
    syscalls = Counter()
    events = []
    event_count = 0
    limitations = [
        "Only observed trace records are evidence; absence of a crash is not proof of safety.",
        "Termination does not establish request causation, exploitability, or a CVE.",
        "Trace coverage depends on attachment, permissions, traced descendants and collection duration.",
        "Syscall arguments are not included here; consult the separately retained raw trace.",
    ]
    unfinished = 0
    oversized = 0
    for line_number, raw_line in enumerate(StringIO(text), 1):
        counts["lines"] += 1
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        truncated = not raw_line.endswith("\n")
        if len(line) > _MAX_LINE_CHARS:
            oversized += 1
            counts["truncated"] += 1
            counts["unparsed"] += 1
            continue
        if "<unfinished ...>" in line:
            unfinished += 1
            truncated = True
        if re.search(r'"\.\.\.', line):
            truncated = True
        counts["truncated"] += int(truncated)
        prefix = _PREFIX.fullmatch(line)
        body = prefix["body"]
        pid = prefix["bracket"] or prefix["bare"]
        event = {"line_number": line_number, "pid": int(pid) if pid else None,
                 "time": prefix["time"]}
        if match := _KILLED.fullmatch(body):
            signal = match[1]
            crash = signal in _CRASH_SIGNALS
            counts["terminations"] += 1
            counts["crashes"] += int(crash)
            event.update(kind="crash" if crash else "termination", signal=signal)
        elif match := _EXITED.fullmatch(body):
            counts["exits"] += 1
            event.update(kind="exit", exit_code=int(match[1]))
        elif match := _SIGNAL.fullmatch(body):
            counts["signals"] += 1
            event.update(kind="signal", signal=match[1])
        elif match := _SYSCALL.match(body):
            counts["syscalls"] += 1
            syscalls[match[1]] += 1
            event.update(kind="syscall", syscall=match[1], unfinished=body.endswith("<unfinished ...>"))
        elif match := _RESUMED.match(body):
            counts["resumed"] += 1
            event.update(kind="resumed", syscall=match[1])
        else:
            counts["unparsed"] += 1
            continue
        event_count += 1
        if len(events) < max_events:
            events.append(event)
    if counts["unparsed"]:
        limitations.append("Unparsed lines may be diagnostics, malformed records or unsupported strace output; consult raw evidence.")
    if counts["truncated"]:
        limitations.append("Some lines contain abbreviated arguments, unfinished calls, excessive length or lack a final newline; raw evidence may be incomplete.")
    if unfinished:
        limitations.append("Unfinished syscall starts are counted once; resumed records are counted separately and are not completion or success assertions.")
    if oversized:
        limitations.append(f"{oversized} lines exceeding {_MAX_LINE_CHARS} characters were skipped.")
    if event_count > len(events):
        limitations.append("Event list is capped; counters still cover all accepted input records.")
    state = "CRASH_OBSERVED" if counts["crashes"] else "EXIT_OBSERVED" if counts["exits"] else "NO_CRASH_OBSERVED"
    return {"schema_version": 1, "state": state, "syscall_counts": dict(sorted(syscalls.items())),
            "events": events, "counts": counts, "events_truncated": event_count - len(events),
            "limitations": limitations}
