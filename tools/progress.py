"""Best-effort, bounded stage observations shared by independent modules."""

from datetime import datetime, timezone
import json
import math
import os


PROGRESS_ENV = "IOT_PROGRESS_FILE"


def _text(value, limit):
    return "".join(char for char in str(value) if char.isprintable())[:limit]


def summarize_readiness(value):
    """Never forward guest output, criteria, commands, or connection material."""
    if not isinstance(value, dict):
        return {}
    result = {}
    for key in ("ok", "healthy"):
        if isinstance(value.get(key), bool):
            result[key] = value[key]
    for key in ("stable_seconds", "required_seconds"):
        number = value.get(key)
        if isinstance(number, (int, float)) and not isinstance(number, bool) and math.isfinite(number):
            result[key] = round(max(0, number), 1)
    if isinstance(value.get("reason"), str):
        result["reason"] = _text(value["reason"], 300)
    return result


def emit_progress(stage, message, **fields):
    """Append one small JSONL event if enabled; observability cannot fail a task.

    Callers provide fixed stage messages and selected diagnostic fields, never
    raw tool output or configurations. One O_APPEND write keeps concurrent
    module writers from splitting an event across writes.
    """
    destination = os.environ.get(PROGRESS_ENV)
    if not destination:
        return
    descriptor = None
    try:
        event = {"time": datetime.now(timezone.utc).isoformat(),
                 "stage": _text(stage, 64), "message": _text(message, 200)}
        for key, limit in (("evidence", 400), ("session_id", 64), ("state", 64)):
            if isinstance(fields.get(key), str):
                event[key] = _text(fields[key], limit)
        readiness = summarize_readiness(fields.get("readiness"))
        if readiness:
            event["readiness"] = readiness
        payload = (json.dumps(event, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
        if len(payload) > 8192:
            return
        descriptor = os.open(destination, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.write(descriptor, payload)
    except (OSError, ValueError, TypeError, OverflowError):
        pass
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
