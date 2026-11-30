"""Bounded guest trace collection while an external client sends requests."""
import argparse
import json

from agent.dynamic_models import TraceTask
from agent.agents.trace import TraceAgent


def main(argv=None):
    parser = argparse.ArgumentParser(description="Observe a guest PID; no requests are sent")
    parser.add_argument('--session-id', required=True)
    parser.add_argument('--pid', required=True, type=int)
    parser.add_argument('--duration', default=30, type=int)
    parser.add_argument('--label', default='external-observation')
    parser.add_argument('--evidence-ref', action='append', default=[])
    args = parser.parse_args(argv)
    try:
        task = TraceTask(session_id=args.session_id, pid=args.pid, duration=args.duration,
                         label=args.label, evidence_refs=args.evidence_ref)
        result = TraceAgent().run(task)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['state'] == 'COMPLETED' else 1
