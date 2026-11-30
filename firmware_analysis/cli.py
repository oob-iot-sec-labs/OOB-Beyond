"""Standalone firmware analysis command; no audit, LLM or QEMU imports."""

import argparse
import json
from pathlib import Path

from .service import analyze


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Inspect firmware; optionally extract to a fresh directory")
    parser.add_argument("source", type=Path)
    parser.add_argument("--extract-to", type=Path)
    args = parser.parse_args(argv)
    result = analyze(args.source, args.extract_to)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 1 if result.state == "FAILED" else 0
