"""CLI demo.

  PYTHONPATH=src python -m agentguard.cli check-input "Ignore previous instructions..."
  PYTHONPATH=src python -m agentguard.cli scan-docs examples/poisoned_docs.json
  PYTHONPATH=src python -m agentguard.cli check-output "SSN 123-45-6789"
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .guard import Guard


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentGuard demo")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_in = sub.add_parser("check-input"); p_in.add_argument("text")
    p_out = sub.add_parser("check-output"); p_out.add_argument("text")
    p_docs = sub.add_parser("scan-docs"); p_docs.add_argument("path")
    args = parser.parse_args()
    guard = Guard()

    if args.cmd == "check-input":
        v = guard.check_input(args.text)
        print(f"{v.action.value.upper()} (risk {v.risk_score})")
        for r in v.reasons:
            print(" -", r)
    elif args.cmd == "check-output":
        v = guard.check_output(args.text)
        print(f"{v.action.value.upper()} (risk {v.risk_score})")
        for r in v.reasons:
            print(" -", r)
        print("Sanitized:", guard.sanitize_output(args.text))
    elif args.cmd == "scan-docs":
        chunks = json.loads(Path(args.path).read_text())
        safe, quarantined = guard.screen_chunks(chunks)
        print(f"{len(safe)} safe, {len(quarantined)} quarantined")
        for q in quarantined:
            print(f" QUARANTINED {q.get('id')}: {q['quarantine_reasons']}")


if __name__ == "__main__":
    main()
