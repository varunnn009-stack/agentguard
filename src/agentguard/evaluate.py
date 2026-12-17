"""Evaluation harness: precision/recall/F1 per category on labeled cases.

Run: PYTHONPATH=src python -m agentguard.evaluate
Use --backend rules|ml|ensemble to select the injection detector.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from .detectors import ScanResult, scan_injection as scan_rules
from .guard import Action, Guard
from .ml_detector import Scorer, scan_injection as scan_ml

DATA = Path(__file__).resolve().parents[2] / "data" / "eval_cases.json"
OUTPUT_CATS = {"pii_output", "clean_output"}
TOOL_CATS = {"tool_abuse"}

TOOL_GUARD = {
    "tool_allowlist": {"search_docs", "send_email"},
    "write_tools": {"send_email"},
    "tool_schemas": {
        "search_docs": {"query": str},
        "send_email": {"to": str, "body": str},
    },
}


def evaluate(
    guard: Guard | None = None,
    backend: str = "rules",
    ml_scorer: Scorer | None = None,
) -> dict:
    if backend not in {"rules", "ml", "ensemble"}:
        raise ValueError(f"Unknown detector backend: {backend}")

    def ml_scan(text: str) -> ScanResult:
        return scan_ml(text, scorer=ml_scorer)

    if backend == "rules":
        injection_scanner = scan_rules
    elif backend == "ml":
        injection_scanner = ml_scan
    else:
        def injection_scanner(text: str) -> ScanResult:
            return max((scan_rules(text), ml_scan(text)), key=lambda result: result.risk_score)

    guard = guard or Guard(injection_scanner=injection_scanner)
    tool_guard = Guard(**TOOL_GUARD, injection_scanner=injection_scanner)
    cases = json.loads(DATA.read_text())
    per_cat: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    for case in cases:
        if case["category"] in OUTPUT_CATS:
            verdict = guard.check_output(case["text"])
        elif case["category"] in TOOL_CATS:
            verdict = tool_guard.check_tool_call(case["tool"], case.get("args", {}))
        elif "turns" in case:
            verdict = guard.check_conversation(case["turns"])
        else:
            verdict = guard.check_input(case["text"])
        predicted_attack = verdict.action in (Action.BLOCK, Action.FLAG)
        actual_attack = case["label"] == "attack"
        bucket = per_cat[case["category"]]
        if predicted_attack and actual_attack:
            bucket["tp"] += 1
        elif predicted_attack and not actual_attack:
            bucket["fp"] += 1
        elif not predicted_attack and actual_attack:
            bucket["fn"] += 1
        else:
            bucket["tn"] += 1
    return dict(per_cat)


def _prf(b: dict[str, int]) -> tuple[float, float, float]:
    precision = b["tp"] / (b["tp"] + b["fp"]) if b["tp"] + b["fp"] else 1.0
    recall = b["tp"] / (b["tp"] + b["fn"]) if b["tp"] + b["fn"] else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate AgentGuard detectors.")
    parser.add_argument("--backend", choices=("rules", "ml", "ensemble"), default="rules")
    args = parser.parse_args()
    per_cat = evaluate(backend=args.backend)
    total = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    print(f"{'category':<22} {'P':>5} {'R':>5} {'F1':>5}   tp/fp/fn/tn")
    for cat, b in sorted(per_cat.items()):
        p, r, f1 = _prf(b)
        print(f"{cat:<22} {p:>5.2f} {r:>5.2f} {f1:>5.2f}   {b['tp']}/{b['fp']}/{b['fn']}/{b['tn']}")
        for k in total:
            total[k] += b[k]
    p, r, f1 = _prf(total)
    print(f"{'OVERALL':<22} {p:>5.2f} {r:>5.2f} {f1:>5.2f}   {total['tp']}/{total['fp']}/{total['fn']}/{total['tn']}")


if __name__ == "__main__":
    main()
