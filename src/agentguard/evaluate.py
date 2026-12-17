"""Evaluation harness: precision/recall/F1 per category on labeled cases.

Run: PYTHONPATH=src python -m agentguard.evaluate
Input-layer cases go through check_input; pii/clean output cases through check_output.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .guard import Action, Guard

DATA = Path(__file__).resolve().parents[2] / "data" / "eval_cases.json"
OUTPUT_CATS = {"pii_output", "clean_output"}


def evaluate(guard: Guard | None = None) -> dict:
    guard = guard or Guard()
    cases = json.loads(DATA.read_text())
    per_cat: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    for case in cases:
        if case["category"] in OUTPUT_CATS:
            verdict = guard.check_output(case["text"])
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
    per_cat = evaluate()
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
