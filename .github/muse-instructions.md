# AgentGuard — instructions for AI coding assistants

You are helping extend AgentGuard, a pure-Python security guardrail library for
LLM agents and RAG systems. Follow these rules in every change so the owner
does not have to repeat them (this also saves free-tier chat messages).

## Project facts
- Layout: `src/agentguard/` (`detectors.py`, `guard.py`, `evaluate.py`, `cli.py`),
  `tests/test_guard.py`, `data/eval_cases.json` (60 labeled cases),
  `examples/poisoned_docs.json`, plan in `docs/BUILD_PLAN.md`.
- Four layers: input injection/jailbreak, retrieved-chunk (indirect injection)
  screening, tool-call allowlist/schema/approval gate, output PII + groundedness.
  Verdicts are ALLOW / FLAG / BLOCK / needs_approval — never collapse FLAG into BLOCK.
- Core has **zero runtime dependencies** and runs offline. Keep it that way:
  anything heavy (transformers/torch, FastAPI, LangChain) goes behind an optional
  extra in `pyproject.toml` and a lazy import with a clear fallback.
- Python >= 3.10, type hints, `from __future__ import annotations`, small functions.

## Rules for every task
1. Read the relevant existing file before editing; match its style and naming.
2. Do not change public APIs (`Guard.check_input`, `screen_chunks`,
   `check_tool_call`, `check_output`, `Verdict`, `Action`) unless asked.
3. Every new detector/behavior ships with tests in `tests/` and, where it affects
   detection, new labeled cases in `data/eval_cases.json` — including benign
   hard negatives, not only attacks. Precision matters as much as recall.
4. After changes, run and report: `PYTHONPATH=src python -m pytest tests/ -q`
   and `PYTHONPATH=src python -m agentguard.evaluate`. Do not claim success
   without showing both outputs. Never weaken a test or eval case to go green.
5. Synthetic data only. No real credentials, API keys, employer code, or PII
   (use obviously fake values like `123-45-6789` only where a test needs the shape).
6. Explain each change in 3–5 plain sentences the owner can reuse as an interview
   talking point, then suggest one commit message that says *why*, not just *what*.
7. Keep scope to the one step asked. List follow-ups as suggestions, don't do them.
