# Build plan — today until evening

Scaffold is done and green (tests passing, 60-case eval suite).
Your job today: make it yours, extend it, push it to GitHub.

## Hour 1 — Own the scaffold
- [ ] Read `detectors.py`, `guard.py`, `evaluate.py` — explain each of the 4 layers out loud
- [ ] Run the CLI demos + eval; find the false positives/negatives and tune thresholds
- [ ] Add 10 of your own attack cases (try to break your own guardrail)

## Hour 2 — ML classifier backend
- [ ] Add a HuggingFace pipeline backend (e.g. protectai/deberta-v3-base-prompt-injection-v2)
      behind the same `scan_injection` interface; fall back to rules if unavailable
- [ ] Compare rules vs ML vs ensemble on the eval suite; put the table in README

## Hour 3 — Framework integration
- [ ] LangChain callback handler / LangGraph node wrapper using Guard
- [ ] FastAPI middleware demo: guarded chat endpoint with audit log
- [ ] Dockerfile + GitHub Actions CI running pytest + eval

## Hour 4 — OWASP mapping + polish
- [ ] OWASP LLM Top 10 coverage matrix in README (LLM01/02/06/08)
- [ ] Architecture diagram; demo GIF or terminal recording
- [ ] Expand eval set to 100+ cases (add tool-abuse and multi-turn categories)

## Evening — Ship it
- [ ] Push to GitHub (public), topics: llm-security, prompt-injection, guardrails, agentic-ai
- [ ] README: eval results table, quickstart verified from a clean clone
- [ ] 5 interview talking points: defense in depth, indirect injection, excessive agency,
      flag-vs-block tradeoff, precision/recall on hard negatives

## Stretch
- [ ] Embedding-similarity jailbreak detector
- [ ] Rate limiting + anomaly detection on tool-call sequences
- [ ] Integrate with the Fraud Investigation Agent demo as its guardrail layer
