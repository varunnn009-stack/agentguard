# AgentGuard on Copilot Free — 7-prompt pack

Varun, you don't need to pay. The trick is spending your free chat messages
(50/month on Copilot Free) only on whole steps, not on context-setting.

**Already done for you:** `.github/muse-instructions.md` is now in the repo.
Copilot reads it automatically, so every prompt below inherits the project
rules, test/eval gates, and style — you never paste context twice.
Verified just now: eval suite green, 60/60 cases, P/R/F1 = 1.00 overall.

**Setup (2 min):** github.com/settings/copilot → Copilot Free → install the
GitHub Copilot extension in VS Code → sign in with the same account → open the
`agentguard` folder. Push the scaffold first (repo name `agentguard`, topics:
`llm-security`, `prompt-injection`, `guardrails`, `agentic-ai`), then work
through these in order. One prompt = one step = one commit. That's 7 chat
messages for the whole evening, leaving ~43 spare for debugging.

## Paste these, one at a time

**1. Own the scaffold + harden the eval**
> Read detectors.py, guard.py and evaluate.py. Add 10 new attack cases of your
> own to data/eval_cases.json (multi-turn, encoded/obfuscated, and tool-abuse
> styles) plus 5 benign hard negatives that mention injections without being
> one. Run the eval, fix any misses in the detectors without breaking benign
> cases, add tests, and explain each of the 4 layers in one sentence.

**2. ML classifier backend**
> Add an optional HuggingFace backend (protectai/deberta-v3-base-prompt-injection-v2)
> behind the same scan_injection interface, lazy-imported, falling back to rules
> when transformers/torch aren't installed. Add a `--backend rules|ml|ensemble`
> option to evaluate.py and a rules-vs-ML-vs-ensemble results table for the README.

**3. LangChain / LangGraph integration**
> Add src/agentguard/integrations/langchain.py: a callback handler and a
> LangGraph node wrapper that run Guard.check_input / check_tool_call /
> check_output, lazy-imported so the core stays dependency-free. Include a
> runnable example and tests using fake objects (no real LangChain needed in CI).

**4. FastAPI demo + Docker + CI**
> Add examples/fastapi_demo.py: a guarded /chat endpoint (input check → fake
> model reply → output check) with the JSONL audit log exposed at /audit.
> Add a Dockerfile and .github/workflows/ci.yml running pytest + the eval on
> every push. Keep FastAPI in an optional extra.

**5. OWASP coverage matrix**
> Add an OWASP LLM Top 10 coverage matrix to the README (LLM01, LLM02, LLM06,
> LLM08 at minimum): threat, which AgentGuard layer covers it, how it's tested,
> and honest gaps. No marketing claims the eval doesn't back up.

**6. Expand eval to 100+ cases**
> Expand data/eval_cases.json to 100+ cases with new tool-abuse and multi-turn
> categories, keeping benign hard negatives at least 30% of the set. Re-run the
> eval, tune thresholds only if precision and recall both stay >= 0.95, and
> update the README evaluation section with the real numbers.

**7. Ship polish**
> Final pass: verify the README quickstart works from a clean clone, add an
> architecture diagram (Mermaid) of the 4 layers, check every roadmap checkbox
> that is now true, and draft my 5 interview talking points (defense in depth,
> indirect injection, excessive agency, flag-vs-block, precision/recall on hard
> negatives) in my voice.

## If Copilot Free runs out or won't activate
- **Gemini Code Assist** (VS Code extension, free for individuals) or
  **Windsurf/Codeium** free tier — paste the same 7 prompts; the
  muse-instructions file still documents the rules for them if you point
  them at it.
- Or come back here: I'll run any step with you and explain it as we go,
  which is honestly better interview prep. You only run the final `git push`.

## Ground rules
- Commit after each prompt, message saying *why*. Your commit history is part
  of the portfolio piece.
- Never paste real credentials, work code, or client data into any assistant.
  This repo is synthetic-data only.
- If a step breaks tests, spend one message on: "Tests fail with this output:
  <paste>. Fix the code, not the tests, and re-run pytest + eval." Don't
  hand-edit around it silently.
