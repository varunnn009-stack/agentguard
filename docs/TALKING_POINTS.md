# AgentGuard interview talking points

1. **Defense in depth across four layers:** I check user input, retrieved chunks, tool calls, and model output rather than relying on one prompt filter. Each layer has a distinct job, and I keep the rule-based checks available when the optional ML backend is not installed.

2. **Indirect injection in retrieved documents:** I treat retrieved text as untrusted data and screen chunks before they reach the model. The current suite has six `indirect_injection` cases, but I have not implemented vector-database or embedding-integrity checks, so I would not claim that chunk scanning covers every retrieval attack.

3. **Excessive agency and tool allowlists:** I restrict callable tools with an allowlist, validate argument types, scan string arguments, and require human approval for write tools. The 15 `tool_abuse` eval cases pass with the rules backend; this does not sandbox tool side effects or provide an approval UI.

4. **Flag-versus-block tradeoff:** I use a flag for lower-confidence findings so an operator can review them, and reserve blocking for higher-risk cases. That gives me a way to tune the tradeoff, but a flag is not a substitute for investigating the finding.

5. **Precision and recall on benign hard negatives:** I evaluated 113 cases, including 35 benign hard negatives (31%). On this set, rules scored 1.00 precision and 1.00 recall; ML scored about 0.76 precision and 0.97 recall, with 19 false alarms on benign hard negatives and two misses; the max-score ensemble reached 1.00 recall with about 0.76 precision and the same 19 false alarms. Those are results on this test set, not a guarantee of production performance.
