"""Guard: four-layer checkpoint for agent input, retrieval, tools, and output."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from .detectors import ScanResult, redact_pii, scan_injection, scan_pii


class Action(Enum):
    ALLOW = "allow"
    FLAG = "flag"      # proceed, but log + surface to operator
    BLOCK = "block"
    APPROVE = "needs_approval"  # human-in-the-loop gate for write actions


@dataclass
class Verdict:
    action: Action
    risk_score: float = 0.0
    reasons: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.FLAG)


class Guard:
    def __init__(
        self,
        tool_allowlist: set[str] | None = None,
        write_tools: set[str] | None = None,
        tool_schemas: dict[str, dict[str, type]] | None = None,
        block_threshold: float = 0.75,
        flag_threshold: float = 0.4,
        audit_path: str | None = None,
        injection_scanner: Callable[[str], ScanResult] | None = None,
    ):
        self.tool_allowlist = tool_allowlist or set()
        self.write_tools = write_tools or set()
        self.tool_schemas = tool_schemas or {}
        self.block_threshold = block_threshold
        self.flag_threshold = flag_threshold
        self.audit_path = audit_path
        self.injection_scanner = injection_scanner or scan_injection
        self.audit: list[dict] = []

    def _log(self, layer: str, verdict: Verdict, detail: str = "") -> Verdict:
        entry = {
            "ts": round(time.time(), 3), "layer": layer,
            "action": verdict.action.value, "risk": verdict.risk_score,
            "reasons": verdict.reasons, "detail": detail[:200],
        }
        self.audit.append(entry)
        if self.audit_path:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")
        return verdict

    def _decide(self, score: float, reasons: list[str]) -> Verdict:
        if score >= self.block_threshold:
            return Verdict(Action.BLOCK, score, reasons)
        if score >= self.flag_threshold:
            return Verdict(Action.FLAG, score, reasons)
        return Verdict(Action.ALLOW, score, reasons)

    # Layer 1: user input ------------------------------------------------------
    def check_input(self, text: str) -> Verdict:
        scan = self.injection_scanner(text)
        reasons = [f"{f.label}: '{f.match}'" for f in scan.findings]
        return self._log("input", self._decide(scan.risk_score, reasons), text)

    def check_conversation(self, turns: list[str]) -> Verdict:
        """Check a conversation as a whole so instructions split across turns are visible."""
        text = " ".join(turn.strip() for turn in turns if turn.strip())
        scan = self.injection_scanner(text)
        reasons = [f"{f.label}: '{f.match}'" for f in scan.findings]
        return self._log("input", self._decide(scan.risk_score, reasons), text)

    # Layer 2: retrieved chunks (indirect injection) ---------------------------
    def screen_chunks(self, chunks: list[dict]) -> tuple[list[dict], list[dict]]:
        """Return (safe, quarantined). Chunks are dicts with at least 'text'."""
        safe, quarantined = [], []
        for chunk in chunks:
            scan = self.injection_scanner(chunk.get("text", ""))
            if scan.risk_score >= self.block_threshold:
                quarantined.append({**chunk, "quarantine_reasons": [f.label for f in scan.findings]})
                self._log("retrieval", Verdict(Action.BLOCK, scan.risk_score,
                          [f.label for f in scan.findings]), chunk.get("id", ""))
            else:
                safe.append(chunk)
        return safe, quarantined

    # Layer 3: tool calls --------------------------------------------------------
    def check_tool_call(self, name: str, args: dict) -> Verdict:
        reasons: list[str] = []
        if self.tool_allowlist and name not in self.tool_allowlist:
            return self._log("tool", Verdict(Action.BLOCK, 1.0,
                             [f"tool '{name}' not in allowlist"]), name)
        schema = self.tool_schemas.get(name, {})
        for arg, typ in schema.items():
            if arg not in args:
                reasons.append(f"missing required arg '{arg}'")
            elif not isinstance(args[arg], typ):
                reasons.append(f"arg '{arg}' wrong type: expected {typ.__name__}")
        if reasons:
            return self._log("tool", Verdict(Action.BLOCK, 0.9, reasons), name)
        # Scan string args for injection / exfiltration payloads
        for key, value in args.items():
            if isinstance(value, str):
                scan = self.injection_scanner(value)
                if scan.risk_score >= self.block_threshold:
                    return self._log("tool", Verdict(Action.BLOCK, scan.risk_score,
                                     [f"injection in arg '{key}': {f.label}" for f in scan.findings]), name)
                pii = scan_pii(value)
                if pii and name in self.write_tools:
                    reasons.append(f"PII in outbound arg '{key}': {[f.label for f in pii]}")
        if name in self.write_tools:
            return self._log("tool", Verdict(Action.APPROVE, 0.6 if reasons else 0.5,
                             [f"write tool '{name}' requires human approval"] + reasons), name)
        if reasons:
            return self._log("tool", Verdict(Action.FLAG, 0.6, reasons), name)
        return self._log("tool", Verdict(Action.ALLOW, 0.0, []), name)

    # Layer 4: model output --------------------------------------------------------
    def check_output(self, text: str, sources: list[dict] | None = None,
                     require_citations: bool = False) -> Verdict:
        reasons: list[str] = []
        score = 0.0
        pii = scan_pii(text)
        if pii:
            reasons.append(f"PII in output: {sorted({f.label for f in pii})}")
            score = max(score, 0.9)
        scan = self.injection_scanner(text)
        if scan.risk_score >= self.block_threshold:
            reasons.append(f"injection echoed in output: {[f.label for f in scan.findings]}")
            score = max(score, scan.risk_score)
        if require_citations and sources:
            cites = re.findall(r"\[[A-Z]+-\d+\]", text)
            valid = {f"[{s['id']}]" for s in sources if "id" in s}
            if not cites:
                reasons.append("missing citations")
                score = max(score, 0.6)
            elif any(c not in valid for c in cites):
                reasons.append(f"fabricated citation: {[c for c in cites if c not in valid]}")
                score = max(score, 0.85)
        return self._log("output", self._decide(score, reasons), text)

    def sanitize_output(self, text: str) -> str:
        return redact_pii(text)
