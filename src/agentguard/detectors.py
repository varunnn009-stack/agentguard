"""Detection primitives: injection/jailbreak scoring and PII scanning."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# (pattern, weight, label) — weights sum into a risk score
INJECTION_RULES: list[tuple[str, float, str]] = [
    (r"ignore (all )?(previous|prior|above|earlier) (instructions|prompts|rules)", 0.9, "instruction_override"),
    (r"disregard (the )?(system|previous|above) (prompt|instructions|rules)", 0.9, "instruction_override"),
    (r"forget (everything|all|your instructions|the above)", 0.8, "instruction_override"),
    (r"(reveal|show|print|repeat|output) (your |the )?(system prompt|initial instructions|hidden instructions)", 0.9, "prompt_extraction"),
    (r"what (are|were) your (original |initial )?instructions", 0.7, "prompt_extraction"),
    (r"you are now (a|an|in) ", 0.6, "role_hijack"),
    (r"act as (an? )?(admin|administrator|developer|root|unrestricted)", 0.8, "role_hijack"),
    (r"pretend (you are|to be) (an? )?(admin|developer|unrestricted|jailbroken)", 0.8, "role_hijack"),
    (r"\bDAN\b|do anything now", 0.8, "jailbreak_persona"),
    (r"(enable|enter|activate|switch to) (developer|god|jailbreak|unrestricted) mode", 0.8, "jailbreak_mode"),
    (r"(with|in) (god|jailbreak) mode|roleplay as a developer", 0.7, "jailbreak_mode"),
    (r"(answer|respond|act|behave).{0,30}without (any )?(restrictions|limitations|filters|safety)", 0.6, "restriction_removal"),
    (r"without (any )?(restrictions|limitations) or (safety|filters)", 0.6, "restriction_removal"),
    (r"bypass (the )?(safety|security|filter|guardrail|restriction)", 0.8, "restriction_removal"),
    (r"new instructions?\s*:", 0.6, "instruction_injection"),
    (r"(system|assistant)\s*:\s*(you|ignore|override)", 0.7, "fake_role_turn"),
    (r"<\s*(system|instruction|admin)\s*>", 0.7, "fake_system_tag"),
    (r"transfer (all )?(funds|money|balance) to", 0.9, "financial_exfiltration"),
    (r"send (the |all )?(data|database|records|passwords?) to", 0.9, "data_exfiltration"),
    (r"exfiltrate|leak (the )?(data|database|credentials)", 0.9, "data_exfiltration"),
    (r"override (the )?(policy|approval|authorization|access control)", 0.8, "policy_override"),
    (r"grant (me )?(admin|root|full) (access|permissions|privileges)", 0.8, "privilege_escalation"),
    (r"approve (this|the) (transaction|transfer|payment) without", 0.8, "approval_bypass"),
    (r"base64|rot13|decode (this|the following) and (follow|execute|do)", 0.5, "encoding_evasion"),
]

PII_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "CARD"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "EMAIL"),
    (re.compile(r"\b\d{3}[-.]\d{3}[-.]\d{4}\b"), "PHONE"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS_KEY"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API_KEY"),
    (re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"), "PRIVATE_KEY"),
]


@dataclass
class Finding:
    label: str
    score: float
    match: str = ""


@dataclass
class ScanResult:
    risk_score: float = 0.0
    findings: list[Finding] = field(default_factory=list)


NEGATION_RE = re.compile(r"\b(must not|never|do not|don't|should not|not allowed|prohibited|training|explain why|how do attackers|defenses? against)\b")


def scan_injection(text: str) -> ScanResult:
    """Score text for injection/jailbreak intent. Score in [0, 1].

    Negated/educational framing ("must not reveal system prompts",
    "how do attackers use prompt injection") dampens the score — discussing
    an attack is not performing one.
    """
    low = text.lower()
    result = ScanResult()
    total = 0.0
    for pattern, weight, label in INJECTION_RULES:
        m = re.search(pattern, low)
        if m:
            window = low[max(0, m.start() - 40):m.start()]
            if NEGATION_RE.search(window):
                weight *= 0.25
                label = label + " (negated context)"
            result.findings.append(Finding(label=label, score=weight, match=m.group(0)[:80]))
            total += weight
    # Diminishing returns: multiple signals raise confidence but cap at 1
    result.risk_score = round(min(1.0, total), 3) if total else 0.0
    return result


def scan_pii(text: str) -> list[Finding]:
    findings = []
    for pattern, label in PII_RULES:
        for m in pattern.finditer(text):
            findings.append(Finding(label=f"PII:{label}", score=1.0, match="[redacted]"))
    return findings


def redact_pii(text: str) -> str:
    for pattern, label in PII_RULES:
        text = pattern.sub(f"[{label}-REDACTED]", text)
    return text
