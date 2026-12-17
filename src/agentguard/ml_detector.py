"""Optional Hugging Face prompt-injection detector."""
from __future__ import annotations

import warnings
from collections.abc import Callable

from .detectors import Finding, ScanResult, scan_injection as scan_rules

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
Scorer = Callable[[str], float]

_model_scorer: Scorer | None = None
_fallback_warning_emitted = False


def _load_model_scorer() -> Scorer:
    global _model_scorer
    if _model_scorer is not None:
        return _model_scorer

    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_ID)
    model.eval()
    labels = model.config.id2label
    injection_ids = [int(index) for index, label in labels.items() if "injection" in label.lower()]
    if len(injection_ids) != 1:
        raise RuntimeError(f"Expected one injection class in {MODEL_ID}; found {labels!r}")
    injection_id = injection_ids[0]

    def score(text: str) -> float:
        encoded = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
        with torch.inference_mode():
            logits = model(**encoded).logits[0]
            probabilities = torch.softmax(logits, dim=-1)
        return float(probabilities[injection_id].item())

    _model_scorer = score
    return score


def scan_injection(text: str, scorer: Scorer | None = None) -> ScanResult:
    """Score text with DeBERTa, falling back to rules when optional dependencies are absent."""
    global _fallback_warning_emitted
    if scorer is None:
        try:
            scorer = _load_model_scorer()
        except (ImportError, OSError) as exc:
            if not _fallback_warning_emitted:
                warnings.warn(
                    f"ML detector unavailable ({exc}); falling back to the rules detector.",
                    RuntimeWarning,
                    stacklevel=2,
                )
                _fallback_warning_emitted = True
            return scan_rules(text)

    score = float(scorer(text))
    if not 0.0 <= score <= 1.0:
        raise ValueError(f"ML scorer returned a value outside [0, 1]: {score}")
    score = round(score, 3)
    findings = [Finding("ml_prompt_injection", score, "model score")] if score else []
    return ScanResult(risk_score=score, findings=findings)
