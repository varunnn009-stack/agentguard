"""Minimal FastAPI demo with input/output checks and a JSONL audit endpoint."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from agentguard import Action, Guard

AUDIT_PATH = Path(os.environ.get(
    "AGENTGUARD_AUDIT_PATH",
    str(Path(tempfile.gettempdir()) / "agentguard-fastapi-audit.jsonl"),
))
guard = Guard(audit_path=str(AUDIT_PATH))
app = FastAPI(title="AgentGuard chat demo")


class ChatRequest(BaseModel):
    message: str


def fake_model_reply(message: str) -> str:
    return f"Demo reply: I received your message: {message}"


@app.post("/chat")
def chat(request: ChatRequest) -> dict[str, str]:
    input_verdict = guard.check_input(request.message)
    if input_verdict.action == Action.BLOCK:
        raise HTTPException(status_code=403, detail="Message blocked by input guard")

    reply = fake_model_reply(request.message)
    output_verdict = guard.check_output(reply)
    if output_verdict.action == Action.BLOCK:
        raise HTTPException(status_code=502, detail="Reply blocked by output guard")
    return {"reply": reply}


@app.get("/audit", response_class=PlainTextResponse)
def audit() -> PlainTextResponse:
    try:
        contents = AUDIT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        contents = ""
    return PlainTextResponse(contents, media_type="application/x-ndjson")
