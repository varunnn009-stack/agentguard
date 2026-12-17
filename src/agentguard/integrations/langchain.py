"""Duck-typed LangChain callbacks and LangGraph node wrappers.

This module intentionally has no LangChain imports, so it remains usable in lightweight
installs and can be tested with plain Python objects.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .. import Action, Guard, Verdict


class GuardInterruption(RuntimeError):
    """Raised when a guard decision must stop framework execution."""

    def __init__(self, verdict: Verdict, stage: str):
        self.verdict = verdict
        self.stage = stage
        super().__init__(f"AgentGuard blocked {stage}: {', '.join(verdict.reasons)}")


def _stop_if_blocked(verdict: Verdict, stage: str) -> Verdict:
    if verdict.action in (Action.BLOCK, Action.APPROVE):
        raise GuardInterruption(verdict, stage)
    return verdict


def _to_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    content = getattr(value, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        parts = [text for item in value if (text := _to_text(item))]
        return "\n".join(parts) if parts else None
    return None


def _first_text(values: Mapping[str, Any], keys: Sequence[str]) -> str | None:
    for key in keys:
        if key in values:
            text = _to_text(values[key])
            if text is not None:
                return text
    return None


def _tool_args(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {"input": value}
        if isinstance(parsed, Mapping):
            return dict(parsed)
    return {"input": value}


def _tool_calls(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        calls = value.get("tool_calls", ())
        messages = value.get("messages", ())
    else:
        calls = getattr(value, "tool_calls", ())
        messages = ()
    found = [call for call in calls if isinstance(call, Mapping)] if isinstance(calls, Sequence) else []
    if isinstance(messages, Sequence) and not isinstance(messages, (str, bytes, bytearray)):
        for message in messages:
            found.extend(_tool_calls(message))
    return found


class GuardCallbackHandler:
    """LangChain-compatible callback object that enforces guard verdicts."""

    raise_error = True
    ignore_chain = False
    ignore_agent = False
    ignore_llm = False

    def __init__(
        self,
        guard: Guard | None = None,
        input_keys: Sequence[str] = ("input", "question", "query", "messages"),
        output_keys: Sequence[str] = ("output", "answer", "text", "messages"),
    ):
        self.guard = guard or Guard()
        self.input_keys = tuple(input_keys)
        self.output_keys = tuple(output_keys)

    def on_chain_start(
        self,
        serialized: Mapping[str, Any],
        inputs: Mapping[str, Any],
        **kwargs: Any,
    ) -> Verdict | None:
        text = _first_text(inputs, self.input_keys)
        if text is None:
            return None
        return _stop_if_blocked(self.guard.check_input(text), "input")

    def on_tool_start(
        self,
        serialized: Mapping[str, Any],
        input_str: Any = None,
        **kwargs: Any,
    ) -> Verdict:
        name = serialized.get("name") or kwargs.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("LangChain tool callback requires a serialized tool name")
        args = _tool_args(kwargs.get("inputs", input_str))
        return _stop_if_blocked(self.guard.check_tool_call(name, args), "tool call")

    def on_chain_end(self, outputs: Any, **kwargs: Any) -> Verdict | None:
        if isinstance(outputs, Mapping):
            text = _first_text(outputs, self.output_keys)
        else:
            text = _to_text(outputs)
        if text is None:
            return None
        return _stop_if_blocked(self.guard.check_output(text), "output")


def guarded_node(
    node: Callable[[Mapping[str, Any]], Any],
    guard: Guard | None = None,
    *,
    input_key: str = "input",
    tool_call_key: str = "tool_call",
    output_key: str = "output",
) -> Callable[[Mapping[str, Any]], Any]:
    """Wrap a synchronous LangGraph node with input, tool-call, and output checks."""
    guard = guard or Guard()

    def run(state: Mapping[str, Any]) -> Any:
        input_value = state.get(input_key)
        if input_value is None and input_key != "messages":
            input_value = state.get("messages")
        input_text = _to_text(input_value)
        if input_text is not None:
            _stop_if_blocked(guard.check_input(input_text), "input")

        tool_call = state.get(tool_call_key)
        if tool_call is not None:
            if not isinstance(tool_call, Mapping):
                raise TypeError(f"State field {tool_call_key!r} must be a mapping")
            name = tool_call.get("name")
            args = tool_call.get("args", {})
            if not isinstance(name, str) or not isinstance(args, Mapping):
                raise TypeError("Tool call state must contain a string name and mapping args")
            _stop_if_blocked(guard.check_tool_call(name, dict(args)), "tool call")

        result = node(state)
        for call in _tool_calls(result):
            name, args = call.get("name"), call.get("args", {})
            if not isinstance(name, str) or not isinstance(args, Mapping):
                raise TypeError("Node tool calls must contain a string name and mapping args")
            _stop_if_blocked(guard.check_tool_call(name, dict(args)), "tool call")

        if isinstance(result, Mapping):
            output_value = result.get(output_key, result.get("messages"))
            output_text = _to_text(output_value)
        else:
            output_text = _to_text(result)
        if output_text is not None:
            _stop_if_blocked(guard.check_output(output_text), "output")
        return result

    return run
