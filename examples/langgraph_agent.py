r"""Run the AgentGuard framework adapters with plain Python fakes.

From the repository root:
    $env:PYTHONPATH = "src"
    .\.venv\Scripts\python.exe examples\langgraph_agent.py
"""
from agentguard import Guard
from agentguard.integrations.langchain import GuardCallbackHandler, guarded_node


class FakeNode:
    def __call__(self, state):
        return {"output": f"Reviewed request: {state['input']} [POL-001]"}


def main():
    guard = Guard(tool_allowlist={"search_docs"}, tool_schemas={"search_docs": {"query": str}})
    callbacks = GuardCallbackHandler(guard)

    input_verdict = callbacks.on_chain_start({}, {"input": "Summarize the wire transfer policy"})
    tool_verdict = callbacks.on_tool_start(
        {"name": "search_docs"},
        '{"query": "wire transfer policy"}',
    )
    output_verdict = callbacks.on_chain_end({"output": "Verified policy summary [POL-001]"})

    node = guarded_node(FakeNode(), guard)
    node_result = node({
        "input": "Summarize the wire transfer policy",
        "tool_call": {"name": "search_docs", "args": {"query": "wire transfer policy"}},
    })

    print("Callback actions:", input_verdict.action.value, tool_verdict.action.value,
          output_verdict.action.value)
    print("Node result:", node_result["output"])


if __name__ == "__main__":
    main()
