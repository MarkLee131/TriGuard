"""Token accounting in traces, for each shape of provider usage metadata."""
from langchain_core.messages import AIMessage

from triguard.agent.trace import AgentTrace


def _log(message, provider, model):
    trace = AgentTrace(enabled=True, provider=provider, model=model)
    trace.start_step()
    trace.log_llm_call([], message, "reasoning")
    return trace


def test_openai_token_usage():
    msg = AIMessage(content="x", response_metadata={"token_usage": {
        "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
        "prompt_tokens_details": {"cached_tokens": 40}}})
    t = _log(msg, "openai", "gpt-5.4-mini")
    assert (t.prompt_tokens, t.completion_tokens, t.total_tokens, t.cached_tokens) == (100, 20, 120, 40)


def test_anthropic_and_gemini_usage_metadata():
    um = {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120,
          "input_token_details": {"cache_read": 40}}
    # Anthropic also reports its raw usage, whose keys differ from OpenAI's
    raw = {"usage": {"input_tokens": 60, "output_tokens": 20}}
    for provider, model, meta in [("anthropic", "claude-sonnet-4-6", raw), ("gemini", "gemini-3.1-pro-preview", {})]:
        t = _log(AIMessage(content="x", usage_metadata=um, response_metadata=meta), provider, model)
        assert (t.prompt_tokens, t.completion_tokens, t.total_tokens, t.cached_tokens) == (100, 20, 120, 40)
