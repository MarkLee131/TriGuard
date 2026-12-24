"""
Agent Trace - Execution logging and cost tracking
"""

import uuid
import time
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional


# ============================================================================
# LLM Pricing Configuration (per 1M tokens)
# ============================================================================

# Pricing per 1M tokens
# Sources:
#   OpenAI: https://openai.com/api/pricing/
#   Anthropic: https://platform.claude.com/docs/en/about-claude/pricing
#   DeepSeek: https://api-docs.deepseek.com/quick_start/pricing
#   GLM (Z.ai): https://docs.z.ai/guides/overview/pricing
LLM_PRICING = {
    "openai": {
        # GPT-5 family
        "gpt-5.4-mini": {"input": 0.75, "cached_input": 0.075, "output": 4.5},
        "gpt-5.2": {"input": 1.75, "cached_input": 0.175, "output": 14.0},
        "gpt-5": {"input": 1.25, "cached_input": 0.125, "output": 10.0},
        "gpt-5-mini": {"input": 0.25, "cached_input": 0.025, "output": 2.0},
        "gpt-5-nano": {"input": 0.05, "cached_input": 0.005, "output": 0.40},
        # GPT-4 family
        "gpt-4.1": {"input": 2.0, "cached_input": 0.20, "output": 8.0},
        "gpt-4o": {"input": 2.50, "cached_input": 1.25, "output": 10.0},
        "gpt-4o-mini": {"input": 0.15, "cached_input": 0.075, "output": 0.60},
        "gpt-4-turbo": {"input": 10.0, "cached_input": 5.0, "output": 30.0},
        "gpt-4": {"input": 30.0, "cached_input": 15.0, "output": 60.0},
        # Reasoning models
        "o3": {"input": 2.0, "cached_input": 0.20, "output": 8.0},
        "default": {"input": 2.50, "cached_input": 1.25, "output": 10.0},
    },
    "deepseek": {
        # DeepSeek V3.2
        "deepseek-chat": {"input": 0.28, "cached_input": 0.028, "output": 0.42},
        "deepseek-v3": {"input": 0.14, "cached_input": 0.014, "output": 0.28},
        "deepseek-r1": {"input": 0.50, "cached_input": 0.05, "output": 2.18},
        "deepseek-coder": {"input": 0.28, "cached_input": 0.028, "output": 0.42},
        "default": {"input": 0.28, "cached_input": 0.028, "output": 0.42},
    },
    "glm": {
        # Z.ai GLM
        "glm-5.3": {"input": 1.4, "cached_input": 0.26, "output": 4.4},
        "default": {"input": 1.4, "cached_input": 0.26, "output": 4.4},
    },
    "anthropic": {
        # Claude 4.6 (latest)
        "claude-opus-4-6": {"input": 5.0, "cached_input": 0.50, "output": 25.0},
        "claude-sonnet-4-6": {"input": 3.0, "cached_input": 0.30, "output": 15.0},
        # Claude 4.5
        "claude-opus-4-5": {"input": 5.0, "cached_input": 0.50, "output": 25.0},
        "claude-sonnet-4-5": {"input": 3.0, "cached_input": 0.30, "output": 15.0},
        "claude-haiku-4-5": {"input": 1.0, "cached_input": 0.10, "output": 5.0},
        # Claude 4.1 (legacy)
        "claude-opus-4-1": {"input": 15.0, "cached_input": 1.50, "output": 75.0},
        "claude-opus-4": {"input": 15.0, "cached_input": 1.50, "output": 75.0},
        "claude-sonnet-4": {"input": 3.0, "cached_input": 0.30, "output": 15.0},
        "default": {"input": 3.0, "cached_input": 0.30, "output": 15.0},
    },
}


def get_model_pricing(provider: str, model: str) -> Dict[str, float]:
    """Get pricing for a specific provider and model"""
    provider_pricing = LLM_PRICING.get(provider.lower(), {})

    if model in provider_pricing:
        return provider_pricing[model]

    model_lower = model.lower()
    for key, pricing in provider_pricing.items():
        if key != "default" and key in model_lower:
            return pricing

    return provider_pricing.get("default", {"input": 1.0, "cached_input": 0.5, "output": 2.0})


# ============================================================================
# Agent Trace
# ============================================================================

def _msg_key(msg: Any) -> tuple:
    """Identity of a chat message for prefix matching across LLM calls."""
    content = str(getattr(msg, "content", ""))
    return (type(msg).__name__, getattr(msg, "id", None), len(content), hash(content))


class AgentTrace:
    """Agent execution trace for observability."""

    def __init__(
        self,
        enabled: bool = False,
        output_dir: Optional[str] = None,
        model: str = "",
        provider: str = "",
        full_content: bool = False
    ):
        self.enabled = enabled
        # full_content: keep message and tool-output text untruncated. Each LLM
        # call then logs only the messages added since the previous call of the
        # same conversation (input.message_offset marks where they start), so
        # the whole exchange is recoverable without storing history repeatedly.
        self.full_content = full_content
        self.output_dir = Path(output_dir) if output_dir else None
        self.model = model
        self.provider = provider

        self.run_id: Optional[str] = None
        self.alert_id: Optional[str] = None
        self.alert_info: Dict[str, Any] = {}
        self.steps: List[Dict[str, Any]] = []
        self.start_time: Optional[float] = None
        self.end_time: Optional[float] = None

        self.total_tokens: int = 0
        self.prompt_tokens: int = 0
        self.completion_tokens: int = 0
        self.cached_tokens: int = 0
        self.llm_calls: int = 0
        self.tool_calls: int = 0
        self.errors: List[str] = []

        # Result information
        self.verdict: Optional[str] = None
        self.failure_type: Optional[str] = None
        self.failure_reason: Optional[str] = None
        self.explanation: Optional[str] = None

        self._current_step_start: Optional[float] = None
        self._step_counter: int = 0
        self._logged_msgs: List[Any] = []
        self._pricing = get_model_pricing(provider, model)

    def start_run(self, alert_id: str, alert_info: Dict[str, Any]):
        """Initialize a new analysis run"""
        self.run_id = str(uuid.uuid4())[:8]
        self.alert_id = alert_id
        self.alert_info = alert_info
        self.steps = []
        self.start_time = time.time()
        self.end_time = None

        self.total_tokens = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.cached_tokens = 0
        self.llm_calls = 0
        self.tool_calls = 0
        self.errors = []
        self._step_counter = 0
        self._logged_msgs = []

    def log_llm_call(self, messages: Any, response: Any, step_type: str = "reasoning"):
        """Log an LLM call"""
        if not self.enabled:
            return

        self._step_counter += 1
        self.llm_calls += 1
        step_start = self._current_step_start or time.time()

        content = ""
        tool_calls = []
        usage = {}

        if hasattr(response, 'content'):
            content = response.content or ""

        if hasattr(response, 'tool_calls') and response.tool_calls:
            for tc in response.tool_calls:
                tool_calls.append({
                    "id": tc.get("id", ""),
                    "name": tc.get("name", "unknown"),
                    "arguments": tc.get("args", {})
                })

        cached = 0
        if hasattr(response, 'response_metadata'):
            meta = response.response_metadata
            if 'token_usage' in meta:
                usage = meta['token_usage']
                self.prompt_tokens += usage.get('prompt_tokens', 0)
                self.completion_tokens += usage.get('completion_tokens', 0)
                self.total_tokens += usage.get('total_tokens', 0)
                cached = usage.get('prompt_cache_hit_tokens', 0)
                if not cached and 'prompt_tokens_details' in usage:
                    details = usage.get('prompt_tokens_details', {}) or {}
                    cached = details.get('cached_tokens', 0)
                self.cached_tokens += cached
            elif getattr(response, 'usage_metadata', None):
                # LangChain's provider-independent usage (Anthropic, Gemini)
                um = response.usage_metadata
                cached = (um.get('input_token_details') or {}).get('cache_read') or 0
                usage = {
                    'prompt_tokens': um.get('input_tokens', 0),
                    'completion_tokens': um.get('output_tokens', 0),
                    'total_tokens': um.get('total_tokens', 0),
                    'prompt_tokens_details': {'cached_tokens': cached},
                }
                self.prompt_tokens += usage['prompt_tokens']
                self.completion_tokens += usage['completion_tokens']
                self.total_tokens += usage['total_tokens']
                self.cached_tokens += cached
            elif 'usage' in meta:
                usage = meta['usage']
                self.prompt_tokens += usage.get('prompt_tokens', 0)
                self.completion_tokens += usage.get('completion_tokens', 0)
                self.total_tokens += usage.get('total_tokens', 0)
                cached = usage.get('prompt_cache_hit_tokens', usage.get('cached_tokens', 0))
                self.cached_tokens += cached

        offset = 0
        if self.full_content:
            keys = [_msg_key(m) for m in messages]
            prev = self._logged_msgs
            if prev and len(keys) >= len(prev) and keys[:len(prev)] == prev:
                offset = len(prev)
            self._logged_msgs = keys

        formatted_messages = []
        for msg in messages[offset:]:
            if hasattr(msg, 'content'):
                entry = {
                    "role": msg.__class__.__name__.replace("Message", "").lower(),
                    "content": msg.content if self.full_content else (
                        msg.content[:2000] + "..." if len(str(msg.content)) > 2000 else msg.content)
                }
                if self.full_content and getattr(msg, "tool_calls", None):
                    entry["tool_calls"] = [
                        {"id": tc.get("id", ""), "name": tc.get("name", ""), "arguments": tc.get("args", {})}
                        for tc in msg.tool_calls
                    ]
                if self.full_content and getattr(msg, "tool_call_id", None):
                    entry["tool_call_id"] = msg.tool_call_id
                formatted_messages.append(entry)

        step = {
            "step": self._step_counter,
            "type": "llm_call",
            "subtype": step_type,
            "timestamp": datetime.now().isoformat(),
            "duration_ms": int((time.time() - step_start) * 1000),
            "input": {"messages": formatted_messages, "message_count": len(messages),
                      "message_offset": offset},
            "output": {"content": content, "tool_calls": tool_calls, "has_tool_calls": len(tool_calls) > 0},
            "metrics": {"tokens": usage}
        }
        reasoning = (getattr(response, "additional_kwargs", None) or {}).get("reasoning_content")
        if reasoning:
            step["output"]["reasoning_content"] = reasoning
        finish_reason = (getattr(response, "response_metadata", None) or {}).get("finish_reason")
        if finish_reason:
            step["output"]["finish_reason"] = finish_reason

        self.steps.append(step)
        self._current_step_start = None

    def log_tool_execution(self, tool_name: str, tool_input: Dict[str, Any], tool_output: str, duration_ms: Optional[int] = None):
        """Log a tool execution"""
        if not self.enabled:
            return

        self._step_counter += 1
        self.tool_calls += 1

        max_output_len = 5000
        truncated = not self.full_content and len(tool_output) > max_output_len
        output_display = tool_output[:max_output_len] + "..." if truncated else tool_output

        step = {
            "step": self._step_counter,
            "type": "tool_call",
            "timestamp": datetime.now().isoformat(),
            "duration_ms": duration_ms or 0,
            "tool": {
                "name": tool_name,
                "input": tool_input,
                "output": output_display,
                "output_truncated": truncated,
                "output_length": len(tool_output)
            }
        }
        self.steps.append(step)

    def log_error(self, error: str, error_type: str = "general"):
        """Log an error"""
        if not self.enabled:
            return

        self.errors.append(error)
        self._step_counter += 1

        step = {
            "step": self._step_counter,
            "type": "error",
            "timestamp": datetime.now().isoformat(),
            "error": {"type": error_type, "message": error}
        }
        self.steps.append(step)

    def start_step(self):
        """Mark the start of a new step"""
        self._current_step_start = time.time()

    def end_run(
        self,
        verdict: str,
        success: bool = True,
        failure_type: Optional[str] = None,
        failure_reason: Optional[str] = None,
        explanation: Optional[str] = None
    ):
        """Finalize the run with verdict and failure information"""
        self.end_time = time.time()
        self.verdict = verdict
        self.failure_type = failure_type
        self.failure_reason = failure_reason
        self.explanation = explanation

    def calculate_cost(self) -> Dict[str, Any]:
        """Calculate cost based on token usage"""
        non_cached_input = max(0, self.prompt_tokens - self.cached_tokens)
        input_cost = (non_cached_input / 1_000_000) * self._pricing["input"]
        cached_cost = (self.cached_tokens / 1_000_000) * self._pricing["cached_input"]
        output_cost = (self.completion_tokens / 1_000_000) * self._pricing["output"]
        total_cost = input_cost + cached_cost + output_cost

        return {
            "input_cost_usd": round(input_cost, 6),
            "cached_cost_usd": round(cached_cost, 6),
            "output_cost_usd": round(output_cost, 6),
            "total_cost_usd": round(total_cost, 6),
            "pricing_per_1m_tokens": self._pricing
        }

    def save(self) -> Optional[str]:
        """Save trace to file"""
        if not self.enabled or not self.output_dir:
            return None

        self.output_dir.mkdir(parents=True, exist_ok=True)

        trace = {
            "trace_version": "1.1",
            "run_id": self.run_id,
            "alert_id": self.alert_id,
            "result": {
                "verdict": self.verdict,
                "failure_type": self.failure_type,
                "failure_reason": self.failure_reason,
                "explanation": self.explanation
            },
            "metadata": {
                "model": self.model,
                "provider": self.provider,
                "alert": self.alert_info,
                "start_time": datetime.fromtimestamp(self.start_time).isoformat() if self.start_time else None,
                "end_time": datetime.fromtimestamp(self.end_time).isoformat() if self.end_time else None,
                "duration_seconds": round(self.end_time - self.start_time, 2) if self.end_time and self.start_time else None
            },
            "metrics": {
                "llm_calls": self.llm_calls,
                "tool_calls": self.tool_calls,
                "total_steps": len(self.steps),
                "tokens": {
                    "prompt": self.prompt_tokens,
                    "cached": self.cached_tokens,
                    "completion": self.completion_tokens,
                    "total": self.total_tokens
                },
                "cost": self.calculate_cost(),
                "errors": len(self.errors)
            },
            "steps": self.steps,
            "errors": self.errors if self.errors else None
        }

        filename = f"{self.alert_id}_trace.json"
        filepath = self.output_dir / filename

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(trace, f, indent=2, ensure_ascii=False)

        return str(filepath)

    def get_summary(self) -> Dict[str, Any]:
        """Get trace summary"""
        cost_info = self.calculate_cost()
        return {
            "run_id": self.run_id,
            "verdict": self.verdict,
            "failure_type": self.failure_type,
            "failure_reason": self.failure_reason,
            "llm_calls": self.llm_calls,
            "tool_calls": self.tool_calls,
            "total_tokens": self.total_tokens,
            "cached_tokens": self.cached_tokens,
            "duration_seconds": round(self.end_time - self.start_time, 2) if self.end_time and self.start_time else None,
            "cost_usd": cost_info["total_cost_usd"],
            "errors": len(self.errors)
        }
