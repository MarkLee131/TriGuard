"""
OpenAI chat client with tool calling and per-warning usage accounting.
API key from the repo-root .api_key.env (same as the other baselines).
"""

import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from openai import OpenAI

from buglens.llm import get_api_key

logger = logging.getLogger(__name__)

_RETRY_TIMEOUT = [10, 30, 60]


class LLMError(RuntimeError):
    pass


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    calls: int = 0


class LLMClient:
    def __init__(self, model: str = "gpt-5.4-mini", api_key: Optional[str] = None, base_url: Optional[str] = None):
        self.model = model
        api_key = api_key or get_api_key()
        if not api_key:
            raise ValueError("OPENAI_API_KEY not found in .api_key.env")
        self.client = OpenAI(api_key=api_key, base_url=base_url)

    def chat(self, messages: List[Dict[str, Any]], usage: Usage, tools: Optional[list] = None):
        """Returns the assistant message object; raises LLMError after retries."""
        last_err = None
        kwargs: Dict[str, Any] = {"model": self.model, "messages": messages}
        if tools:
            kwargs["tools"] = tools
        for attempt in range(len(_RETRY_TIMEOUT) + 1):
            try:
                resp = self.client.chat.completions.create(**kwargs)
                usage.calls += 1
                if resp.usage:
                    usage.prompt_tokens += resp.usage.prompt_tokens
                    usage.completion_tokens += resp.usage.completion_tokens
                return resp.choices[0].message
            except Exception as e:
                last_err = str(e)
                if "context_length_exceeded" in last_err or attempt == len(_RETRY_TIMEOUT):
                    break
                logger.warning(f"API error (attempt {attempt + 1}): {e}")
                time.sleep(_RETRY_TIMEOUT[attempt])
        raise LLMError(last_err)

    def ask(self, system: str, user: str, usage: Usage) -> str:
        msg = self.chat([{"role": "system", "content": system}, {"role": "user", "content": user}], usage)
        return msg.content or ""
