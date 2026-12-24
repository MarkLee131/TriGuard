"""
LLM client for BugLens (replaces prompts/call_api.py:_do_request).

Uses the OpenAI chat API with the full message history, as BugLens does for its
OpenAI models. API keys come from the repo-root .api_key.env (same as the other
baselines).
"""

import logging
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from dotenv import dotenv_values
from openai import OpenAI

logger = logging.getLogger(__name__)

_RETRY_TIMEOUT = [10, 30, 60]


def get_api_key(env_file: Optional[str] = None) -> Optional[str]:
    env_path = Path(env_file) if env_file else Path(__file__).resolve().parents[3] / ".api_key.env"
    if not env_path.exists():
        logger.warning(f"API key file not found: {env_path}")
        return None
    return dotenv_values(env_path).get("OPENAI_API_KEY")


class LLMClient:
    def __init__(self, model: str = "gpt-5.4-mini", api_key: Optional[str] = None, base_url: Optional[str] = None):
        self.model = model
        api_key = api_key or get_api_key()
        if not api_key:
            raise ValueError("OPENAI_API_KEY not found in .api_key.env")
        self.client = OpenAI(api_key=api_key, base_url=base_url)

    def chat(self, messages: List[Dict[str, str]]) -> Tuple[Optional[str], int, int]:
        """Returns (text or None on failure, prompt_tokens, completion_tokens)."""
        last_err = None
        for attempt in range(len(_RETRY_TIMEOUT) + 1):
            try:
                resp = self.client.chat.completions.create(model=self.model, messages=messages)  # type: ignore[arg-type]
                usage = resp.usage
                return (resp.choices[0].message.content or "",
                        usage.prompt_tokens if usage else 0,
                        usage.completion_tokens if usage else 0)
            except Exception as e:
                last_err = str(e)
                if "context_length_exceeded" in last_err or attempt == len(_RETRY_TIMEOUT):
                    break
                logger.warning(f"API error (attempt {attempt + 1}): {e}")
                time.sleep(_RETRY_TIMEOUT[attempt])
        logger.error(f"API failed: {last_err}")
        return None, 0, 0
