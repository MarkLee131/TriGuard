"""
LLM API wrapper for LLM4SA.

Supports OpenAI API and compatible endpoints.
Uses .api_key.env file for API key configuration (same as TriGuard).
"""

import os
import time
import logging
from pathlib import Path
from typing import List, Dict, Tuple, Optional

from dotenv import dotenv_values
from openai import OpenAI

logger = logging.getLogger(__name__)


# ============================================================================
# API Key Loading (compatible with TriGuard)
# ============================================================================

def load_api_keys(env_file: Optional[str] = None) -> Dict[str, str]:
    """
    Load API keys from .api_key.env file using python-dotenv.

    Default path: TriGuard project root/.api_key.env
    """
    if env_file is None:
        # Default: TriGuard project root (LLM4SA/llm4sa/llm.py -> TriGuard)
        env_path = Path(__file__).resolve().parents[2] / ".api_key.env"
    else:
        env_path = Path(env_file)

    if env_path.exists():
        logger.debug(f"Loading API keys from {env_path}")
        return dict(dotenv_values(env_path))

    logger.warning(f"API key file not found: {env_path}")
    return {}


def get_api_key(provider: str = "openai", env_file: Optional[str] = None) -> Optional[str]:
    """
    Get API key for specified provider.

    Args:
        provider: Provider name (openai, anthropic, deepseek, dashscope)
        env_file: Optional path to .env file

    Returns:
        API key string or None if not found
    """
    keys = load_api_keys(env_file)
    key_mapping = {
        'openai': 'OPENAI_API_KEY',
        'anthropic': 'ANTHROPIC_API_KEY',
        'deepseek': 'DEEPSEEK_API_KEY',
        'dashscope': 'DASHSCOPE_API_KEY',
    }
    key_name = key_mapping.get(provider.lower())
    return keys.get(key_name) if key_name else None


class LLMClient:
    """LLM client for vulnerability analysis."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: str = "gpt-4o",
        env_file: Optional[str] = None,
    ):
        """
        Initialize LLM client.

        Args:
            api_key: OpenAI API key (loads from .api_key.env if not provided)
            base_url: API base URL (defaults to OPENAI_BASE_URL env var or OpenAI default)
            model: Model to use
            env_file: Optional path to .api_key.env file
        """
        # Load API key from .api_key.env only (no fallback to environment variable)
        if api_key is None:
            api_key = get_api_key("openai", env_file)

        self.api_key = api_key
        self.base_url = base_url or os.environ.get("OPENAI_BASE_URL")
        self.model = model

        if not self.api_key:
            env_path = Path(__file__).resolve().parents[2] / ".api_key.env"
            raise ValueError(
                f"API key not found in {env_path}\n"
                "Please set OPENAI_API_KEY in .api_key.env file"
            )

        self.client = OpenAI(
            api_key=self.api_key,
            base_url=self.base_url,
        )

    def query(
        self,
        messages: List[Dict[str, str]],
        n_choices: int = 1,
        temperature: float = 0.7,
        max_tokens: int = 2048,
        max_retries: int = 3,
    ) -> Tuple[List[str], int]:
        """
        Query the LLM.

        Args:
            messages: List of message dicts with 'role' and 'content'
            n_choices: Number of response choices to generate
            temperature: Sampling temperature
            max_tokens: Maximum tokens in response
            max_retries: Number of retries on failure

        Returns:
            Tuple of (list of response strings, total tokens used)
        """
        # Newer models (gpt-5-*, o1-*, o3-*) use max_completion_tokens and don't support temperature
        use_new_api = self.model.startswith("gpt-5") or self.model.startswith("o1") or self.model.startswith("o3")

        for attempt in range(max_retries):
            try:
                if use_new_api:
                    # gpt-5-mini only supports temperature=1 (default), so we don't pass it
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=messages,
                        n=n_choices,
                        max_completion_tokens=max_tokens,
                    )
                else:
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=messages,
                        n=n_choices,
                        temperature=temperature,
                        max_tokens=max_tokens,
                    )

                responses = [choice.message.content for choice in response.choices]
                total_tokens = response.usage.total_tokens if response.usage else 0

                return responses, total_tokens

            except Exception as e:
                wait_time = (attempt + 1) * 5
                logger.warning(f"API error (attempt {attempt + 1}): {e}. Retrying in {wait_time}s...")
                if attempt < max_retries - 1:
                    time.sleep(wait_time)
                else:
                    raise

        return [], 0
