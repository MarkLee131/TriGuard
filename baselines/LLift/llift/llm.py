"""
LLM API wrapper for LLift.

Supports OpenAI API and compatible endpoints.
Uses .api_key.env file for API key configuration (same as TriGuard).
"""

import os
import logging
from pathlib import Path
from typing import Dict, Optional

from dotenv import dotenv_values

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
        # Default: TriGuard project root (baselines/LLift -> TriGuard root)
        env_path = Path(__file__).resolve().parents[3] / ".api_key.env"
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
