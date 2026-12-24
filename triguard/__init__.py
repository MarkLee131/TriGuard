"""
TriGuard - Agent-based SAST Alert Validator

A tool for automatically validating static analysis alerts
using LLM-powered agents and the Semantic Consistency Triangle framework.

"""

from triguard.agent.integration import TriGuard, ValidationResult
from triguard.agent.state import AlertContext
from triguard.agent.executor import TriGuardAgent
from triguard.config import (
    TriGuardConfig,
    load_config,
    init_config,
    get_config,
    set_config
)

__version__ = "0.2.0"

__all__ = [
    "TriGuard",
    "TriGuardAgent",
    "AlertContext",
    "ValidationResult",
    "TriGuardConfig",
    "load_config",
    "init_config",
    "get_config",
    "set_config",
]
