"""
SAST Tool Adapters

Provides adapter factory functions and registry for SAST tools.
"""
from typing import Dict, Type

from .base import (
    SASTAlert,
    GroundTruth,
    Intent,
    Mechanism,
    GenericRuleKB,
    SASTReportAdapter,
    RuleKnowledgeBase,
)
from .codeql_adapter import CodeQLAdapter, CodeQLKnowledgeBase
from .infer_adapter import InferAdapter, InferKnowledgeBase
from .cppcheck_adapter import CppcheckAdapter, CppcheckKnowledgeBase


# ============================================================================
# Adapter Registry
# ============================================================================

SAST_ADAPTERS: Dict[str, Type] = {
    "codeql": CodeQLAdapter,
    "infer": InferAdapter,
    "cppcheck": CppcheckAdapter,
}

RULE_KNOWLEDGE_BASES: Dict[str, Type] = {
    "codeql": CodeQLKnowledgeBase,
    "infer": InferKnowledgeBase,
    "cppcheck": CppcheckKnowledgeBase,
}


# ============================================================================
# Factory Functions
# ============================================================================

def get_sast_adapter(tool_name: str, **kwargs) -> SASTReportAdapter:
    """
    Get SAST report adapter for a tool.

    Args:
        tool_name: Name of the SAST tool (e.g., 'codeql')
        **kwargs: Additional arguments passed to the adapter constructor

    Returns:
        SASTReportAdapter instance

    Raises:
        ValueError: If tool_name is not registered
    """
    if tool_name not in SAST_ADAPTERS:
        available = ", ".join(SAST_ADAPTERS.keys())
        raise ValueError(f"Unknown SAST tool: {tool_name}. Available: {available}")

    adapter_class = SAST_ADAPTERS[tool_name]
    return adapter_class(**kwargs)


def get_rule_kb(tool_name: str, **kwargs) -> RuleKnowledgeBase:
    """
    Get rule knowledge base for a tool.

    Args:
        tool_name: Name of the SAST tool (e.g., 'codeql')
        **kwargs: Additional arguments passed to the knowledge base constructor

    Returns:
        RuleKnowledgeBase instance

    Raises:
        ValueError: If tool_name is not registered
    """
    if tool_name not in RULE_KNOWLEDGE_BASES:
        available = ", ".join(RULE_KNOWLEDGE_BASES.keys())
        raise ValueError(f"Unknown SAST tool: {tool_name}. Available: {available}")

    kb_class = RULE_KNOWLEDGE_BASES[tool_name]
    return kb_class(**kwargs)


def register_sast_adapter(tool_name: str, adapter_class: Type):
    """
    Register a new SAST adapter.

    Args:
        tool_name: Name of the SAST tool
        adapter_class: Adapter class implementing SASTReportAdapter protocol
    """
    SAST_ADAPTERS[tool_name] = adapter_class


def register_rule_kb(tool_name: str, kb_class: Type):
    """
    Register a new rule knowledge base.

    Args:
        tool_name: Name of the SAST tool
        kb_class: Knowledge base class implementing RuleKnowledgeBase protocol
    """
    RULE_KNOWLEDGE_BASES[tool_name] = kb_class


def list_available_tools() -> Dict[str, Dict[str, bool]]:
    """
    List available SAST tools and their features.

    Returns:
        Dict mapping tool names to feature availability
    """
    tools = set(SAST_ADAPTERS.keys()) | set(RULE_KNOWLEDGE_BASES.keys())
    return {
        tool: {
            'has_adapter': tool in SAST_ADAPTERS,
            'has_knowledge_base': tool in RULE_KNOWLEDGE_BASES,
        }
        for tool in tools
    }


# ============================================================================
# Exports
# ============================================================================

__all__ = [
    # Data classes
    'SASTAlert',
    'GroundTruth',
    'Intent',
    'Mechanism',
    # Protocols
    'SASTReportAdapter',
    'RuleKnowledgeBase',
    # Base implementations
    'GenericRuleKB',
    # Tool implementations
    'CodeQLAdapter',
    'CodeQLKnowledgeBase',
    'InferAdapter',
    'InferKnowledgeBase',
    'CppcheckAdapter',
    'CppcheckKnowledgeBase',
    # Factory functions
    'get_sast_adapter',
    'get_rule_kb',
    'register_sast_adapter',
    'register_rule_kb',
    'list_available_tools',
]
