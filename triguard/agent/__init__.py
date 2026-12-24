"""
TriGuard Agent Module
"""
from triguard.agent.tools import (
    # Code analysis tools
    extract_observation,
    get_security_patterns,
    analyze_dataflow,
    get_call_graph,
    read_file,
    # Search tools
    search_codebase,
    inspect_rule,
    # Config tools
    get_project_config,
    get_safe_api_list,
    # FP detection tools
    resolve_target,
    analyze_return_value,
    evaluate_condition,
    check_path_reachability,
    # Tool management
    get_all_tools,
    set_tool_context,
    get_tool_context,
    ToolContext,
)
from triguard.agent.state import (
    AlertContext,
    ConsistencyResult,
    FinalVerdict,
)
from triguard.agent.executor import (
    TriGuardAgent,
    AgentState,
    create_agent,
    analyze_alert,
)
from triguard.agent.integration import (
    TriGuard,
    ValidationResult,
)

__all__ = [
    # Main classes
    'TriGuard',
    'TriGuardAgent',
    'ValidationResult',

    # State types
    'AgentState',
    'AlertContext',
    'ConsistencyResult',
    'FinalVerdict',

    # Code analysis tools
    'extract_observation',
    'get_security_patterns',
    'analyze_dataflow',
    'get_call_graph',
    'read_file',

    # Search tools
    'search_codebase',
    'inspect_rule',

    # Config tools
    'get_project_config',
    'get_safe_api_list',

    # FP detection tools
    'resolve_target',
    'analyze_return_value',
    'evaluate_condition',
    'check_path_reachability',

    # Tool management
    'get_all_tools',
    'set_tool_context',
    'get_tool_context',
    'ToolContext',

    # Factory functions
    'create_agent',
    'analyze_alert',
]
