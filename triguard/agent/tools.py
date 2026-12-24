"""
TriGuard Agent Tools
"""

import re
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass, field

from langchain_core.tools import tool

from triguard.input import (
    SliceDirection,
    SecurityPattern,
    JavaASTSlicer,
    make_slicer as _make_slicer,
    detect_language as _detect_language,
    code_fence as _code_fence,
    glob_for_language as _glob_for,
)
from triguard.config import get_config
from triguard.analysis.fp_detection import (
    FPDetector, MethodResolver,
    ConstantPropagator, ExpressionEvaluator,
)


# ============================================================================
# Tool Context
# ============================================================================

@dataclass
class ToolContext:
    """Shared context for all tools"""
    project_root: str = ""
    codeql_packages_dir: Optional[str] = None
    blacklist_config: Dict[str, List[str]] = field(default_factory=dict)
    whitelist_config: Dict[str, List[str]] = field(default_factory=dict)
    # Target language for the analysed project. Tools that pick a slicer
    # or render a code fence use this. None → auto-detect from file extension.
    language: Optional[str] = None
    _file_cache: Dict[str, str] = field(default_factory=dict)

    def resolve_path(self, file_path: str) -> Path:
        """Resolve file path"""
        path = Path(file_path)
        if path.is_absolute():
            return path
        return Path(self.project_root) / file_path

    def read_file(self, file_path: str) -> Optional[str]:
        """Read file content with caching"""
        # Check if path is already absolute or already includes project_root
        path = Path(file_path)
        if path.is_absolute():
            resolved = str(path)
        elif self.project_root and file_path.startswith(self.project_root):
            # Already includes project root, don't double-resolve
            resolved = file_path
        else:
            resolved = str(self.resolve_path(file_path))

        if resolved in self._file_cache:
            return self._file_cache[resolved]
        try:
            path = Path(resolved)
            if path.exists():
                content = path.read_text(encoding='utf-8')
                self._file_cache[resolved] = content
                return content
        except Exception:
            pass
        return None


# Global context
_tool_context = ToolContext()


def set_tool_context(
    project_root: str,
    codeql_packages_dir: Optional[str] = None,
    blacklist_config: Optional[Dict] = None,
    whitelist_config: Optional[Dict] = None,
    language: Optional[str] = None,
):
    """Set tool context"""
    global _tool_context

    # Use config defaults if not specified
    config = get_config()
    if codeql_packages_dir is None:
        codeql_packages_dir = config.rules.codeql_packages_dir
    if blacklist_config is None:
        blacklist_config = config.security.blacklist
    if whitelist_config is None:
        whitelist_config = config.security.whitelist
    if language is None:
        language = getattr(getattr(config, "code_extraction", None), "language", None)

    _tool_context = ToolContext(
        project_root=project_root,
        codeql_packages_dir=codeql_packages_dir,
        blacklist_config=blacklist_config,
        whitelist_config=whitelist_config,
        language=language,
    )


def get_tool_context() -> ToolContext:
    """Get tool context"""
    return _tool_context


# ============================================================================
# Tool Definitions using @tool decorator
# ============================================================================

@tool
def extract_observation(
    file_path: str,
    line_number: int,
    context_lines: int = 30,
    include_slice: bool = True
) -> str:
    """Retrieve code context around a specific location.

    Use this to understand code logic around an alert location.
    Returns source code with line numbers and optional dataflow analysis.

    Args:
        file_path: Source file path (absolute or relative to project root)
        line_number: Target line number (1-indexed)
        context_lines: Number of context lines to include
        include_slice: Whether to include dataflow slice
    """
    ctx = get_tool_context()
    resolved_path = ctx.resolve_path(file_path)
    content = ctx.read_file(str(resolved_path))

    if not content:
        return f"Error: Cannot read file {file_path}"

    lines = content.split('\n')
    total_lines = len(lines)

    if line_number < 1 or line_number > total_lines:
        return f"Error: Line {line_number} out of range (1-{total_lines})"

    start = max(0, line_number - context_lines - 1)
    end = min(total_lines, line_number + context_lines)

    lang = _detect_language(file_path, ctx.language)
    result = [f"## Code Context: {file_path}:{line_number}\n"]
    result.append(f"```{_code_fence(lang)}")
    for i in range(start, end):
        marker = ">>>" if i == line_number - 1 else "   "
        result.append(f"{marker} {i+1:4d} | {lines[i]}")
    result.append("```\n")

    # Dataflow slice
    if include_slice:
        try:
            slicer = _make_slicer(lang, max_depth=15)
            if slicer is None:
                result.append("### Dataflow Analysis: AST slicer unavailable for this language.")
            else:
                slice_result = slicer.slice(content, line_number, direction=SliceDirection.BOTH)
                if slice_result.backward_slice or slice_result.forward_slice:
                    result.append("### Dataflow Analysis:")
                    result.append(slice_result.to_prompt_context())
                if slice_result.security_patterns:
                    result.append("\n### Security Patterns:")
                    for p in slice_result.security_patterns:
                        result.append(f"- [{p.pattern_type}] Line {p.line_number}: {p.description}")
        except Exception as e:
            result.append(f"### Dataflow Analysis: Error - {e}")

    return '\n'.join(result)


@tool
def get_security_patterns(
    file_path: str,
    line_number: int,
    search_range: int = 50
) -> str:
    """Detect security patterns like sanitizers, validators, and prepared statements.

    Use this to check if protection mechanisms exist near an alert location.

    Args:
        file_path: Source file path
        line_number: Target line number
        search_range: Lines to search around target
    """
    ctx = get_tool_context()
    content = ctx.read_file(file_path)

    if not content:
        return f"Error: Cannot read file {file_path}"

    lines = content.split('\n')
    lang = _detect_language(file_path, ctx.language)
    slicer = _make_slicer(lang)

    if slicer is not None:
        patterns = slicer._detect_security_patterns(lines, line_number)
    else:
        patterns = _heuristic_detect_patterns(lines, line_number, search_range)

    if not patterns:
        return f"No security patterns detected near line {line_number}"

    output = [f"## Security Patterns: {file_path}:{line_number}\n"]
    by_type: Dict[str, List] = {}
    for p in patterns:
        by_type.setdefault(p.pattern_type, []).append(p)

    for ptype, plist in by_type.items():
        output.append(f"### {ptype.upper()}")
        for p in plist:
            output.append(f"- Line {p.line_number}: {p.description}")
            output.append(f"  `{p.code}`")

    return '\n'.join(output)


@tool
def analyze_dataflow(
    file_path: str,
    line_number: int,
    direction: str = "both",
    max_depth: int = 15
) -> str:
    """Perform dataflow analysis to trace variable sources and sinks.

    Use this to understand how data flows through code and verify taint propagation.

    Args:
        file_path: Source file path
        line_number: Starting line for analysis
        direction: Analysis direction: 'backward', 'forward', or 'both'
        max_depth: Maximum tracking depth
    """
    ctx = get_tool_context()
    content = ctx.read_file(file_path)

    if not content:
        return f"Error: Cannot read file {file_path}"

    lang = _detect_language(file_path, ctx.language)
    slicer = _make_slicer(lang, max_depth=max_depth)
    if slicer is None:
        return f"Error: AST slicer unavailable for language '{lang}'"

    dir_map = {
        'backward': SliceDirection.BACKWARD,
        'forward': SliceDirection.FORWARD,
        'both': SliceDirection.BOTH
    }

    try:
        result = slicer.slice(content, line_number, direction=dir_map.get(direction, SliceDirection.BOTH))

        output = [f"## Dataflow: {file_path}:{line_number}\n"]
        output.append(f"Direction: {direction}, Max Depth: {max_depth}\n")

        if result.tainted_variables:
            output.append(f"Tracked Variables: {', '.join(result.tainted_variables)}\n")

        output.append(result.to_prompt_context())

        if result.security_patterns:
            has_protection = any(
                p.pattern_type in ('sanitizer', 'prepared_statement', 'orm', 'validator')
                for p in result.security_patterns
            )
            if has_protection:
                output.append("\n**Security:** Protection mechanisms detected in dataflow path.")

        return '\n'.join(output)

    except Exception as e:
        return f"Error during dataflow analysis: {e}"


def _safe_glob(root: Path, pattern: str):
    """Path.glob tolerant of malformed '**' patterns.

    Python >=3.10 raises ValueError("Invalid pattern: '**' can only be an entire
    path component") when an agent-supplied glob attaches '**' to text (e.g.
    '**Foo.java'). Sanitize such components to '*' instead of crashing the run.
    """
    try:
        return list(root.glob(pattern))
    except ValueError:
        safe = "/".join(
            c.replace("**", "*") if (c != "**" and "**" in c) else c
            for c in pattern.split("/")
        )
        try:
            return list(root.glob(safe))
        except ValueError:
            return list(root.rglob("*"))


@tool
def search_codebase(
    query: str,
    file_pattern: Optional[str] = None,
    max_results: int = 20,
    search_type: str = "content"
) -> str:
    """Search the codebase for code patterns, file names, or symbols.

    Use this to find specific functions, variables, or code patterns.

    Args:
        query: Search query (supports regex)
        file_pattern: File glob pattern (defaults to current language's extension)
        max_results: Maximum results to return
        search_type: Search type: 'content', 'filename', or 'symbol'
    """
    ctx = get_tool_context()
    project_root = Path(ctx.project_root)

    if file_pattern is None:
        file_pattern = _glob_for(ctx.language or "java")

    if not project_root.exists():
        return f"Error: Project root not found: {ctx.project_root}"

    try:
        pattern = re.compile(query, re.IGNORECASE)
    except re.error as e:
        return f"Error: Invalid regex: {e}"

    results = []

    if search_type == "filename":
        for path in _safe_glob(project_root, file_pattern):
            if pattern.search(path.name):
                results.append({'file': str(path.relative_to(project_root))})
                if len(results) >= max_results:
                    break

    elif search_type == "content":
        for path in _safe_glob(project_root, file_pattern):
            if path.is_file():
                try:
                    content = path.read_text(encoding='utf-8')
                    for i, line in enumerate(content.split('\n')):
                        if pattern.search(line):
                            results.append({
                                'file': str(path.relative_to(project_root)),
                                'line': i + 1,
                                'content': line.strip()[:200]
                            })
                            if len(results) >= max_results:
                                break
                except Exception:
                    continue
            if len(results) >= max_results:
                break

    elif search_type == "symbol":
        symbol_patterns = [
            rf'(class|interface|enum)\s+{query}',
            rf'(public|private|protected)?\s*(static)?\s*[\w<>\[\]]+\s+{query}\s*\(',
        ]
        for path in _safe_glob(project_root, file_pattern):
            if path.is_file():
                try:
                    content = path.read_text(encoding='utf-8')
                    for i, line in enumerate(content.split('\n')):
                        for sym_pat in symbol_patterns:
                            if re.search(sym_pat, line, re.IGNORECASE):
                                results.append({
                                    'file': str(path.relative_to(project_root)),
                                    'line': i + 1,
                                    'content': line.strip()[:200]
                                })
                                break
                        if len(results) >= max_results:
                            break
                except Exception:
                    continue
            if len(results) >= max_results:
                break

    if not results:
        return f"No results for: {query}"

    output = [f"## Search: '{query}' ({len(results)} matches)\n"]
    for r in results:
        if 'line' in r:
            output.append(f"- **{r['file']}:{r['line']}**")
            output.append(f"  `{r['content']}`")
        else:
            output.append(f"- **{r['file']}**")

    return '\n'.join(output)


@tool
def get_project_config(config_type: str = "all") -> str:
    """Get project configuration files (build, security, framework).

    Use this to understand frameworks, dependencies, and security settings.

    Args:
        config_type: Config type: 'build', 'security', 'framework', or 'all'
    """
    ctx = get_tool_context()
    project_root = Path(ctx.project_root)

    if not project_root.exists():
        return f"Error: Project root not found: {ctx.project_root}"

    CONFIG_PATTERNS = {
        'build': ['pom.xml', 'build.gradle', 'build.gradle.kts', 'package.json'],
        'security': ['**/security*.xml', '**/security*.yml',
                     '**/application*.yml', '**/web.xml'],
        'framework': ['**/spring*.xml', '**/applicationContext*.xml',
                      '**/hibernate*.xml', '**/mybatis*.xml']
    }

    types_to_search = ['build', 'security', 'framework'] if config_type == "all" else [config_type]
    result = ["## Project Configuration\n"]

    for cfg_type in types_to_search:
        if cfg_type not in CONFIG_PATTERNS:
            continue

        result.append(f"### {cfg_type.title()}\n")
        found = False

        for pattern in CONFIG_PATTERNS[cfg_type]:
            for match in list(project_root.glob(pattern))[:3]:
                found = True
                rel_path = match.relative_to(project_root)
                result.append(f"**{rel_path}**")
                try:
                    content = match.read_text(encoding='utf-8')
                    if len(content) > 1500:
                        content = content[:1500] + "\n... (truncated)"
                    result.append(f"```\n{content}\n```\n")
                except Exception as e:
                    result.append(f"Error: {e}\n")

        if not found:
            result.append("No files found.\n")

    return '\n'.join(result)


@tool
def get_safe_api_list(list_type: str = "both", category: str = "all") -> str:
    """Get security blacklist/whitelist for dangerous APIs and safe patterns.

    Use this to check if specific APIs are considered dangerous or safe.

    Args:
        list_type: 'blacklist', 'whitelist', or 'both'
        category: 'source', 'sink', 'sanitizer', or 'all'
    """
    ctx = get_tool_context()
    blacklist = ctx.blacklist_config
    whitelist = ctx.whitelist_config

    output = ["## Security Lists\n"]

    if list_type in ("blacklist", "both"):
        output.append("### Blacklist (Dangerous)\n")
        for cat, items in blacklist.items():
            if category == "all" or category == cat:
                output.append(f"**{cat}:** {', '.join(f'`{i}`' for i in items)}")

    if list_type in ("whitelist", "both"):
        output.append("\n### Whitelist (Safe)\n")
        for cat, items in whitelist.items():
            if category == "all" or category == cat:
                output.append(f"**{cat}:** {', '.join(f'`{i}`' for i in items)}")

    return '\n'.join(output)


@tool
def get_call_graph(
    file_path: str,
    method_name: Optional[str] = None,
    line_number: Optional[int] = None,
    depth: int = 3
) -> str:
    """Get method call relationships in a file.

    Use this to understand code execution flow and method dependencies.

    Args:
        file_path: Source file path
        method_name: Optional method name to focus on
        line_number: Optional line number to analyze around
        depth: Call chain depth (not used)
    """
    ctx = get_tool_context()
    content = ctx.read_file(file_path)

    if not content:
        return f"Error: Cannot read file {file_path}"

    lang = _detect_language(file_path, ctx.language)
    slicer = _make_slicer(lang)
    if slicer is None:
        return f"Error: AST slicer unavailable for language '{lang}'"

    try:
        target_line = line_number or 1
        tree = slicer.parse_source(content)
        if not tree:
            return "Error: Failed to parse source"
        calls = slicer._extract_call_graph(tree, content, target_line)

        if not calls:
            return f"No calls found near line {target_line}"

        if method_name:
            calls = [c for c in calls if method_name in c.caller_method or method_name in c.callee_method]

        output = [f"## Call Graph: {file_path}\n"]

        by_caller: Dict[str, List] = {}
        for call in calls:
            by_caller.setdefault(call.caller_method, []).append(call)

        for caller, call_list in by_caller.items():
            output.append(f"### {caller}")
            for call in call_list:
                args = ', '.join(call.arguments[:3])
                if len(call.arguments) > 3:
                    args += ', ...'
                receiver = f"{call.receiver}." if call.receiver else ""
                output.append(f"- Line {call.line_number}: `{receiver}{call.callee_method}({args})`")

        return '\n'.join(output)

    except Exception as e:
        return f"Error: {e}"


@tool
def read_file(
    file_path: str,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None
) -> str:
    """Read file contents with optional line range.

    Use this to read source code or configuration files.

    Args:
        file_path: File path to read
        start_line: Optional start line number
        end_line: Optional end line number
    """
    ctx = get_tool_context()
    resolved = ctx.resolve_path(file_path)

    if not resolved.exists():
        return f"Error: File not found: {file_path}"

    try:
        content = resolved.read_text(encoding='utf-8')
        lines = content.split('\n')

        if start_line is not None or end_line is not None:
            start = (start_line or 1) - 1
            end = end_line or len(lines)
            lines = lines[start:end]
            header = f"## {file_path} (lines {start+1}-{end})\n"
        else:
            header = f"## {file_path}\n"
            start = 0

        output = [header, "```"]
        for i, line in enumerate(lines, start=start+1):
            output.append(f"{i:4d} | {line}")
        output.append("```")

        return '\n'.join(output)

    except Exception as e:
        return f"Error: {e}"


@tool
def inspect_rule(import_path: str, rule_id: Optional[str] = None) -> str:
    """Navigate to CodeQL query definitions.

    Use this to understand how a rule's detection mechanism is implemented.

    Args:
        import_path: CodeQL import path (e.g., 'java', 'DataFlow', 'semmle.code.java.dataflow.FlowSources')
        rule_id: Optional rule ID to find related query files
    """
    ctx = get_tool_context()
    packages_dir = Path(ctx.codeql_packages_dir) if ctx.codeql_packages_dir else Path.home() / ".codeql" / "packages"
    output = [f"## CodeQL: {import_path}\n"]

    if not packages_dir.exists():
        output.append(f"CodeQL packages not found at {packages_dir}")
        return '\n'.join(output)

    results = []

    # Parse semmle-style imports
    if import_path.startswith('semmle.'):
        parts = import_path.split('.')
        if len(parts) >= 4:
            lang = parts[2]
            module_name = parts[-1]
            for pattern in [
                f"codeql/{lang}-all/**/{module_name}.qll",
                f"codeql/{lang}-queries/**/{module_name}.qll"
            ]:
                for match in packages_dir.glob(pattern):
                    results.append({'type': 'Library', 'path': str(match)})
                    break
                if results:
                    break
    else:
        # Short module names
        module_name = import_path.split('::')[0] if '::' in import_path else import_path
        for pattern in [
            f"codeql/java-all/**/{module_name}.qll",
            f"codeql/java-queries/**/{module_name}.qll"
        ]:
            for match in list(packages_dir.glob(pattern))[:2]:
                results.append({'type': 'Module', 'path': str(match)})

    # Find rule-specific files by matching @id in file content
    if rule_id:
        # Search for @id tag in .ql files (e.g., @id java/sql-injection)
        for ql_file in packages_dir.glob("codeql/java-queries/**/*.ql"):
            try:
                content = ql_file.read_text(encoding='utf-8')
                # Match @id tag in metadata comments
                if f'@id {rule_id}' in content:
                    results.append({'type': 'Rule Query', 'path': str(ql_file)})
                    if len(results) >= 5:
                        break
            except Exception:
                continue

    if not results:
        output.append(f"Could not resolve: {import_path}")
        return '\n'.join(output)

    # Deduplicate by filename (keep first/newest version)
    seen_names = set()
    unique_results = []
    for r in results:
        name = Path(r['path']).name
        if name not in seen_names:
            seen_names.add(name)
            unique_results.append(r)
    results = unique_results

    # Sort results: Rule Query first, then Library, then Module
    type_priority = {'Rule Query': 0, 'Library': 1, 'Module': 2}
    results.sort(key=lambda x: type_priority.get(x['type'], 3))

    # If we found Rule Query, prioritize showing those over generic modules
    rule_queries = [r for r in results if r['type'] == 'Rule Query']
    if rule_queries:
        results = rule_queries[:2]  # Show up to 2 rule queries
    else:
        results = results[:3]  # Fallback to 3 most relevant

    for r in results:
        output.append(f"### {r['type']}")
        output.append(f"Path: `{r['path']}`")

        # Preview
        try:
            content = Path(r['path']).read_text(encoding='utf-8')
            lines = content.split('\n')
            # Skip license header
            start = 0
            if lines and lines[0].strip().startswith('/*'):
                for i, line in enumerate(lines):
                    if '*/' in line:
                        start = i + 1
                        break
            preview = '\n'.join(lines[start:start+20])
            output.append(f"```ql\n{preview}\n```\n")
        except Exception:
            pass

    return '\n'.join(output)


# ============================================================================
# FP Detection Tools - Inter-procedural and Path Feasibility Analysis
# ============================================================================

@tool
def resolve_target(
    method_call: str,
    caller_file: str
) -> str:
    """Resolve a method call to find its definition and implementation.

    Use this when you need to understand what a method does, especially to
    check if it returns a constant/safe value vs user-controlled input.

    Args:
        method_call: Method call expression (e.g., "scr.getTheValue()", "helper.sanitize(input)")
        caller_file: File containing the method call

    Example:
        If you see `param = scr.getTheValue("key")`, call this to find what getTheValue() returns.
    """
    ctx = get_tool_context()
    caller_path = ctx.resolve_path(caller_file)
    caller_content = ctx.read_file(str(caller_path))

    resolver = MethodResolver(ctx.project_root)
    method_def = resolver.resolve_method_call(
        method_call,
        str(caller_path),
        caller_content
    )

    if not method_def:
        return f"Could not resolve method: {method_call}\n\nPossible reasons:\n- Class file not found in project\n- Method doesn't exist\n- Unable to determine receiver type"

    lang = _detect_language(method_def.file_path, ctx.language)
    output = [
        f"## Method Definition: {method_def.class_name}.{method_def.method_name}",
        f"\n**File:** `{method_def.file_path}`",
        f"**Line:** {method_def.line_number}",
        f"\n**Method Body:**",
        f"```{_code_fence(lang)}\n{method_def.method_body}\n```",
    ]

    if method_def.parameters:
        output.append(f"\n**Parameters:** {', '.join(method_def.parameters)}")

    return '\n'.join(output)


@tool
def analyze_return_value(
    method_call: str,
    caller_file: str
) -> str:
    """Analyze what a method returns to determine if it's a safe source.

    This tool resolves the method AND analyzes its return statements to determine:
    - CONSTANT: Returns literal value (safe source - not user controlled)
    - PARAMETER: Returns method parameter (may be tainted)
    - FIELD: Returns class field (check field source)
    - EXTERNAL_CALL: Returns another method's result (needs further analysis)

    Use this to check if a method like `getTheValue()` or `getConfig()` returns
    a constant/safe value, which would make the alert a false positive.

    Args:
        method_call: Method call expression (e.g., "scr.getTheValue()")
        caller_file: File containing the method call
    """
    ctx = get_tool_context()
    caller_path = ctx.resolve_path(caller_file)
    caller_content = ctx.read_file(str(caller_path))

    detector = FPDetector(ctx.project_root)
    result = detector.analyze_method_call(
        method_call,
        str(caller_path),
        caller_content
    )

    if not result['found']:
        return f"Could not analyze method: {method_call}\nReason: {result.get('reason', 'Unknown')}"

    method_def = result['method_def']
    analysis = result['return_analysis']

    output = [
        f"## Return Value Analysis: {method_def.class_name}.{method_def.method_name}",
        f"\n**Return Type:** `{analysis.return_type.value}`",
        f"**Is Safe Source:** {'Yes ✓' if analysis.is_safe_source else 'No ✗'}",
        f"**Confidence:** {analysis.confidence:.0%}",
        f"\n**Reasoning:** {analysis.reasoning}",
    ]

    if analysis.constant_value:
        output.append(f"\n**Constant Value:** `{analysis.constant_value}`")

    if analysis.all_return_statements:
        output.append(f"\n**Return Statements:**")
        for stmt in analysis.all_return_statements:
            output.append(f"- `return {stmt};`")

    output.append(f"\n**Method Location:** `{method_def.file_path}:{method_def.line_number}`")

    # Add FP conclusion
    if analysis.is_safe_source:
        output.append(
            f"\n---\n**FP Indicator:** This method returns a constant/safe value. "
            f"If the taint source is this method call, the alert is likely a **FALSE POSITIVE**."
        )

    return '\n'.join(output)


@tool
def evaluate_condition(
    condition: str,
    file_path: str,
    condition_line: int
) -> str:
    """Evaluate a condition expression to check if it's always true/false.

    Use this to detect infeasible paths (dead code). If a condition is always
    true, the else branch is dead code. If always false, the then branch is dead code.

    This helps detect FPs where tainted data only flows through unreachable code paths.

    Args:
        condition: Condition expression (e.g., "(7 * 42) - num > 200")
        file_path: Source file path
        condition_line: Line number of the condition

    Example:
        If you see `if ((7 * 42) - num > 200)` and `int num = 86` is defined earlier,
        this tool can determine that the condition is always true (294-86=208 > 200).
    """
    ctx = get_tool_context()
    content = ctx.read_file(file_path)

    if not content:
        return f"Error: Cannot read file {file_path}"

    # Collect constants up to condition line
    propagator = ConstantPropagator()
    constants = propagator.analyze(content, up_to_line=condition_line)

    # Evaluate condition
    evaluator = ExpressionEvaluator(constants)
    result = evaluator.evaluate(condition)

    output = [
        f"## Condition Evaluation: `{condition}`",
        f"\n**File:** `{file_path}:{condition_line}`",
    ]

    if constants:
        output.append(f"\n**Known Constants:**")
        for var, const in constants.items():
            output.append(f"- `{var} = {const.value}` (line {const.line_number})")

    output.append(f"\n**Can Evaluate:** {'Yes' if result.can_evaluate else 'No'}")

    if result.evaluation_steps:
        output.append(f"\n**Evaluation Steps:**")
        for step in result.evaluation_steps:
            output.append(f"1. {step}")

    if result.can_evaluate:
        output.append(f"\n**Result:** `{result.result}`")
        output.append(f"**Is Constant:** {'Yes - value never changes' if result.is_constant else 'No'}")

        if result.is_constant and result.result is not None:
            if result.result:
                output.append(
                    f"\n---\n**FP Indicator:** Condition is **always TRUE**. "
                    f"The `else` branch is **dead code** and will never execute."
                )
            else:
                output.append(
                    f"\n---\n**FP Indicator:** Condition is **always FALSE**. "
                    f"The `then` branch is **dead code** and will never execute."
                )
    else:
        output.append(f"\n**Reason:** {result.reason}")

    return '\n'.join(output)


@tool
def check_path_reachability(
    file_path: str,
    sink_line: int,
    tainted_variables: str
) -> str:
    """Check if tainted variables can actually reach the sink through reachable code paths.

    This analyzes if-else branches between source and sink to find:
    - Conditions that are always true/false (constant conditions)
    - Which branch contains the tainted variable usage
    - Whether that branch is reachable

    If tainted data only flows through unreachable (dead code) branches,
    the alert is a FALSE POSITIVE.

    Args:
        file_path: Source file path
        sink_line: Line number of the sink (where vulnerability would occur)
        tainted_variables: Comma-separated list of tainted variable names

    Example:
        If `bar = param` is in an unreachable else branch, and `bar` is used in the SQL query,
        this tool will detect that the tainted path is infeasible.
    """
    ctx = get_tool_context()
    content = ctx.read_file(file_path)

    if not content:
        return f"Error: Cannot read file {file_path}"

    # Parse tainted variables
    tainted_list = [v.strip() for v in tainted_variables.split(',')]

    # Analyze path feasibility
    detector = FPDetector(ctx.project_root)
    result = detector.analyze_path_feasibility(content, tainted_list, sink_line)

    output = [
        f"## Path Reachability Analysis",
        f"\n**File:** `{file_path}`",
        f"**Sink Line:** {sink_line}",
        f"**Tainted Variables:** {', '.join(tainted_list)}",
    ]

    output.append(f"\n**Has Infeasible Path:** {'Yes ✓' if result['has_infeasible_path'] else 'No'}")

    if result['branch_analyses']:
        output.append(f"\n**Branch Analysis:**")
        for br in result['branch_analyses']:
            output.append(f"\n### Condition at line {br.condition_line}: `{br.condition_code}`")
            output.append(f"- Then branch reachable: {'Yes' if br.then_reachable else '**No (dead code)**'}")
            output.append(f"- Else branch reachable: {'Yes' if br.else_reachable else '**No (dead code)**'}")

            if br.tainted_vars_in_then:
                output.append(f"- Tainted vars in then: {br.tainted_vars_in_then}")
            if br.tainted_vars_in_else:
                output.append(f"- Tainted vars in else: {br.tainted_vars_in_else}")

            if br.conclusion:
                output.append(f"- **Conclusion:** {br.conclusion}")

    if result['unreachable_tainted']:
        output.append(
            f"\n---\n**FP Indicator:** Tainted variable(s) `{result['unreachable_tainted']}` "
            f"are only used in **unreachable code paths**. This is a **FALSE POSITIVE** - "
            f"the tainted data can never reach the sink."
        )
    else:
        output.append(f"\n**Conclusion:** {result['conclusion']}")

    return '\n'.join(output)


# ============================================================================
# Helper Functions
# ============================================================================

def _heuristic_detect_patterns(lines: List[str], center_line: int, search_range: int) -> List[SecurityPattern]:
    """Heuristic security pattern detection"""
    patterns = []
    start = max(0, center_line - search_range)
    end = min(len(lines), center_line + search_range)

    PATTERNS = [
        (r'escape\w*|encode\w*|sanitize\w*', 'sanitizer', 'Data sanitization'),
        (r'validate\w*|check\w*|verify\w*', 'validator', 'Input validation'),
        (r'PreparedStatement|\.prepareStatement', 'prepared_statement', 'Parameterized query'),
        (r'@Query|CriteriaBuilder|JdbcTemplate', 'orm', 'ORM framework'),
    ]

    for i in range(start, end):
        line = lines[i]
        for regex, ptype, desc in PATTERNS:
            if re.search(regex, line, re.IGNORECASE):
                patterns.append(SecurityPattern(
                    pattern_type=ptype,
                    description=desc,
                    line_number=i + 1,
                    code=line.strip()[:100],
                    confidence=0.7
                ))

    return patterns


@tool
def test_sanitizer(
    file_path: str,
    method_name: str,
    arg_template: Optional[List[str]] = None,
    kind: str = "path",
    base: Optional[str] = None,
    class_name: Optional[str] = None,
    setup: Optional[List[Dict]] = None,
    extra_payloads: Optional[List[str]] = None,
) -> str:
    """EXECUTE a project method (normalizer / validator / encoder) on a fixed set of attack payloads.

    Use this instead of simulating a project-specific guard, whenever the verdict
    depends on what such a method does to attacker input (e.g. a custom canonicalize/cleanPath,
    a path-containment check, an HTML escaper). The method runs sandboxed (no file, network or
    process access); you only choose WHICH method to run and how the payload is passed.

    Args:
        file_path: Java source file declaring the method (relative to project root)
        method_name: Method name (static or instance with no-arg constructor; String parameters only)
        arg_template: Call arguments with "$PAYLOAD" marking the attacker-controlled one,
            e.g. ["$PAYLOAD"] or ["/srv/static", "$PAYLOAD"]. Default ["$PAYLOAD"].
        kind: "path" (traversal payloads) or "xss" (script-injection payloads)
        base: For path checks, the trusted base/prefix; adds sibling-prefix payloads like "<base>X/secret"
        class_name: Fully qualified class, only if it differs from the file's top-level class
        setup: Static String-argument calls run first (sandboxed) to configure state the method
            reads, e.g. [{"method": "com.example.StaticFiles.setBaseFolder", "args": ["public"]}]
        extra_payloads: Additional payload strings to try (e.g. a bypass you suspect)
    Varargs (String...) methods are supported. An arg_template without "$PAYLOAD" runs once
    with those literal arguments.
    """
    from triguard.agent.payload_exec import format_results, run_method_on_payloads
    ctx = get_tool_context()
    res = run_method_on_payloads(ctx.project_root, file_path, method_name, arg_template or ["$PAYLOAD"],
                                 kind=kind, class_name=class_name, base=base,
                                 setup=setup or [], extra_payloads=extra_payloads or [])
    return format_results(res, base=base, kind=kind)


# ============================================================================
# Tool Registry
# ============================================================================

def get_all_tools() -> List:
    """Get all available tools

    Tools are for flexible, on-demand information gathering by the LLM.
    Required information (like rule Intent/Mechanism) is embedded in the workflow.
    """
    return [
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

        # FP detection tools (inter-procedural & path feasibility)
        resolve_target,
        analyze_return_value,
        evaluate_condition,
        check_path_reachability,

        # Guard sufficiency by execution (runs a project method on fixed payloads, sandboxed)
        test_sanitizer,
    ]


