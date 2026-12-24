"""
Java code slicer based on data dependency analysis.

Uses Tree-sitter for AST parsing and performs backward slicing
from the warning location to extract relevant code context.

Based on the approach from LLM4SA paper:
"Program dependence traversal guided by bug warning reports"
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional, Tuple
import tree_sitter_java as tsjava
from tree_sitter import Language, Parser


# Initialize Tree-sitter parser
JAVA_LANGUAGE = Language(tsjava.language())
parser = Parser(JAVA_LANGUAGE)


@dataclass
class SliceResult:
    """Result of code slicing."""
    sink_line: int
    sink_code: str
    slice_lines: List[int]  # Lines included in the slice
    slice_code: str  # Formatted code with line numbers
    variables_traced: Set[str]  # Variables that were traced
    method_name: Optional[str] = None
    class_name: Optional[str] = None


@dataclass
class VariableRef:
    """A variable reference in code."""
    name: str
    line: int
    column: int
    is_definition: bool  # True if this is a definition, False if use


def parse_java(source_code: str):
    """Parse Java source code and return AST."""
    tree = parser.parse(bytes(source_code, "utf8"))
    return tree


def get_node_text(node, source_bytes: bytes) -> str:
    """Get text content of a node."""
    return source_bytes[node.start_byte:node.end_byte].decode('utf8')


def find_method_containing_line(tree, source_bytes: bytes, line: int) -> Optional[Tuple]:
    """
    Find the method declaration containing the given line.

    Returns:
        Tuple of (method_node, method_name, class_name) or None
    """
    root = tree.root_node

    def traverse(node, current_class=None):
        # Track class name
        if node.type == 'class_declaration':
            name_node = node.child_by_field_name('name')
            if name_node:
                current_class = get_node_text(name_node, source_bytes)

        # Check method declarations
        if node.type == 'method_declaration':
            start_line = node.start_point[0] + 1  # 1-indexed
            end_line = node.end_point[0] + 1

            if start_line <= line <= end_line:
                name_node = node.child_by_field_name('name')
                method_name = get_node_text(name_node, source_bytes) if name_node else None
                return (node, method_name, current_class)

        # Recurse into children
        for child in node.children:
            result = traverse(child, current_class)
            if result:
                return result

        return None

    return traverse(root)


def find_variable_refs_in_node(node, source_bytes: bytes, target_vars: Set[str] = None) -> List[VariableRef]:
    """
    Find all variable references in a node.

    Args:
        node: AST node to search
        source_bytes: Source code as bytes
        target_vars: If provided, only find refs to these variables

    Returns:
        List of VariableRef objects
    """
    refs = []

    def traverse(n):
        # Variable declarations (definitions)
        if n.type == 'variable_declarator':
            name_node = n.child_by_field_name('name')
            if name_node:
                var_name = get_node_text(name_node, source_bytes)
                if target_vars is None or var_name in target_vars:
                    refs.append(VariableRef(
                        name=var_name,
                        line=name_node.start_point[0] + 1,
                        column=name_node.start_point[1],
                        is_definition=True
                    ))

        # Assignment expressions (definitions)
        elif n.type == 'assignment_expression':
            left = n.child_by_field_name('left')
            if left and left.type == 'identifier':
                var_name = get_node_text(left, source_bytes)
                if target_vars is None or var_name in target_vars:
                    refs.append(VariableRef(
                        name=var_name,
                        line=left.start_point[0] + 1,
                        column=left.start_point[1],
                        is_definition=True
                    ))

        # Identifiers (uses)
        elif n.type == 'identifier':
            # Skip if this is a method name or class name
            parent = n.parent
            if parent and parent.type not in ('method_invocation', 'method_declaration',
                                               'class_declaration', 'type_identifier'):
                var_name = get_node_text(n, source_bytes)
                if target_vars is None or var_name in target_vars:
                    # Check if this is not a definition (handled above)
                    is_def = False
                    if parent and parent.type == 'variable_declarator':
                        name_node = parent.child_by_field_name('name')
                        if name_node and n == name_node:
                            is_def = True
                    if parent and parent.type == 'assignment_expression':
                        left = parent.child_by_field_name('left')
                        if left and n == left:
                            is_def = True

                    if not is_def:
                        refs.append(VariableRef(
                            name=var_name,
                            line=n.start_point[0] + 1,
                            column=n.start_point[1],
                            is_definition=False
                        ))

        for child in n.children:
            traverse(child)

    traverse(node)
    return refs


def find_variables_at_line(tree, source_bytes: bytes, line: int) -> Set[str]:
    """Find all variables used at a specific line."""
    root = tree.root_node
    variables = set()

    def traverse(node):
        node_line = node.start_point[0] + 1
        if node_line == line:
            # Find identifiers in this node
            if node.type == 'identifier':
                parent = node.parent
                # Exclude method names, class names, type names
                if parent and parent.type not in ('method_invocation', 'type_identifier',
                                                   'method_declaration', 'class_declaration'):
                    variables.add(get_node_text(node, source_bytes))

        for child in node.children:
            traverse(child)

    traverse(root)
    return variables


def backward_slice(
    source_code: str,
    sink_line: int,
    max_depth: int = 10
) -> SliceResult:
    """
    Perform backward slicing from the sink line.

    Traces data dependencies backward to find all relevant code.

    Args:
        source_code: Full Java source code
        sink_line: Line number of the sink (1-indexed)
        max_depth: Maximum depth of backward tracing

    Returns:
        SliceResult with the sliced code
    """
    source_bytes = bytes(source_code, 'utf8')
    tree = parse_java(source_code)
    lines = source_code.split('\n')

    # Find method containing the sink
    method_info = find_method_containing_line(tree, source_bytes, sink_line)
    method_node = None
    method_name = None
    class_name = None

    if method_info:
        method_node, method_name, class_name = method_info
        method_start = method_node.start_point[0] + 1
        method_end = method_node.end_point[0] + 1
    else:
        # Fallback: use entire file
        method_start = 1
        method_end = len(lines)

    # Initialize with variables at sink line
    variables_to_trace = find_variables_at_line(tree, source_bytes, sink_line)
    traced_variables = set(variables_to_trace)

    # Lines to include in slice
    slice_lines = {sink_line}

    # Backward trace through the method
    for depth in range(max_depth):
        if not variables_to_trace:
            break

        new_vars = set()

        # Search for definitions of current variables
        if method_node:
            refs = find_variable_refs_in_node(method_node, source_bytes, variables_to_trace)
        else:
            refs = find_variable_refs_in_node(tree.root_node, source_bytes, variables_to_trace)

        for ref in refs:
            if ref.is_definition and ref.line < sink_line:
                slice_lines.add(ref.line)

                # Find variables used in this definition line
                line_vars = find_variables_at_line(tree, source_bytes, ref.line)
                for var in line_vars:
                    if var not in traced_variables:
                        new_vars.add(var)
                        traced_variables.add(var)

        variables_to_trace = new_vars

    # Also include method parameters if we have method info
    if method_node:
        params_node = method_node.child_by_field_name('parameters')
        if params_node:
            param_line = params_node.start_point[0] + 1
            slice_lines.add(param_line)

    # Sort lines and format output
    sorted_lines = sorted(slice_lines)

    # Add context: include surrounding lines for readability
    expanded_lines = set()
    for line in sorted_lines:
        # Include the line itself and one line before/after
        for offset in range(-1, 2):
            l = line + offset
            if method_start <= l <= method_end:
                expanded_lines.add(l)

    # Also include method signature
    if method_node:
        expanded_lines.add(method_start)

    final_lines = sorted(expanded_lines)

    # Format the slice with line numbers
    slice_parts = []
    prev_line = None
    for line_num in final_lines:
        if line_num < 1 or line_num > len(lines):
            continue

        # Add separator if there's a gap
        if prev_line and line_num > prev_line + 1:
            slice_parts.append("    ...  // [lines omitted]")

        line_content = lines[line_num - 1]
        marker = " >> " if line_num == sink_line else "    "
        slice_parts.append(f"{line_num:4d}{marker}{line_content}")
        prev_line = line_num

    slice_code = '\n'.join(slice_parts)
    sink_code = lines[sink_line - 1] if 0 < sink_line <= len(lines) else ""

    return SliceResult(
        sink_line=sink_line,
        sink_code=sink_code.strip(),
        slice_lines=final_lines,
        slice_code=slice_code,
        variables_traced=traced_variables,
        method_name=method_name,
        class_name=class_name
    )


def extract_code_context_with_slice(
    source_code: str,
    line_number: int,
    fallback_context_lines: int = 30
) -> str:
    """
    Extract code context using backward slicing.

    Falls back to simple line-based extraction if slicing fails.

    Args:
        source_code: Full source code
        line_number: Alert line number (1-indexed)
        fallback_context_lines: Lines of context for fallback

    Returns:
        Code snippet with line numbers
    """
    try:
        result = backward_slice(source_code, line_number)

        # If slice is too small, add more context
        if len(result.slice_lines) < 5:
            # Fallback to simple extraction
            return _simple_extract(source_code, line_number, fallback_context_lines)

        return result.slice_code

    except Exception as e:
        # Fallback to simple extraction on any error
        return _simple_extract(source_code, line_number, fallback_context_lines)


def _simple_extract(source_code: str, line_number: int, context_lines: int) -> str:
    """Simple line-based extraction (fallback)."""
    lines = source_code.split('\n')
    total_lines = len(lines)

    start = max(0, line_number - context_lines - 1)
    end = min(total_lines, line_number + context_lines)

    snippet_lines = []
    for i in range(start, end):
        line_num = i + 1
        marker = " >> " if line_num == line_number else "    "
        snippet_lines.append(f"{line_num:4d}{marker}{lines[i]}")

    return '\n'.join(snippet_lines)
