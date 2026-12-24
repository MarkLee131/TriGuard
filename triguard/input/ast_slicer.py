"""
AST-Based Code Slicer - Precise code slicing based on Tree-sitter

Features:
1. Backward Slice: Track data sources from sink points
2. Forward Slice: Track data flow from current point
3. Cross-function analysis: Track method call chains
4. Security pattern detection: Identify sanitizer, validation and other security patterns
"""

from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional, Tuple, Any
from pathlib import Path
from enum import Enum
import re

# Tree-sitter imports (optional - graceful degradation if not installed)
try:
    import tree_sitter_java as tsjava
    from tree_sitter import Language, Parser, Node
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False
    Node = Any  # type hint fallback


class SliceDirection(Enum):
    """Slice direction"""
    BACKWARD = "backward"  # Backward: track data sources
    FORWARD = "forward"    # Forward: track data flow
    BOTH = "both"          # Both directions


class BoundaryType(Enum):
    """Types of boundaries that need further investigation by agent"""
    METHOD_CALL = "method_call"          # Data flows through method call
    FIELD_ACCESS = "field_access"        # Data flows through field
    EXTERNAL_INPUT = "external_input"    # Data from external source (request, file, etc.)
    RETURN_VALUE = "return_value"        # Data from method return
    COLLECTION_ACCESS = "collection"     # Data from collection (list, map, etc.)
    UNKNOWN_ORIGIN = "unknown"           # Cannot determine origin


@dataclass
class BoundaryMarker:
    """Marks a boundary that may need agent to investigate further"""
    boundary_type: BoundaryType
    description: str
    target: str  # Method name, field name, etc.
    line_number: int
    suggestion: str  # Suggested action for agent


@dataclass
class SliceNode:
    """A node in the slice"""
    line_number: int
    column: int
    code: str
    node_type: str  # e.g., 'assignment', 'method_call', 'parameter'
    variable: str   # The variable being tracked
    file_path: str = ""
    is_source: bool = False
    is_sink: bool = False
    is_sanitizer: bool = False
    # Boundary marker for cross-boundary data flow
    boundary: Optional[BoundaryMarker] = None


@dataclass
class MethodSignature:
    """Method signature information"""
    name: str
    class_name: str
    parameters: List[Tuple[str, str]]  # [(type, name), ...]
    return_type: str
    start_line: int
    end_line: int
    modifiers: List[str] = field(default_factory=list)


@dataclass
class CallSite:
    """Method call site"""
    caller_method: str
    callee_method: str
    line_number: int
    arguments: List[str]
    receiver: Optional[str] = None  # e.g., obj.method() -> obj


@dataclass
class SecurityPattern:
    """Security pattern"""
    pattern_type: str  # 'sanitizer', 'validator', 'prepared_statement', 'orm', 'constant'
    description: str
    line_number: int
    code: str
    confidence: float  # 0.0 - 1.0


@dataclass
class SliceResult:
    """Slice result"""
    backward_slice: List[SliceNode] = field(default_factory=list)
    forward_slice: List[SliceNode] = field(default_factory=list)
    security_patterns: List[SecurityPattern] = field(default_factory=list)
    method_context: Optional[MethodSignature] = None
    call_graph: List[CallSite] = field(default_factory=list)
    tainted_variables: Set[str] = field(default_factory=set)
    # Boundaries that need further investigation
    boundaries: List[BoundaryMarker] = field(default_factory=list)

    def to_prompt_context(self) -> str:
        """Convert to prompt context for LLM analysis"""
        parts = []

        # Backward slice with boundary markers
        if self.backward_slice:
            parts.append("### Backward Dataflow (Source → Sink):")
            for node in self.backward_slice:
                marker = ""
                if node.is_source:
                    marker = "[SOURCE] "
                elif node.is_sink:
                    marker = "[SINK] "
                elif node.is_sanitizer:
                    marker = "[SANITIZER] "

                line_info = f"  {marker}L{node.line_number}: {node.code.strip()}"
                parts.append(line_info)

                # Add boundary warning if present
                if node.boundary:
                    parts.append(f"      ⚠️ {node.boundary.description}")
                    parts.append(f"         → {node.boundary.suggestion}")

        # Forward slice
        if self.forward_slice:
            parts.append("\n### Forward Dataflow (Current → Usage):")
            for node in self.forward_slice:
                parts.append(f"  L{node.line_number}: {node.code.strip()}")
                if node.boundary:
                    parts.append(f"      ⚠️ {node.boundary.description}")

        # Boundaries summary (for agent action)
        if self.boundaries:
            parts.append("\n### ⚠️ Investigation Needed:")
            for b in self.boundaries:
                parts.append(f"  - [{b.boundary_type.value}] L{b.line_number}: {b.description}")
                parts.append(f"    Action: {b.suggestion}")

        # Security patterns
        if self.security_patterns:
            parts.append("\n### Security Patterns Detected:")
            for pattern in self.security_patterns:
                confidence_icon = "✓" if pattern.confidence >= 0.8 else "?"
                parts.append(f"  {confidence_icon} [{pattern.pattern_type.upper()}] L{pattern.line_number}: {pattern.description}")
                parts.append(f"    Code: {pattern.code.strip()}")

        # Security summary
        parts.append(self._security_summary())

        return '\n'.join(parts)

    def _security_summary(self) -> str:
        """Generate a security summary for quick assessment"""
        has_sanitizer = any(p.pattern_type in ('sanitizer', 'prepared_statement', 'orm')
                          for p in self.security_patterns)
        has_validator = any(p.pattern_type in ('validator', 'input_validation')
                           for p in self.security_patterns)
        has_boundaries = len(self.boundaries) > 0

        parts = ["\n### Summary:"]
        if has_sanitizer:
            parts.append("  ✓ Sanitizer/Safe API detected in dataflow")
        if has_validator:
            parts.append("  ✓ Input validation detected")
        if not has_sanitizer and not has_validator:
            parts.append("  ✗ No obvious protection mechanism in dataflow")
        if has_boundaries:
            parts.append(f"  ⚠️ {len(self.boundaries)} boundary(ies) need investigation")

        return '\n'.join(parts)


class JavaASTSlicer:
    """
    Java AST-based Code Slicer
    
    Uses tree-sitter for precise AST parsing and slice analysis
    """
    
    # Known sanitizer method patterns
    SANITIZER_PATTERNS = [
        # Encoding/escaping
        (r'escape\w*', 'escaping'),
        (r'encode\w*', 'encoding'),
        (r'sanitize\w*', 'sanitization'),
        (r'clean\w*', 'cleaning'),
        (r'filter\w*', 'filtering'),
        (r'strip\w*', 'stripping'),
        # HTML related
        (r'htmlEscape', 'html_escaping'),
        (r'escapeHtml', 'html_escaping'),
        (r'StringEscapeUtils\.escape', 'apache_commons_escaping'),
        # SQL related
        (r'PreparedStatement', 'prepared_statement'),
        (r'setString|setInt|setLong|setDouble', 'parameterized_query'),
        # Validation
        (r'validate\w*', 'validation'),
        (r'check\w*', 'validation'),
        (r'verify\w*', 'validation'),
        (r'isValid\w*', 'validation'),
        # Whitelist
        (r'whitelist\w*', 'whitelisting'),
        (r'allowlist\w*', 'whitelisting'),
    ]
    
    # ORM framework patterns
    ORM_PATTERNS = [
        (r'@Query', 'spring_data_query'),
        (r'@NamedQuery', 'jpa_named_query'),
        (r'CriteriaBuilder', 'jpa_criteria'),
        (r'createQuery\s*\(', 'jpa_query'),
        (r'\.createNativeQuery', 'jpa_native_query'),
        (r'JdbcTemplate', 'spring_jdbc'),
        (r'Hibernate', 'hibernate'),
        (r'MyBatis|SqlSession', 'mybatis'),
    ]
    
    def __init__(self, max_depth: int = 10, max_lines: int = 500):
        """
        Initialize the slicer
        
        Args:
            max_depth: Maximum slice depth
            max_lines: Maximum number of lines to analyze
        """
        self.max_depth = max_depth
        self.max_lines = max_lines
        self.parser = None
        self.language = None
        
        if TREE_SITTER_AVAILABLE:
            self._init_parser()
    
    def _init_parser(self):
        """Initialize tree-sitter parser"""
        try:
            self.language = Language(tsjava.language())
            self.parser = Parser(self.language)
        except Exception as e:
            print(f"Warning: Failed to initialize tree-sitter parser: {e}")
            self.parser = None
    
    def parse_file(self, file_path: str) -> Optional[Any]:
        """Parse Java file"""
        if not self.parser:
            return None
        
        try:
            content = Path(file_path).read_text(encoding='utf-8')
            tree = self.parser.parse(bytes(content, 'utf-8'))
            return tree
        except Exception as e:
            print(f"Warning: Failed to parse {file_path}: {e}")
            return None
    
    def parse_source(self, source_code: str) -> Optional[Any]:
        """Parse Java source code string"""
        if not self.parser:
            return None
        
        try:
            tree = self.parser.parse(bytes(source_code, 'utf-8'))
            return tree
        except Exception as e:
            print(f"Warning: Failed to parse source: {e}")
            return None
    
    def slice(self, source_code: str, sink_line: int, 
              direction: SliceDirection = SliceDirection.BOTH,
              target_variable: Optional[str] = None) -> SliceResult:
        """
        Perform code slicing
        
        Args:
            source_code: Source code
            sink_line: Sink point line number (1-indexed)
            direction: Slice direction
            target_variable: Target variable (optional, auto-inferred)
            
        Returns:
            SliceResult slice result
        """
        result = SliceResult()
        lines = source_code.split('\n')
        
        # Try AST-based slicing
        if self.parser:
            tree = self.parse_source(source_code)
            if tree:
                result = self._ast_slice(tree, source_code, lines, sink_line, 
                                        direction, target_variable)
        
        # If AST slicing fails, use heuristic method
        if not result.backward_slice and not result.forward_slice:
            result = self._heuristic_slice(lines, sink_line, direction, target_variable)
        
        # Detect security patterns
        result.security_patterns = self._detect_security_patterns(lines, sink_line)
        
        # Extract method context
        if self.parser:
            tree = self.parse_source(source_code)
            if tree:
                result.method_context = self._extract_method_context(tree, source_code, sink_line)
                result.call_graph = self._extract_call_graph(tree, source_code, sink_line)
        
        return result
    
    def _ast_slice(self, tree, source_code: str, lines: List[str],
                   sink_line: int, direction: SliceDirection,
                   target_variable: Optional[str]) -> SliceResult:
        """AST-based slicing"""
        result = SliceResult()

        # Get AST node at sink line
        sink_node = self._find_node_at_line(tree.root_node, sink_line, source_code)
        if not sink_node:
            return result

        # Extract variable from sink line
        if not target_variable:
            target_variable = self._extract_primary_variable(sink_node, source_code)

        if not target_variable:
            return result

        result.tainted_variables.add(target_variable)

        # Backward slice (now returns slice_nodes and boundaries)
        if direction in (SliceDirection.BACKWARD, SliceDirection.BOTH):
            backward_nodes, backward_boundaries = self._backward_slice(
                tree.root_node, source_code, lines, sink_line, target_variable
            )
            result.backward_slice = backward_nodes
            result.boundaries.extend(backward_boundaries)

        # Forward slice
        if direction in (SliceDirection.FORWARD, SliceDirection.BOTH):
            result.forward_slice = self._forward_slice(
                tree.root_node, source_code, lines, sink_line, target_variable
            )

        return result
    
    def _backward_slice(self, root_node, source_code: str, lines: List[str],
                        sink_line: int, variable: str) -> Tuple[List[SliceNode], List[BoundaryMarker]]:
        """
        Backward slice: Track data sources of variables
        Uses AST statement-level analysis to accurately track variable definitions and assignments

        Returns:
            (slice_nodes, boundaries) - The slice and any boundaries that need investigation
        """
        slice_nodes = []
        boundaries = []
        visited_lines = set()
        variables_to_track = {variable}

        # First get method context
        method = self._extract_method_context_node(root_node, source_code, sink_line)
        method_start = 1
        method_end = len(lines)

        if method:
            method_start = method.start_point[0] + 1
            method_end = method.end_point[0] + 1

        # Get all statements in method, sorted by line number (from sink upward)
        all_statements = self._get_all_statements_in_method(root_node, source_code, method_start, method_end)

        # Filter statements before sink line, process in reverse order
        statements_before_sink = [s for s in all_statements if s.start_point[0] + 1 <= sink_line]
        statements_before_sink.reverse()

        # Add sink line itself
        sink_node = self._find_node_at_line(root_node, sink_line, source_code)
        if sink_node:
            line_code = lines[sink_line - 1] if sink_line <= len(lines) else ""
            slice_nodes.append(SliceNode(
                line_number=sink_line,
                column=sink_node.start_point[1],
                code=line_code,
                node_type=sink_node.type,
                variable=variable,
                is_sink=True
            ))
            visited_lines.add(sink_line)

        # Track backward
        for stmt in statements_before_sink:
            line_num = stmt.start_point[0] + 1

            if line_num in visited_lines:
                continue

            line_code = lines[line_num - 1] if line_num <= len(lines) else ""

            # Use AST-based assignment extraction
            lhs_var, assign_type, rhs_vars = self._extract_assignment_info(stmt, source_code)

            # Check if this statement defines a tracked variable
            affected_var = None
            if lhs_var and lhs_var in variables_to_track:
                affected_var = lhs_var
            else:
                # Fallback: check if any tracked variable appears in assignment
                node_text = self._get_node_text(stmt, source_code)
                for var in variables_to_track:
                    if re.search(rf'\b{re.escape(var)}\s*=', node_text):
                        affected_var = var
                        break
                    # Check method parameters
                    if stmt.type == 'formal_parameter' and var in node_text:
                        affected_var = var
                        break

            if affected_var:
                visited_lines.add(line_num)

                # Check for boundary (method call, field access, etc.)
                boundary = self._detect_boundary(stmt, source_code, affected_var)

                slice_node = SliceNode(
                    line_number=line_num,
                    column=stmt.start_point[1],
                    code=line_code,
                    node_type=stmt.type,
                    variable=affected_var,
                    is_sink=False,
                    boundary=boundary
                )

                # Check if it's a source
                if self._is_source_node(stmt, source_code):
                    slice_node.is_source = True

                # Check if it's a sanitizer
                if self._is_sanitizer_node(stmt, source_code):
                    slice_node.is_sanitizer = True

                slice_nodes.insert(0, slice_node)

                # Collect boundary for summary
                if boundary:
                    boundaries.append(boundary)

                # Add right-hand side variables to continue tracking
                # Prefer AST-extracted variables, fallback to regex
                if rhs_vars:
                    variables_to_track.update(rhs_vars)
                else:
                    new_vars = self._extract_rhs_variables(stmt, source_code)
                    variables_to_track.update(new_vars)

            if len(slice_nodes) >= self.max_depth:
                break

        # Check method parameters
        if method:
            params = self._extract_method_parameters(method, source_code)
            for param_name, param_type, param_line in params:
                if param_name in variables_to_track and param_line not in visited_lines:
                    # Method parameter is a boundary - we don't know what caller passes
                    boundary = BoundaryMarker(
                        boundary_type=BoundaryType.EXTERNAL_INPUT,
                        description=f"Parameter '{param_name}' comes from caller",
                        target=param_name,
                        line_number=param_line,
                        suggestion=f"Use get_call_graph to find callers of this method"
                    )
                    boundaries.append(boundary)

                    slice_nodes.insert(0, SliceNode(
                        line_number=param_line,
                        column=0,
                        code=f"{param_type} {param_name} (method parameter)",
                        node_type='formal_parameter',
                        variable=param_name,
                        is_source=True,
                        boundary=boundary
                    ))

        return slice_nodes, boundaries
    
    def _extract_method_context_node(self, root_node, source_code: str, 
                                      line_number: int) -> Optional[Any]:
        """Get method declaration node containing the specified line"""
        if not TREE_SITTER_AVAILABLE:
            return None
        
        def find_method(node):
            if node.type == 'method_declaration':
                start = node.start_point[0] + 1
                end = node.end_point[0] + 1
                if start <= line_number <= end:
                    return node
            
            for child in node.children:
                result = find_method(child)
                if result:
                    return result
            return None
        
        return find_method(root_node)
    
    def _extract_method_parameters(self, method_node, source_code: str) -> List[Tuple[str, str, int]]:
        """Extract method parameters [(name, type, line), ...]"""
        params = []
        
        for child in method_node.children:
            if child.type == 'formal_parameters':
                for param in child.children:
                    if param.type == 'formal_parameter':
                        param_text = self._get_node_text(param, source_code)
                        parts = param_text.rsplit(' ', 1)
                        if len(parts) == 2:
                            params.append((parts[1], parts[0], param.start_point[0] + 1))
                        elif len(parts) == 1:
                            params.append((parts[0], "unknown", param.start_point[0] + 1))
        
        return params
    
    def _forward_slice(self, root_node, source_code: str, lines: List[str],
                       start_line: int, variable: str) -> List[SliceNode]:
        """
        Forward slice: Track data flow of variables
        
        Strategy:
        1. If sink line is an assignment, track the assigned variable (e.g., modified = transform(data) tracks modified)
        2. Find subsequent lines that use these variables
        3. Limit to current method boundaries
        """
        slice_nodes = []
        visited_lines = set()
        variables_to_track = set()
        
        # First check if sink line has assignment, get assigned variable
        # Use full line code for analysis (not just AST node)
        if start_line <= len(lines):
            sink_line_code = lines[start_line - 1]
            # Check for assignment pattern: Type var = ... or var = ...
            assign_match = re.search(r'(?:\w+\s+)?(\w+)\s*=\s*\S', sink_line_code)
            if assign_match:
                assigned_var = assign_match.group(1)
                # Exclude type declaration false matches
                if assigned_var.lower() not in {'string', 'int', 'boolean', 'long', 'double', 'float'}:
                    variables_to_track.add(assigned_var)
        
        if not variables_to_track:
            # No assignment found, track original variable
            variables_to_track.add(variable)
        
        # Get method boundaries
        method = self._extract_method_context_node(root_node, source_code, start_line)
        method_end = len(lines)
        if method:
            method_end = method.end_point[0] + 1
        
        # Get all statements after sink line in method
        if method:
            method_start = method.start_point[0] + 1
            all_statements = self._get_all_statements_in_method(root_node, source_code, 
                                                                 method_start, method_end)
            statements_after = [s for s in all_statements if s.start_point[0] + 1 > start_line]
        else:
            statements_after = []
        
        # Traverse statements after sink
        for stmt in statements_after:
            line_num = stmt.start_point[0] + 1
            
            if line_num in visited_lines:
                continue
            
            if line_num > method_end:
                break
            
            line_code = lines[line_num - 1] if line_num <= len(lines) else ""
            node_text = self._get_node_text(stmt, source_code)
            
            # Check if this line uses tracked variables
            used_var = None
            for var in variables_to_track:
                if re.search(rf'\b{re.escape(var)}\b', node_text):
                    used_var = var
                    break
            
            if used_var:
                visited_lines.add(line_num)
                
                slice_node = SliceNode(
                    line_number=line_num,
                    column=stmt.start_point[1],
                    code=line_code,
                    node_type=stmt.type,
                    variable=used_var
                )
                
                slice_nodes.append(slice_node)
                
                # If assignment, track new variables (data flow propagation)
                new_vars = self._extract_lhs_variables(stmt, source_code)
                variables_to_track.update(new_vars)
            
            if len(slice_nodes) >= self.max_depth:
                break
        
        return slice_nodes
    
    def _find_node_at_line(self, root_node, line_number: int, source_code: str) -> Optional[Any]:
        """Find statement-level AST node at specified line"""
        if not TREE_SITTER_AVAILABLE:
            return None
        
        target_line = line_number - 1  # tree-sitter uses 0-indexed
        
        # Prefer these statement-level nodes
        STATEMENT_TYPES = {
            'local_variable_declaration', 'expression_statement',
            'if_statement', 'for_statement', 'while_statement',
            'return_statement', 'throw_statement', 'try_statement',
            'method_invocation', 'assignment_expression',
        }
        
        best_match = None
        best_priority = -1
        
        def find_statement(node, depth=0):
            nonlocal best_match, best_priority
            
            # Only consider nodes containing target line
            if not (node.start_point[0] <= target_line <= node.end_point[0]):
                return
            
            # Check if it's a statement-level node
            if node.type in STATEMENT_TYPES:
                # More precise match (start line is target line) gets higher priority
                priority = 100 if node.start_point[0] == target_line else 50
                priority += depth  # Deeper nodes get slightly higher priority
                
                if priority > best_priority:
                    best_priority = priority
                    best_match = node
            
            for child in node.children:
                find_statement(child, depth + 1)
        
        find_statement(root_node)
        
        # If no statement-level node found, fall back to smallest node containing the line
        if not best_match:
            def find_smallest(node):
                if node.start_point[0] <= target_line <= node.end_point[0]:
                    for child in node.children:
                        result = find_smallest(child)
                        if result:
                            return result
                    return node
                return None
            best_match = find_smallest(root_node)
        
        return best_match
    
    def _get_all_statements_in_method(self, root_node, source_code: str, 
                                       method_start: int, method_end: int) -> List[Any]:
        """Get all statement nodes in method"""
        statements = []
        
        STATEMENT_TYPES = {
            'local_variable_declaration', 'expression_statement',
            'if_statement', 'for_statement', 'while_statement',
            'return_statement', 'throw_statement', 'try_statement',
        }
        
        def collect_statements(node):
            line = node.start_point[0] + 1
            if method_start <= line <= method_end:
                if node.type in STATEMENT_TYPES:
                    statements.append(node)
            
            for child in node.children:
                collect_statements(child)
        
        collect_statements(root_node)
        return sorted(statements, key=lambda n: n.start_point[0])
    
    def _extract_primary_variable(self, node, source_code: str) -> Optional[str]:
        """
        Extract primary variable name to track from node
        
        For different node types:
        - Method call: Extract variable in arguments (most important)
        - Assignment expression: Extract right-hand side variable
        - Variable declaration: Extract right-hand side variable
        """
        if not TREE_SITTER_AVAILABLE or not node:
            return None
        
        node_text = self._get_node_text(node, source_code)
        
        # First try to extract method call arguments (most common sink pattern)
        # Match method(arg1, arg2) or obj.method(arg1, arg2)
        method_arg_match = re.search(r'\.\s*\w+\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)', node_text)
        if method_arg_match:
            return method_arg_match.group(1)
        
        # Match simple method(arg)
        simple_call_match = re.search(r'(?<!\.)(\w+)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)', node_text)
        if simple_call_match:
            # Check if first is a keyword
            method_name = simple_call_match.group(1)
            if method_name not in {'if', 'while', 'for', 'switch', 'catch'}:
                return simple_call_match.group(2)
        
        # Method call in assignment expression: Type var = obj.method(arg)
        if '=' in node_text:
            rhs = node_text.split('=', 1)[1]
            rhs_method_match = re.search(r'\.\s*\w+\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)', rhs)
            if rhs_method_match:
                arg = rhs_method_match.group(1)
                if arg not in {'null', 'true', 'false', 'this'}:
                    return arg
        
        # Assignment expression: Extract first meaningful variable from right-hand side
        if '=' in node_text:
            parts = node_text.split('=', 1)
            if len(parts) > 1:
                rhs = parts[1]
                # Filter out method calls themselves, find actual variables
                var_matches = re.findall(r'\b([a-z_][a-zA-Z0-9_]*)\b', rhs)
                keywords = {'new', 'null', 'true', 'false', 'this', 'super', 
                           'conn', 'connection', 'stmt', 'pstmt'}
                for var in var_matches:
                    if var not in keywords and not var.startswith('get') and not var.startswith('create'):
                        return var
        
        # General: Find first identifier starting with lowercase
        var_pattern = re.compile(r'\b([a-z_][a-zA-Z0-9_]*)\b')
        keywords = {'if', 'else', 'for', 'while', 'return', 'new', 'null', 
                   'true', 'false', 'void', 'public', 'private', 'static', 'final',
                   'conn', 'connection', 'stmt', 'pstmt', 'rs'}
        
        for match in var_pattern.finditer(node_text):
            var = match.group(1)
            if var not in keywords:
                return var
        
        return None
    
    def _check_variable_definition(self, node, source_code: str, 
                                   variables: Set[str]) -> Optional[str]:
        """Check if node defines tracked variables"""
        if not TREE_SITTER_AVAILABLE or not node:
            return None
        
        node_text = self._get_node_text(node, source_code)
        
        # Check assignment statements
        if node.type in ('local_variable_declaration', 'assignment_expression', 
                         'variable_declarator'):
            for var in variables:
                if re.search(rf'\b{re.escape(var)}\s*=', node_text):
                    return var
        
        # Check method parameters
        if node.type == 'formal_parameter':
            for var in variables:
                if var in node_text:
                    return var
        
        # Check method calls (may modify variables)
        if node.type == 'method_invocation':
            for var in variables:
                if var in node_text:
                    return var
        
        return None
    
    def _check_variable_usage(self, node, source_code: str, 
                              variables: Set[str]) -> Optional[str]:
        """Check if node uses tracked variables"""
        if not TREE_SITTER_AVAILABLE or not node:
            return None
        
        node_text = self._get_node_text(node, source_code)
        
        for var in variables:
            if re.search(rf'\b{re.escape(var)}\b', node_text):
                return var
        
        return None
    
    def _extract_rhs_variables(self, node, source_code: str) -> Set[str]:
        """Extract variables from right-hand side of assignment"""
        variables = set()
        if not TREE_SITTER_AVAILABLE or not node:
            return variables
        
        node_text = self._get_node_text(node, source_code)
        
        # Simple regex extraction
        if '=' in node_text:
            rhs = node_text.split('=', 1)[1] if '=' in node_text else ""
            var_pattern = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b')
            matches = var_pattern.findall(rhs)
            
            # Filter keywords
            keywords = {'new', 'null', 'true', 'false', 'this', 'super',
                       'String', 'Integer', 'Long', 'Double', 'Boolean', 'Object'}
            for m in matches:
                if m not in keywords and not m[0].isupper():
                    variables.add(m)
        
        return variables
    
    def _extract_lhs_variables(self, node, source_code: str) -> Set[str]:
        """Extract variables from left-hand side of assignment (assigned variables)"""
        variables = set()
        if not TREE_SITTER_AVAILABLE or not node:
            return variables
        
        node_text = self._get_node_text(node, source_code)
        
        # Extract left-hand side
        if '=' in node_text:
            lhs = node_text.split('=', 1)[0]
            # Extract variable name (last identifier)
            var_pattern = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*$')
            match = var_pattern.search(lhs.strip())
            if match:
                variables.add(match.group(1))
        
        return variables
    
    def _is_source_node(self, node, source_code: str) -> bool:
        """Determine if node is a source node (external input)"""
        if not node:
            return False
        
        node_text = self._get_node_text(node, source_code)
        
        # Common source patterns
        source_patterns = [
            r'getParameter\s*\(',
            r'getHeader\s*\(',
            r'getCookie\s*\(',
            r'getInputStream\s*\(',
            r'getReader\s*\(',
            r'getQueryString\s*\(',
            r'getRequestURI\s*\(',
            r'getPathInfo\s*\(',
            r'request\.',
            r'@RequestParam',
            r'@PathVariable',
            r'@RequestBody',
            r'System\.getenv',
            r'System\.getProperty',
            r'readLine\s*\(',
            r'Scanner\s*\(',
        ]
        
        for pattern in source_patterns:
            if re.search(pattern, node_text, re.IGNORECASE):
                return True
        
        return False
    
    def _is_sanitizer_node(self, node, source_code: str) -> bool:
        """Determine if node is a sanitizer node"""
        if not node:
            return False
        
        node_text = self._get_node_text(node, source_code)
        
        for pattern, _ in self.SANITIZER_PATTERNS:
            if re.search(pattern, node_text, re.IGNORECASE):
                return True

        return False

    def _detect_boundary(self, node, source_code: str, variable: str) -> Optional[BoundaryMarker]:
        """
        Detect if this node represents a boundary that needs further investigation.

        Boundaries include:
        - Method calls: data flows through a method whose implementation we can't see
        - Field access: data comes from an object field
        - Collection access: data comes from a collection (list, map, etc.)
        - External input: data from request, file, environment, etc.
        """
        if not node:
            return None

        node_text = self._get_node_text(node, source_code)
        line_num = node.start_point[0] + 1

        # Check for method call boundary
        method_call_match = re.search(
            r'(\w+)\s*\.\s*(\w+)\s*\([^)]*\)',
            node_text
        )
        if method_call_match:
            receiver = method_call_match.group(1)
            method_name = method_call_match.group(2)

            # Skip common safe/known methods
            safe_methods = {
                'toString', 'valueOf', 'equals', 'hashCode', 'length', 'size',
                'isEmpty', 'trim', 'toLowerCase', 'toUpperCase', 'substring',
                'charAt', 'indexOf', 'contains', 'startsWith', 'endsWith',
                'split', 'replace', 'replaceAll', 'format', 'append',
                'getClass', 'getName', 'getMessage'
            }

            # Check if this is a potentially interesting method call
            if method_name not in safe_methods:
                # Check if data actually flows through this call
                if variable in node_text:
                    return BoundaryMarker(
                        boundary_type=BoundaryType.METHOD_CALL,
                        description=f"Data flows through {receiver}.{method_name}()",
                        target=f"{receiver}.{method_name}",
                        line_number=line_num,
                        suggestion=f"Use search_codebase to find {method_name} implementation"
                    )

        # Check for static method call
        static_call_match = re.search(
            r'([A-Z]\w+)\s*\.\s*(\w+)\s*\([^)]*' + re.escape(variable) + r'[^)]*\)',
            node_text
        )
        if static_call_match:
            class_name = static_call_match.group(1)
            method_name = static_call_match.group(2)
            return BoundaryMarker(
                boundary_type=BoundaryType.METHOD_CALL,
                description=f"Data flows through {class_name}.{method_name}()",
                target=f"{class_name}.{method_name}",
                line_number=line_num,
                suggestion=f"Check if {class_name}.{method_name} sanitizes or transforms data"
            )

        # Check for field access
        field_match = re.search(r'(\w+)\s*\.\s*([a-z]\w*)\s*(?!=\s*\()', node_text)
        if field_match and '=' in node_text:
            receiver = field_match.group(1)
            field_name = field_match.group(2)
            # Check if this is assignment FROM field (not TO field)
            if f".{field_name}" in node_text.split('=')[1]:
                return BoundaryMarker(
                    boundary_type=BoundaryType.FIELD_ACCESS,
                    description=f"Data comes from field {receiver}.{field_name}",
                    target=f"{receiver}.{field_name}",
                    line_number=line_num,
                    suggestion=f"Check where {receiver}.{field_name} is assigned"
                )

        # Check for collection access
        collection_match = re.search(
            r'\.get\s*\([^)]*\)|\.get\w+\s*\([^)]*\)|\[\s*[^\]]+\s*\]',
            node_text
        )
        if collection_match:
            return BoundaryMarker(
                boundary_type=BoundaryType.COLLECTION_ACCESS,
                description="Data comes from collection/map access",
                target="collection",
                line_number=line_num,
                suggestion="Check what data is stored in this collection"
            )

        return None

    def _extract_assignment_info(self, node, source_code: str) -> Tuple[Optional[str], Optional[str], List[str]]:
        """
        Extract assignment information from AST node using tree-sitter structure.

        Returns:
            (lhs_variable, assignment_type, rhs_variables)
            - lhs_variable: The variable being assigned to
            - assignment_type: 'declaration', 'assignment', 'compound', None
            - rhs_variables: Variables used on the right-hand side
        """
        if not TREE_SITTER_AVAILABLE or not node:
            return None, None, []

        node_text = self._get_node_text(node, source_code)
        lhs_var = None
        assignment_type = None
        rhs_vars = []

        # Handle local_variable_declaration: Type var = expr
        if node.type == 'local_variable_declaration':
            assignment_type = 'declaration'
            for child in node.children:
                if child.type == 'variable_declarator':
                    for sub in child.children:
                        if sub.type == 'identifier':
                            lhs_var = self._get_node_text(sub, source_code)
                        elif sub.type not in ('=', ):
                            # Extract variables from initializer
                            rhs_vars.extend(self._extract_identifiers_from_node(sub, source_code))

        # Handle expression_statement containing assignment
        elif node.type == 'expression_statement':
            for child in node.children:
                if child.type == 'assignment_expression':
                    assignment_type = 'assignment'
                    for sub in child.children:
                        if sub.type == 'identifier' and lhs_var is None:
                            lhs_var = self._get_node_text(sub, source_code)
                        elif sub.type not in ('=', '+=', '-=', '*=', '/='):
                            rhs_vars.extend(self._extract_identifiers_from_node(sub, source_code))

        # Fallback: regex-based extraction
        if not lhs_var and '=' in node_text:
            # Try to extract from text
            parts = node_text.split('=', 1)
            lhs = parts[0].strip()
            # Get last identifier before =
            lhs_match = re.search(r'([a-zA-Z_]\w*)\s*$', lhs)
            if lhs_match:
                lhs_var = lhs_match.group(1)
                assignment_type = 'assignment'

            if len(parts) > 1:
                rhs = parts[1]
                rhs_vars = self._extract_identifiers_from_text(rhs)

        return lhs_var, assignment_type, rhs_vars

    def _extract_identifiers_from_node(self, node, source_code: str) -> List[str]:
        """Extract all identifier names from an AST node"""
        identifiers = []

        if not TREE_SITTER_AVAILABLE or not node:
            return identifiers

        def collect(n):
            if n.type == 'identifier':
                name = self._get_node_text(n, source_code)
                # Filter out type names (start with uppercase) and keywords
                if name and name[0].islower() and name not in self._get_java_keywords():
                    identifiers.append(name)
            for child in n.children:
                collect(child)

        collect(node)
        return identifiers

    def _extract_identifiers_from_text(self, text: str) -> List[str]:
        """Extract identifiers from text using regex (fallback)"""
        var_pattern = re.compile(r'\b([a-z_][a-zA-Z0-9_]*)\b')
        matches = var_pattern.findall(text)
        keywords = self._get_java_keywords()
        return [m for m in matches if m not in keywords]

    def _get_java_keywords(self) -> Set[str]:
        """Get Java keywords and common literals to filter out"""
        return {
            'new', 'null', 'true', 'false', 'this', 'super',
            'if', 'else', 'for', 'while', 'do', 'switch', 'case',
            'try', 'catch', 'finally', 'throw', 'throws',
            'return', 'break', 'continue', 'default',
            'public', 'private', 'protected', 'static', 'final',
            'abstract', 'class', 'interface', 'extends', 'implements',
            'void', 'int', 'long', 'double', 'float', 'boolean',
            'byte', 'short', 'char', 'instanceof', 'synchronized',
            'volatile', 'transient', 'native', 'strictfp', 'assert',
            'enum', 'import', 'package', 'const', 'goto'
        }

    def _get_node_text(self, node, source_code: str) -> str:
        """
        Get text content of node
        
        Note: tree-sitter returns byte offsets, need to properly handle multi-byte characters (e.g., Chinese)
        """
        if not TREE_SITTER_AVAILABLE or not node:
            return ""
        
        try:
            start_byte = node.start_byte
            end_byte = node.end_byte
            # Convert string to bytes, use byte offset indexing, then convert back to string
            source_bytes = source_code.encode('utf-8')
            return source_bytes[start_byte:end_byte].decode('utf-8')
        except Exception as e:
            return ""
    
    def _detect_security_patterns(self, lines: List[str], sink_line: int) -> List[SecurityPattern]:
        """
        Detect security patterns in code context.

        Covers:
        - Sanitizers (encoding, escaping, filtering)
        - Parameterized queries (PreparedStatement, ORM)
        - Input validation (regex, whitelist, type checking)
        - Access control (authentication, authorization)
        - Safe API usage patterns
        """
        patterns = []
        seen_patterns = set()  # Avoid duplicates

        # Search range
        start = max(0, sink_line - 50)
        end = min(len(lines), sink_line + 20)

        for i in range(start, end):
            line = lines[i]
            line_num = i + 1
            line_stripped = line.strip()

            # Skip empty lines and comments
            if not line_stripped or line_stripped.startswith('//') or line_stripped.startswith('*'):
                continue

            # Detect sanitizer patterns
            for pattern, desc in self.SANITIZER_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    key = (line_num, 'sanitizer', desc)
                    if key not in seen_patterns:
                        seen_patterns.add(key)
                        patterns.append(SecurityPattern(
                            pattern_type='sanitizer',
                            description=f"Found {desc} pattern",
                            line_number=line_num,
                            code=line_stripped,
                            confidence=0.8
                        ))

            # Detect ORM patterns
            for pattern, desc in self.ORM_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    key = (line_num, 'orm', desc)
                    if key not in seen_patterns:
                        seen_patterns.add(key)
                        patterns.append(SecurityPattern(
                            pattern_type='orm',
                            description=f"Using {desc}",
                            line_number=line_num,
                            code=line_stripped,
                            confidence=0.9
                        ))

            # Detect PreparedStatement (high confidence protection)
            if re.search(r'PreparedStatement|\.prepareStatement\s*\(', line):
                key = (line_num, 'prepared_statement')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='prepared_statement',
                        description="Using PreparedStatement (parameterized query)",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.95
                    ))

            # Detect setXxx methods on PreparedStatement (confirms parameterization)
            if re.search(r'\.(setString|setInt|setLong|setDouble|setObject|setBoolean)\s*\(', line):
                key = (line_num, 'parameterized_binding')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='prepared_statement',
                        description="PreparedStatement parameter binding",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.95
                    ))

            # Input validation detection
            validation_patterns = [
                (r'\.matches\s*\([^)]+\)', 'regex_validation', 'Regex pattern matching'),
                (r'Pattern\.compile|Pattern\.matches', 'regex_validation', 'Regex pattern validation'),
                (r'\.isEmpty\s*\(\)|\.isBlank\s*\(\)', 'empty_check', 'Empty/blank check'),
                (r'StringUtils\.(isEmpty|isBlank|isNotEmpty|isNotBlank)', 'string_validation', 'StringUtils validation'),
                (r'Objects\.requireNonNull', 'null_validation', 'Null check with Objects.requireNonNull'),
                (r'Assert\.(notNull|hasText|isTrue)', 'assertion', 'Spring Assert validation'),
                (r'@(Valid|NotNull|NotEmpty|NotBlank|Size|Min|Max|Pattern)', 'bean_validation', 'Bean Validation annotation'),
                (r'Validator\.|\.validate\s*\(', 'validator', 'Validator usage'),
            ]

            for pattern, ptype, desc in validation_patterns:
                if re.search(pattern, line):
                    key = (line_num, ptype)
                    if key not in seen_patterns:
                        seen_patterns.add(key)
                        patterns.append(SecurityPattern(
                            pattern_type='input_validation',
                            description=desc,
                            line_number=line_num,
                            code=line_stripped,
                            confidence=0.8
                        ))

            # Detect whitelist/allowlist patterns
            if re.search(r'(whitelist|allowlist|allowedValues|validValues|ALLOWED_)', line, re.IGNORECASE):
                key = (line_num, 'whitelist')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='whitelist',
                        description="Whitelist/allowlist check",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.85
                    ))

            # Detect type checking/casting (can prevent injection)
            if re.search(r'Integer\.parseInt|Long\.parseLong|Double\.parseDouble|Boolean\.parseBoolean', line):
                key = (line_num, 'type_conversion')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='type_check',
                        description="Type conversion (restricts to numeric/boolean)",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.7
                    ))

            # Detect constant conditions (dead code)
            if re.search(r'if\s*\(\s*(true|false|"[^"]*"|\'[^\']*\')\s*\)', line):
                key = (line_num, 'constant_condition')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='constant_condition',
                        description="Constant condition (may indicate dead code)",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.9
                    ))

            # Detect null checks
            if re.search(r'if\s*\([^)]*!=\s*null|if\s*\([^)]*==\s*null|\?\s*:', line):
                key = (line_num, 'null_check')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='null_check',
                        description="Null check before use",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.6
                    ))

            # Detect ESAPI encoder/validator usage
            if re.search(r'ESAPI\.|Encoder\.', line):
                key = (line_num, 'esapi')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='sanitizer',
                        description="ESAPI security library usage",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.95
                    ))

            # Detect output encoding for XSS
            if re.search(r'HtmlUtils\.htmlEscape|StringEscapeUtils\.escapeHtml|escapeXml|encodeForHTML', line):
                key = (line_num, 'html_encoding')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='sanitizer',
                        description="HTML/XML encoding (XSS protection)",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.9
                    ))

            # Detect path traversal protection
            if re.search(r'normalize\s*\(|getCanonicalPath|FilenameUtils\.getName', line):
                key = (line_num, 'path_sanitization')
                if key not in seen_patterns:
                    seen_patterns.add(key)
                    patterns.append(SecurityPattern(
                        pattern_type='sanitizer',
                        description="Path normalization (path traversal protection)",
                        line_number=line_num,
                        code=line_stripped,
                        confidence=0.85
                    ))

        return patterns
    
    def _extract_method_context(self, tree, source_code: str, 
                                line_number: int) -> Optional[MethodSignature]:
        """Extract method signature containing specified line"""
        if not TREE_SITTER_AVAILABLE or not tree:
            return None
        
        def find_enclosing_method(node):
            if node.type == 'method_declaration':
                start_line = node.start_point[0] + 1
                end_line = node.end_point[0] + 1
                
                if start_line <= line_number <= end_line:
                    # Extract method information
                    method_name = ""
                    return_type = "void"
                    parameters = []
                    modifiers = []
                    
                    for child in node.children:
                        if child.type == 'identifier':
                            method_name = self._get_node_text(child, source_code)
                        elif child.type == 'type_identifier' or child.type.endswith('_type'):
                            return_type = self._get_node_text(child, source_code)
                        elif child.type == 'modifiers':
                            modifiers = self._get_node_text(child, source_code).split()
                        elif child.type == 'formal_parameters':
                            for param in child.children:
                                if param.type == 'formal_parameter':
                                    param_text = self._get_node_text(param, source_code)
                                    parts = param_text.rsplit(' ', 1)
                                    if len(parts) == 2:
                                        parameters.append((parts[0], parts[1]))
                    
                    return MethodSignature(
                        name=method_name,
                        class_name="",
                        parameters=parameters,
                        return_type=return_type,
                        start_line=start_line,
                        end_line=end_line,
                        modifiers=modifiers
                    )
            
            for child in node.children:
                result = find_enclosing_method(child)
                if result:
                    return result
            
            return None
        
        return find_enclosing_method(tree.root_node)
    
    def _extract_call_graph(self, tree, source_code: str, 
                           focus_line: int) -> List[CallSite]:
        """Extract call graph centered on specified line"""
        if not TREE_SITTER_AVAILABLE or not tree:
            return []
        
        calls = []
        
        # Find method containing this line
        method = self._extract_method_context(tree, source_code, focus_line)
        if not method:
            return calls
        
        def find_method_calls(node, depth=0):
            if depth > 5:  # Limit recursion depth
                return
            
            if node.type == 'method_invocation':
                line_num = node.start_point[0] + 1
                
                # Extract called method name
                callee = ""
                receiver = None
                arguments = []
                
                for child in node.children:
                    if child.type == 'identifier':
                        callee = self._get_node_text(child, source_code)
                    elif child.type == 'field_access':
                        receiver = self._get_node_text(child, source_code).rsplit('.', 1)[0]
                        callee = self._get_node_text(child, source_code).rsplit('.', 1)[-1]
                    elif child.type == 'argument_list':
                        for arg in child.children:
                            if arg.type not in ('(', ')', ','):
                                arguments.append(self._get_node_text(arg, source_code))
                
                if callee:
                    calls.append(CallSite(
                        caller_method=method.name,
                        callee_method=callee,
                        line_number=line_num,
                        arguments=arguments,
                        receiver=receiver
                    ))
            
            for child in node.children:
                find_method_calls(child, depth + 1)
        
        # Traverse all nodes in method
        find_method_calls(tree.root_node)
        
        # Only keep calls near focus_line
        nearby_calls = [c for c in calls 
                       if abs(c.line_number - focus_line) <= 30]
        
        return nearby_calls
    
    def _heuristic_slice(self, lines: List[str], sink_line: int,
                         direction: SliceDirection,
                         target_variable: Optional[str]) -> SliceResult:
        """
        Heuristic slicing (fallback when AST is unavailable)
        """
        result = SliceResult()

        if sink_line <= 0 or sink_line > len(lines):
            return result

        sink_code = lines[sink_line - 1]

        # Keywords to filter out
        keywords = {'if', 'else', 'for', 'while', 'return', 'new', 'null',
                   'true', 'false', 'String', 'int', 'boolean', 'void',
                   'public', 'private', 'static', 'final', 'class'}

        # Extract target variable
        if not target_variable:
            var_pattern = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b')
            variables = var_pattern.findall(sink_code)
            variables = [v for v in variables if v not in keywords]
            target_variable = variables[0] if variables else None

        if not target_variable:
            return result
        
        result.tainted_variables.add(target_variable)
        variables_to_track = {target_variable}
        
        # Backward slice
        if direction in (SliceDirection.BACKWARD, SliceDirection.BOTH):
            for i in range(sink_line - 1, max(0, sink_line - self.max_lines), -1):
                line = lines[i]
                for var in list(variables_to_track):
                    if re.search(rf'\b{re.escape(var)}\s*=', line):
                        node = SliceNode(
                            line_number=i + 1,
                            column=0,
                            code=line,
                            node_type='assignment',
                            variable=var,
                            is_sink=(i + 1 == sink_line)
                        )
                        
                        # Check if it's a source
                        if self._is_source_heuristic(line):
                            node.is_source = True
                        
                        # Check if it's a sanitizer
                        for pattern, _ in self.SANITIZER_PATTERNS:
                            if re.search(pattern, line, re.IGNORECASE):
                                node.is_sanitizer = True
                                break
                        
                        result.backward_slice.insert(0, node)
                        
                        # Add right-hand side variables
                        if '=' in line:
                            rhs = line.split('=', 1)[1]
                            new_vars = re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b', rhs)
                            variables_to_track.update(v for v in new_vars 
                                                     if v not in keywords)
                
                if len(result.backward_slice) >= self.max_depth:
                    break
        
        # Forward slice
        if direction in (SliceDirection.FORWARD, SliceDirection.BOTH):
            for i in range(sink_line, min(len(lines), sink_line + self.max_lines)):
                line = lines[i]
                for var in list(variables_to_track):
                    if re.search(rf'\b{re.escape(var)}\b', line):
                        node = SliceNode(
                            line_number=i + 1,
                            column=0,
                            code=line,
                            node_type='usage',
                            variable=var
                        )
                        result.forward_slice.append(node)
                        
                        # If assignment, track new variables
                        if re.search(r'(\w+)\s*=.*\b' + re.escape(var) + r'\b', line):
                            match = re.search(r'(\w+)\s*=', line)
                            if match:
                                variables_to_track.add(match.group(1))
                        break
                
                if len(result.forward_slice) >= self.max_depth:
                    break
        
        return result
    
    def _is_source_heuristic(self, line: str) -> bool:
        """Heuristically determine if it's a source"""
        source_patterns = [
            r'getParameter', r'getHeader', r'getCookie',
            r'getInputStream', r'getReader', r'request\.',
            r'@RequestParam', r'@PathVariable', r'@RequestBody',
            r'System\.getenv', r'System\.getProperty',
            r'readLine', r'Scanner'
        ]
        
        for pattern in source_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                return True
        
        return False

