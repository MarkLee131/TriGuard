"""
FP Detection Analysis - Inter-procedural and Path Feasibility Analysis

This module provides analysis capabilities for detecting false positives:
1. Method resolution and return value analysis (inter-procedural)
2. Constant propagation and condition evaluation (path feasibility)
"""

import re
import operator
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Tuple
from pathlib import Path
from enum import Enum

# Try to import tree-sitter
try:
    import tree_sitter_java as tsjava
    from tree_sitter import Language, Parser
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False


# ============================================================================
# Data Classes
# ============================================================================

class ReturnType(Enum):
    """Method return value types"""
    CONSTANT = "constant"           # Returns literal constant
    PARAMETER = "parameter"         # Returns method parameter
    FIELD = "field"                 # Returns class field
    EXTERNAL_CALL = "external_call" # Returns result from another method call
    COMPUTED = "computed"           # Returns computed expression
    UNKNOWN = "unknown"


@dataclass
class MethodDefinition:
    """Method definition information"""
    class_name: str
    method_name: str
    file_path: str
    line_number: int
    method_body: str
    signature: str = ""
    parameters: List[str] = field(default_factory=list)
    return_type_str: str = ""


@dataclass
class ReturnValueAnalysis:
    """Analysis result for method return value"""
    return_type: ReturnType
    constant_value: Optional[str] = None
    is_safe_source: bool = False
    confidence: float = 0.0
    reasoning: str = ""
    all_return_statements: List[str] = field(default_factory=list)


@dataclass
class ConstantValue:
    """A constant value with its type"""
    value: Any
    value_type: str  # "int", "string", "boolean", "null"
    line_number: int
    code: str


@dataclass
class ConditionEvaluation:
    """Result of evaluating a condition expression"""
    can_evaluate: bool
    result: Optional[bool] = None
    is_constant: bool = False
    evaluation_steps: List[str] = field(default_factory=list)
    variables_used: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""


@dataclass
class BranchReachability:
    """Branch reachability analysis result"""
    condition_line: int
    condition_code: str
    then_reachable: bool = True
    else_reachable: bool = True
    tainted_vars_in_then: List[str] = field(default_factory=list)
    tainted_vars_in_else: List[str] = field(default_factory=list)
    tainted_in_unreachable: List[str] = field(default_factory=list)
    conclusion: str = ""


# ============================================================================
# Method Resolver - Find method definitions across files
# ============================================================================

class MethodResolver:
    """Resolve method calls to their definitions"""

    def __init__(self, project_root: str):
        self.project_root = Path(project_root)
        self._class_cache: Dict[str, Path] = {}
        self._parser = None

        if TREE_SITTER_AVAILABLE:
            self._parser = Parser(Language(tsjava.language()))

    def resolve_method_call(
        self,
        method_call: str,
        caller_file: str,
        caller_content: Optional[str] = None
    ) -> Optional[MethodDefinition]:
        """
        Resolve a method call to its definition.

        Args:
            method_call: Method call expression (e.g., "obj.getValue()")
            caller_file: File containing the method call
            caller_content: Optional content of caller file

        Returns:
            MethodDefinition if found, None otherwise
        """
        # Parse method call
        receiver, method_name = self._parse_method_call(method_call)

        if not method_name:
            return None

        # Find receiver type
        receiver_type = None
        if receiver and caller_content:
            receiver_type = self._find_variable_type(receiver, caller_content)

        if not receiver_type:
            # Try to infer from method call pattern
            receiver_type = self._infer_type_from_call(method_call, caller_content)

        if not receiver_type:
            return None

        # Find class file
        class_file = self._find_class_file(receiver_type, caller_file)

        if not class_file or not class_file.exists():
            return None

        # Extract method definition
        return self._extract_method_definition(
            class_file, receiver_type, method_name
        )

    def _parse_method_call(self, method_call: str) -> Tuple[Optional[str], Optional[str]]:
        """Parse method call to extract receiver and method name"""
        # Remove arguments
        if '(' in method_call:
            method_call = method_call[:method_call.index('(')]

        # Split by last dot
        if '.' in method_call:
            parts = method_call.rsplit('.', 1)
            return parts[0].strip(), parts[1].strip()

        return None, method_call.strip()

    def _find_variable_type(self, var_name: str, content: str) -> Optional[str]:
        """Find the type of a variable from declarations"""
        # Pattern: Type varName = ... or Type varName;
        patterns = [
            # Fully qualified: org.package.Type var = new org.package.Type(...)
            rf'([\w.]+(?:<[^>]+>)?)\s+{re.escape(var_name)}\s*=\s*new\s+([\w.]+)',
            # Standard declaration: Type var = ...
            rf'([\w.]+(?:<[^>]+>)?)\s+{re.escape(var_name)}\s*[=;]',
            # Parameter: (Type var, ...)
            rf'\(\s*(?:[\w.]+\s+\w+\s*,\s*)*([\w.]+)\s+{re.escape(var_name)}(?:\s*,|\s*\))',
        ]

        for i, pattern in enumerate(patterns):
            match = re.search(pattern, content)
            if match:
                type_name = match.group(1)
                # For new expression, prefer the type after 'new' (group 2)
                if i == 0 and match.lastindex >= 2:
                    type_name = match.group(2)
                # Extract simple class name from fully qualified name
                if '.' in type_name:
                    type_name = type_name.split('.')[-1]
                return type_name

        return None

    def _infer_type_from_call(self, method_call: str, content: Optional[str]) -> Optional[str]:
        """Infer type from new expression in content"""
        if not content:
            return None

        # Look for: var = new ClassName(...)
        receiver, _ = self._parse_method_call(method_call)
        if receiver:
            match = re.search(
                rf'{re.escape(receiver)}\s*=\s*new\s+(\w+)',
                content
            )
            if match:
                return match.group(1)

        return None

    def _find_class_file(self, class_name: str, caller_file: str) -> Optional[Path]:
        """Find the file containing a class definition"""
        # Check cache
        if class_name in self._class_cache:
            return self._class_cache[class_name]

        # Search strategies:
        # 1. Same directory as caller
        caller_dir = Path(caller_file).parent
        same_dir = caller_dir / f"{class_name}.java"
        if same_dir.exists():
            self._class_cache[class_name] = same_dir
            return same_dir

        # 2. Check imports in caller file
        try:
            caller_content = Path(caller_file).read_text(encoding='utf-8')
            import_match = re.search(
                rf'import\s+[\w.]+\.{class_name}\s*;',
                caller_content
            )
            if import_match:
                import_stmt = import_match.group()
                package_path = import_stmt.replace('import', '').replace(';', '').strip()
                file_path = package_path.replace('.', '/') + '.java'
                full_path = self.project_root / file_path
                if full_path.exists():
                    self._class_cache[class_name] = full_path
                    return full_path
        except Exception:
            pass

        # 3. Search project recursively
        for java_file in self.project_root.rglob(f"{class_name}.java"):
            # Verify it actually defines the class
            try:
                content = java_file.read_text(encoding='utf-8')
                if re.search(rf'\bclass\s+{class_name}\b', content):
                    self._class_cache[class_name] = java_file
                    return java_file
            except Exception:
                continue

        return None

    def _extract_method_definition(
        self,
        class_file: Path,
        class_name: str,
        method_name: str
    ) -> Optional[MethodDefinition]:
        """Extract method definition from a class file"""
        try:
            content = class_file.read_text(encoding='utf-8')
        except Exception:
            return None

        if TREE_SITTER_AVAILABLE and self._parser:
            return self._extract_method_tree_sitter(
                content, class_file, class_name, method_name
            )
        else:
            return self._extract_method_regex(
                content, class_file, class_name, method_name
            )

    def _extract_method_tree_sitter(
        self,
        content: str,
        class_file: Path,
        class_name: str,
        method_name: str
    ) -> Optional[MethodDefinition]:
        """Extract method using tree-sitter"""
        tree = self._parser.parse(bytes(content, 'utf-8'))

        # Simple traversal approach to find method declaration
        def find_method(node):
            if node.type == 'method_declaration':
                for child in node.children:
                    if child.type == 'identifier':
                        if content[child.start_byte:child.end_byte] == method_name:
                            return node
            for child in node.children:
                result = find_method(child)
                if result:
                    return result
            return None

        method_node = find_method(tree.root_node)

        if method_node:
            method_text = content[method_node.start_byte:method_node.end_byte]
            line_number = content[:method_node.start_byte].count('\n') + 1

            # Extract parameters
            params = []
            for child in method_node.children:
                if child.type == 'formal_parameters':
                    params_text = content[child.start_byte:child.end_byte]
                    # Simple extraction
                    param_matches = re.findall(r'(\w+)\s+(\w+)', params_text)
                    params = [p[1] for p in param_matches]

            return MethodDefinition(
                class_name=class_name,
                method_name=method_name,
                file_path=str(class_file),
                line_number=line_number,
                method_body=method_text,
                parameters=params,
            )

        return None

    def _extract_method_regex(
        self,
        content: str,
        class_file: Path,
        class_name: str,
        method_name: str
    ) -> Optional[MethodDefinition]:
        """Extract method using regex (fallback)"""
        # Pattern for method declaration
        pattern = rf'''
            ((?:public|private|protected)\s+)?
            (?:static\s+)?
            (\w+(?:<[^>]+>)?)\s+  # return type
            ({re.escape(method_name)})\s*  # method name
            \([^)]*\)\s*  # parameters
            (?:throws\s+[\w,\s]+)?\s*  # throws clause
            \{{
        '''

        match = re.search(pattern, content, re.VERBOSE)

        if match:
            start = match.start()
            line_number = content[:start].count('\n') + 1

            # Find method body (simple brace matching)
            brace_count = 0
            body_start = match.end() - 1
            body_end = body_start

            for i, c in enumerate(content[body_start:], body_start):
                if c == '{':
                    brace_count += 1
                elif c == '}':
                    brace_count -= 1
                    if brace_count == 0:
                        body_end = i + 1
                        break

            method_body = content[start:body_end]

            return MethodDefinition(
                class_name=class_name,
                method_name=method_name,
                file_path=str(class_file),
                line_number=line_number,
                method_body=method_body,
            )

        return None


# ============================================================================
# Return Value Analyzer
# ============================================================================

class ReturnValueAnalyzer:
    """Analyze method return values to determine if they're safe sources"""

    def __init__(self):
        self._parser = None
        if TREE_SITTER_AVAILABLE:
            self._parser = Parser(Language(tsjava.language()))

    def analyze(self, method_def: MethodDefinition) -> ReturnValueAnalysis:
        """
        Analyze method return value.

        Determines if the return value is:
        - A constant (safe source)
        - A method parameter (depends on caller)
        - A class field (may be untrusted)
        - An external call result (needs further analysis)
        """
        if not method_def.method_body:
            return ReturnValueAnalysis(
                return_type=ReturnType.UNKNOWN,
                reasoning="No method body available"
            )

        # Extract all return statements
        return_statements = self._extract_return_statements(method_def.method_body)

        if not return_statements:
            return ReturnValueAnalysis(
                return_type=ReturnType.UNKNOWN,
                reasoning="No return statements found"
            )

        # Analyze each return statement
        analysis_results = []
        for ret_stmt in return_statements:
            analysis_results.append(self._analyze_return_expr(
                ret_stmt, method_def.parameters, method_def.method_body
            ))

        # Combine results
        return self._combine_results(analysis_results, return_statements)

    def _extract_return_statements(self, method_body: str) -> List[str]:
        """Extract all return statements from method body"""
        # Simple regex approach
        # Match: return expression;
        pattern = r'return\s+([^;]+);'
        matches = re.findall(pattern, method_body)
        return [m.strip() for m in matches]

    def _analyze_return_expr(
        self,
        return_expr: str,
        parameters: List[str],
        method_body: str
    ) -> Tuple[ReturnType, Optional[str], str]:
        """
        Analyze a single return expression.

        Returns:
            Tuple of (ReturnType, constant_value if applicable, reasoning)
        """
        expr = return_expr.strip()

        # Check for string literal
        if (expr.startswith('"') and expr.endswith('"')) or \
           (expr.startswith("'") and expr.endswith("'")):
            return (ReturnType.CONSTANT, expr[1:-1], f"String literal: {expr}")

        # Check for numeric literal
        if re.match(r'^-?\d+(\.\d+)?[LlFfDd]?$', expr):
            return (ReturnType.CONSTANT, expr, f"Numeric literal: {expr}")

        # Check for boolean literal
        if expr in ('true', 'false'):
            return (ReturnType.CONSTANT, expr, f"Boolean literal: {expr}")

        # Check for null
        if expr == 'null':
            return (ReturnType.CONSTANT, 'null', "Null literal")

        # Check if it's a parameter
        if expr in parameters:
            return (ReturnType.PARAMETER, None, f"Returns parameter: {expr}")

        # Check if it's a simple field (this.xxx or just field name)
        if expr.startswith('this.') or re.match(r'^[a-z][a-zA-Z0-9_]*$', expr):
            # Check if it's actually a constant field
            const_match = re.search(
                rf'(?:final\s+)?(?:static\s+)?(?:\w+\s+)?{re.escape(expr.replace("this.", ""))}\s*=\s*([^;]+);',
                method_body
            )
            if const_match:
                init_value = const_match.group(1).strip()
                if init_value.startswith('"') or re.match(r'^-?\d+', init_value):
                    return (ReturnType.CONSTANT, init_value, f"Constant field: {expr}")

            return (ReturnType.FIELD, None, f"Returns field: {expr}")

        # Check for method call
        if '(' in expr:
            return (ReturnType.EXTERNAL_CALL, None, f"Returns method call result: {expr}")

        # Check for simple computation with constants
        if re.match(r'^[\d\s+\-*/()]+$', expr):
            try:
                result = eval(expr)
                return (ReturnType.CONSTANT, str(result), f"Constant expression: {expr} = {result}")
            except Exception:
                pass

        return (ReturnType.COMPUTED, None, f"Computed expression: {expr}")

    def _combine_results(
        self,
        results: List[Tuple[ReturnType, Optional[str], str]],
        return_statements: List[str]
    ) -> ReturnValueAnalysis:
        """Combine analysis results from multiple return statements"""

        # If all returns are constants with same value
        constants = [r for r in results if r[0] == ReturnType.CONSTANT]

        if len(constants) == len(results):
            # All returns are constants
            values = set(r[1] for r in constants)
            if len(values) == 1:
                return ReturnValueAnalysis(
                    return_type=ReturnType.CONSTANT,
                    constant_value=constants[0][1],
                    is_safe_source=True,
                    confidence=0.95,
                    reasoning=f"All return paths return constant: {constants[0][1]}",
                    all_return_statements=return_statements,
                )
            else:
                return ReturnValueAnalysis(
                    return_type=ReturnType.CONSTANT,
                    constant_value=None,
                    is_safe_source=True,
                    confidence=0.90,
                    reasoning=f"All return paths return constants: {values}",
                    all_return_statements=return_statements,
                )

        # If any return is from parameter (untrusted)
        param_returns = [r for r in results if r[0] == ReturnType.PARAMETER]
        if param_returns:
            return ReturnValueAnalysis(
                return_type=ReturnType.PARAMETER,
                is_safe_source=False,
                confidence=0.85,
                reasoning=f"Some return paths return method parameters: {[r[2] for r in param_returns]}",
                all_return_statements=return_statements,
            )

        # If any return is from external call
        external_returns = [r for r in results if r[0] == ReturnType.EXTERNAL_CALL]
        if external_returns:
            return ReturnValueAnalysis(
                return_type=ReturnType.EXTERNAL_CALL,
                is_safe_source=False,
                confidence=0.70,
                reasoning=f"Some return paths call external methods: {[r[2] for r in external_returns]}",
                all_return_statements=return_statements,
            )

        # Mixed or unknown
        return ReturnValueAnalysis(
            return_type=ReturnType.UNKNOWN,
            is_safe_source=False,
            confidence=0.50,
            reasoning=f"Mixed return types: {[r[0].value for r in results]}",
            all_return_statements=return_statements,
        )


# ============================================================================
# Constant Propagator
# ============================================================================

class ConstantPropagator:
    """Track constant values and propagate them through code"""

    def __init__(self):
        self.constants: Dict[str, ConstantValue] = {}

    def analyze(self, code: str, up_to_line: Optional[int] = None) -> Dict[str, ConstantValue]:
        """
        Analyze code and extract constant assignments.

        Args:
            code: Source code to analyze
            up_to_line: Only consider assignments before this line

        Returns:
            Dictionary mapping variable names to their constant values
        """
        self.constants = {}
        lines = code.split('\n')

        for i, line in enumerate(lines):
            line_num = i + 1

            if up_to_line and line_num >= up_to_line:
                break

            self._extract_constants_from_line(line, line_num)

        return self.constants

    def _extract_constants_from_line(self, line: str, line_num: int):
        """Extract constant assignments from a single line"""
        line = line.strip()

        # Skip comments
        if line.startswith('//') or line.startswith('/*'):
            return

        # Pattern: type var = literal; or var = literal;
        patterns = [
            # int x = 42;
            r'(?:final\s+)?(?:\w+\s+)?(\w+)\s*=\s*(-?\d+)\s*;',
            # String s = "value";
            r'(?:final\s+)?(?:\w+\s+)?(\w+)\s*=\s*"([^"]*)"\s*;',
            # boolean b = true;
            r'(?:final\s+)?(?:\w+\s+)?(\w+)\s*=\s*(true|false)\s*;',
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                var_name = match.group(1)
                value_str = match.group(2)

                # Determine type and parse value
                if value_str in ('true', 'false'):
                    value = value_str == 'true'
                    value_type = 'boolean'
                elif value_str.startswith('"') or not value_str.lstrip('-').isdigit():
                    if value_str.startswith('"'):
                        value = value_str
                    else:
                        value = value_str
                    value_type = 'string'
                else:
                    value = int(value_str)
                    value_type = 'int'

                self.constants[var_name] = ConstantValue(
                    value=value,
                    value_type=value_type,
                    line_number=line_num,
                    code=line,
                )
                break

    def get_value(self, var_name: str) -> Optional[Any]:
        """Get the constant value of a variable if known"""
        if var_name in self.constants:
            return self.constants[var_name].value
        return None


# ============================================================================
# Expression Evaluator
# ============================================================================

class ExpressionEvaluator:
    """Evaluate expressions with known constant values"""

    # Supported operators
    OPERATORS = {
        '+': operator.add,
        '-': operator.sub,
        '*': operator.mul,
        '/': operator.floordiv,
        '%': operator.mod,
        '>': operator.gt,
        '<': operator.lt,
        '>=': operator.ge,
        '<=': operator.le,
        '==': operator.eq,
        '!=': operator.ne,
        '&&': lambda a, b: a and b,
        '||': lambda a, b: a or b,
    }

    def __init__(self, constants: Dict[str, ConstantValue]):
        self.constants = constants

    def evaluate(self, expression: str) -> ConditionEvaluation:
        """
        Evaluate an expression given known constant values.

        Args:
            expression: Expression to evaluate (e.g., "x * 2 > limit")

        Returns:
            ConditionEvaluation with result
        """
        steps = []
        variables_used = {}

        # Substitute known constants
        expr = expression
        for var_name, const_val in self.constants.items():
            if var_name in expr:
                # Use word boundary to avoid partial matches
                pattern = rf'\b{re.escape(var_name)}\b'
                if re.search(pattern, expr):
                    expr = re.sub(pattern, str(const_val.value), expr)
                    variables_used[var_name] = const_val.value
                    steps.append(f"{var_name} = {const_val.value} (from line {const_val.line_number})")

        # Check if there are still unresolved variables
        remaining_vars = re.findall(r'\b[a-zA-Z_][a-zA-Z0-9_]*\b', expr)
        # Filter out Java keywords and known constants
        java_keywords = {'true', 'false', 'null', 'int', 'long', 'double', 'float', 'boolean', 'char', 'String'}
        remaining_vars = [v for v in remaining_vars if v not in java_keywords]

        if remaining_vars:
            return ConditionEvaluation(
                can_evaluate=False,
                reason=f"Unknown variables: {remaining_vars}",
                evaluation_steps=steps,
                variables_used=variables_used,
            )

        # Try to evaluate
        try:
            # Convert Java operators to Python
            py_expr = expr
            py_expr = py_expr.replace('&&', ' and ')
            py_expr = py_expr.replace('||', ' or ')
            py_expr = py_expr.replace('!', ' not ')

            # Evaluate
            result = eval(py_expr)

            # Record steps
            if expr != expression:
                steps.append(f"Substituted: {expression} → {expr}")

            # Add arithmetic steps for complex expressions
            if '+' in expr or '-' in expr or '*' in expr or '/' in expr:
                # Try to show intermediate results
                try:
                    # Find arithmetic part (before comparison)
                    arith_match = re.match(r'([^<>=!]+)', expr)
                    if arith_match:
                        arith_part = arith_match.group(1).strip()
                        if arith_part != str(result):
                            arith_result = eval(arith_part)
                            steps.append(f"Compute: {arith_part} = {arith_result}")
                except Exception:
                    pass

            steps.append(f"Evaluate: {expr} = {result}")

            return ConditionEvaluation(
                can_evaluate=True,
                result=bool(result) if isinstance(result, (bool, int)) else None,
                is_constant=True,
                evaluation_steps=steps,
                variables_used=variables_used,
                reason=f"Expression evaluates to constant: {result}",
            )

        except Exception as e:
            return ConditionEvaluation(
                can_evaluate=False,
                reason=f"Evaluation failed: {e}",
                evaluation_steps=steps,
                variables_used=variables_used,
            )


# ============================================================================
# Branch Analyzer
# ============================================================================

class BranchAnalyzer:
    """Analyze branch reachability based on condition evaluation"""

    def __init__(self):
        self.propagator = ConstantPropagator()

    def analyze(
        self,
        code: str,
        tainted_variables: List[str],
        sink_line: int
    ) -> List[BranchReachability]:
        """
        Analyze branches to find if tainted variables are in unreachable paths.

        Args:
            code: Source code
            tainted_variables: List of tainted variable names
            sink_line: Line number of the sink

        Returns:
            List of branch analyses with reachability info
        """
        results = []
        lines = code.split('\n')

        # First, collect constants
        self.propagator.analyze(code, up_to_line=sink_line)

        # Find if statements before sink line
        for i, line in enumerate(lines):
            line_num = i + 1

            if line_num >= sink_line:
                break

            # Look for if statements
            if_match = re.search(r'\bif\s*\(([^{]+)\)\s*\{?', line)
            if if_match:
                condition = if_match.group(1).strip()

                # Find the if-else structure
                branch_info = self._analyze_branch(
                    lines, i, condition, tainted_variables, sink_line
                )

                if branch_info:
                    results.append(branch_info)

        return results

    def _analyze_branch(
        self,
        lines: List[str],
        if_line_idx: int,
        condition: str,
        tainted_variables: List[str],
        _sink_line: int
    ) -> Optional[BranchReachability]:
        """Analyze a single if-else branch"""
        line_num = if_line_idx + 1

        # Evaluate condition
        evaluator = ExpressionEvaluator(self.propagator.constants)
        eval_result = evaluator.evaluate(condition)

        if not eval_result.can_evaluate or not eval_result.is_constant:
            return None  # Can't determine statically

        # Determine reachability
        then_reachable = eval_result.result is True or eval_result.result is None
        else_reachable = eval_result.result is False or eval_result.result is None

        if eval_result.result is True:
            then_reachable = True
            else_reachable = False
        elif eval_result.result is False:
            then_reachable = False
            else_reachable = True

        # Find tainted variable usage in each branch
        then_tainted = []
        else_tainted = []

        # Simple brace matching to find branch boundaries
        then_start, then_end, else_start, else_end = self._find_branch_boundaries(
            lines, if_line_idx
        )

        # Check which tainted vars are used in each branch
        for var in tainted_variables:
            pattern = rf'\b{re.escape(var)}\b'

            # Check then branch
            then_code = '\n'.join(lines[then_start:then_end])
            if re.search(pattern, then_code):
                then_tainted.append(var)

            # Check else branch
            if else_start is not None:
                else_code = '\n'.join(lines[else_start:else_end])
                if re.search(pattern, else_code):
                    else_tainted.append(var)

        # Determine which tainted vars are in unreachable branches
        tainted_in_unreachable = []
        if not then_reachable:
            tainted_in_unreachable.extend(then_tainted)
        if not else_reachable:
            tainted_in_unreachable.extend(else_tainted)

        # Build conclusion
        conclusion = ""
        if tainted_in_unreachable:
            unreachable_branch = "then" if not then_reachable else "else"
            conclusion = (
                f"Tainted variable(s) {tainted_in_unreachable} are used in "
                f"unreachable {unreachable_branch} branch (condition {condition} "
                f"is always {eval_result.result})"
            )

        return BranchReachability(
            condition_line=line_num,
            condition_code=condition,
            then_reachable=then_reachable,
            else_reachable=else_reachable,
            tainted_vars_in_then=then_tainted,
            tainted_vars_in_else=else_tainted,
            tainted_in_unreachable=tainted_in_unreachable,
            conclusion=conclusion,
        )

    def _find_branch_boundaries(
        self,
        lines: List[str],
        if_line_idx: int
    ) -> Tuple[int, int, Optional[int], Optional[int]]:
        """Find the line boundaries of then and else branches"""
        then_start = if_line_idx
        then_end = if_line_idx + 1
        else_start = None
        else_end = None

        if_line = lines[if_line_idx]

        # Check for if statement without braces
        # Need to handle nested parentheses in condition
        def find_condition_end(line: str) -> int:
            """Find the end of if condition, handling nested parens"""
            if_match = re.search(r'if\s*\(', line)
            if not if_match:
                return -1

            start = if_match.end() - 1  # Position of first '('
            paren_count = 0
            for i in range(start, len(line)):
                if line[i] == '(':
                    paren_count += 1
                elif line[i] == ')':
                    paren_count -= 1
                    if paren_count == 0:
                        return i
            return -1

        cond_end = find_condition_end(if_line)

        if cond_end != -1:
            after_cond = if_line[cond_end + 1:].strip()

            # Check for single-line if-else on same line
            # Pattern: if (...) statement; else statement;
            if 'else' in after_cond and ';' in after_cond.split('else')[0]:
                then_start = if_line_idx
                then_end = if_line_idx + 1
                else_start = if_line_idx
                else_end = if_line_idx + 1
                return then_start, then_end, else_start, else_end

            # Check for if with statement (no brace) - else may be on next line
            # Pattern: if (...) statement;
            if not after_cond.startswith('{') and ';' in after_cond:
                then_start = if_line_idx
                then_end = if_line_idx + 1

                # Check next line for else
                if if_line_idx + 1 < len(lines):
                    next_line = lines[if_line_idx + 1].strip()
                    if next_line.startswith('else'):
                        else_start = if_line_idx + 1
                        # Find else end
                        if '{' not in next_line:
                            # Single-line else
                            else_end = if_line_idx + 2
                        else:
                            # Else with braces
                            brace_count = next_line.count('{') - next_line.count('}')
                            else_end = if_line_idx + 2
                            for i in range(if_line_idx + 2, len(lines)):
                                brace_count += lines[i].count('{') - lines[i].count('}')
                                if brace_count == 0:
                                    else_end = i + 1
                                    break

                return then_start, then_end, else_start, else_end

        # Fallback for a simple single-line check
        no_brace_then = re.search(r'if\s*\([^()]+\)\s*\w+[^{]*;', if_line)
        if no_brace_then:
            then_start = if_line_idx
            then_end = if_line_idx + 1

            # Check next line for else
            if if_line_idx + 1 < len(lines):
                next_line = lines[if_line_idx + 1]
                if next_line.strip().startswith('else'):
                    else_start = if_line_idx + 1
                    # Find else end
                    if '{' not in next_line:
                        # Single-line else
                        else_end = if_line_idx + 2
                    else:
                        # Else with braces
                        brace_count = next_line.count('{') - next_line.count('}')
                        else_end = if_line_idx + 2
                        for i in range(if_line_idx + 2, len(lines)):
                            brace_count += lines[i].count('{') - lines[i].count('}')
                            if brace_count == 0:
                                else_end = i + 1
                                break

            return then_start, then_end, else_start, else_end

        # Standard braced if-else
        brace_count = 0
        in_then = True
        found_then_start = False

        for i in range(if_line_idx, len(lines)):
            line = lines[i]

            for c in line:
                if c == '{':
                    brace_count += 1
                    if not found_then_start:
                        found_then_start = True
                        then_start = i
                elif c == '}':
                    brace_count -= 1
                    if brace_count == 0 and in_then:
                        then_end = i + 1
                        # Check for else
                        rest = ''.join(lines[i:min(i+2, len(lines))])
                        if 'else' in rest:
                            else_match = re.search(r'else\s*\{?', rest)
                            if else_match:
                                in_then = False
                                else_start = i
                                brace_count = 0  # Reset for else
                        else:
                            break
                    elif brace_count == 0 and not in_then:
                        else_end = i + 1
                        break

            if brace_count == 0 and then_end > then_start:
                if else_start is None or else_end is not None:
                    break

        return then_start, then_end, else_start, else_end


# ============================================================================
# Main FP Detection Class
# ============================================================================

class FPDetector:
    """
    Main class for false positive detection.

    Combines method resolution, return value analysis, and path feasibility
    to detect false positives that static analysis misses.
    """

    def __init__(self, project_root: str):
        self.project_root = project_root
        self.method_resolver = MethodResolver(project_root)
        self.return_analyzer = ReturnValueAnalyzer()
        self.branch_analyzer = BranchAnalyzer()

    def analyze_method_call(
        self,
        method_call: str,
        caller_file: str,
        caller_content: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Analyze a method call to determine if it's a safe source.

        Returns dict with:
        - found: bool - whether method was found
        - method_def: MethodDefinition if found
        - return_analysis: ReturnValueAnalysis
        - is_safe_source: bool
        """
        # Resolve method
        method_def = self.method_resolver.resolve_method_call(
            method_call, caller_file, caller_content
        )

        if not method_def:
            return {
                'found': False,
                'reason': f"Could not resolve method: {method_call}",
                'is_safe_source': False,
            }

        # Analyze return value
        return_analysis = self.return_analyzer.analyze(method_def)

        return {
            'found': True,
            'method_def': method_def,
            'return_analysis': return_analysis,
            'is_safe_source': return_analysis.is_safe_source,
            'confidence': return_analysis.confidence,
            'reasoning': return_analysis.reasoning,
        }

    def analyze_path_feasibility(
        self,
        code: str,
        tainted_variables: List[str],
        sink_line: int
    ) -> Dict[str, Any]:
        """
        Analyze if tainted data can actually reach the sink.

        Returns dict with:
        - has_infeasible_path: bool
        - unreachable_tainted: List of tainted vars in unreachable paths
        - branch_analyses: List of branch analysis results
        """
        branch_results = self.branch_analyzer.analyze(
            code, tainted_variables, sink_line
        )

        # Collect all tainted vars in unreachable paths
        unreachable_tainted = set()
        for br in branch_results:
            unreachable_tainted.update(br.tainted_in_unreachable)

        has_infeasible = len(unreachable_tainted) > 0

        return {
            'has_infeasible_path': has_infeasible,
            'unreachable_tainted': list(unreachable_tainted),
            'branch_analyses': branch_results,
            'conclusion': (
                f"Tainted variables {list(unreachable_tainted)} are in unreachable code paths"
                if has_infeasible else "All tainted paths appear reachable"
            ),
        }
