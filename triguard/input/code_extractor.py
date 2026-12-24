"""
Code Context Extractor - Extract context information from code under test

Use AST-based slicing for precise dataflow analysis:
- Backward slice: Track variable sources (source → sink)
- Forward slice: Track variable usage (sink → usage)
- Security pattern detection: sanitizer, validator, PreparedStatement, etc.
"""
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from pathlib import Path
import re

# AST slicers and Slice* dataclasses come from the input package, which is
# also where the language helpers live.
from .ast_slicer import SliceResult, SliceDirection, SecurityPattern


def _build_slicer(language: str):
    """Lazy slicer factory: imports the package-level `make_slicer` only when
    called so this module can still be imported during package init."""
    from . import make_slicer  # local import to avoid circular at package init
    return make_slicer(language)


@dataclass
class Observation:
    """
    Observation (O)
    Represents code semantics observed at the reported location

    Contains:
    - Basic code context
    - AST-based precise slicing (backward + forward)
    - Security pattern detection results
    - Cross-function call information
    """
    file_path: str
    line_number: int
    source_code: str                    # Relevant source code snippet
    sink_code: str                      # Sink point code
    dataflow_slice: str                 # Dataflow slice (fallback when AST not available)
    control_flow_context: str           # Control flow context
    variable_definitions: Dict[str, str] = field(default_factory=dict)  # Variable definitions
    method_context: str = ""            # Method context
    class_context: str = ""             # Class context
    language: str = "java"              # Source language (java, cpp, c)

    # AST-based precise slicing results
    slice_result: Optional[SliceResult] = None
    security_patterns: List[SecurityPattern] = field(default_factory=list)

    # Analyzer-reported source -> sink path (e.g. SARIF codeFlows), possibly across files.
    analyzer_path: str = ""

    def to_prompt_context(self) -> str:
        """Convert to prompt context"""
        lang = self.language if self.language else "java"
        parts = [f"""
## Code Observation
- File: {self.file_path}
- Line: {self.line_number}

### Sink Location Code:
```{lang}
{self.sink_code}
```"""]

        # Prefer AST slice results
        if self.slice_result and (self.slice_result.backward_slice or self.slice_result.forward_slice):
            parts.append(f"""
### Precise Dataflow Analysis:
{self.slice_result.to_prompt_context()}""")
        else:
            # Fallback: use traditional dataflow slice
            parts.append(f"""
### Dataflow Slice (Source → Sink):
```{lang}
{self.dataflow_slice}
```""")
        
        if self.analyzer_path:
            parts.append(f"""
### Analyzer-Reported Path (SOURCE -> SINK, may span files; verify each step, do not trust it blindly):
```
{self.analyzer_path}
```""")

        # Security pattern detection
        if self.security_patterns:
            parts.append("\n### Security Patterns Detected:")
            for pattern in self.security_patterns:
                parts.append(f"- [{pattern.pattern_type.upper()}] Line {pattern.line_number}: {pattern.description}")
                parts.append(f"  `{pattern.code.strip()}`")
        
        parts.append(f"""
### Control Flow Context:
```
{self.control_flow_context}
```

### Variable Definitions:
{self._format_variable_definitions()}

### Full Method Context:
```{lang}
{self.method_context}
```""")

        return '\n'.join(parts)
    
    def _format_variable_definitions(self) -> str:
        if not self.variable_definitions:
            return "No variable definitions extracted"

        lines = []
        for var, definition in self.variable_definitions.items():
            lines.append(f"- {var}: {definition}")
        return '\n'.join(lines)


class CodeContextExtractor:
    """
    Code context extractor

    Extract context information from alert locations in source code:
    - Dataflow slicing (AST-based backward + forward)
    - Control flow context
    - Variable definitions
    - Method/class context
    - Security pattern detection

    Supports multiple languages: Java, C/C++.
    """

    # Languages this extractor understands. Java has a tree-sitter AST
    # slicer; C/C++ use regex + brace-matching fallbacks (no grammar wired in).
    SUPPORTED_LANGUAGES = frozenset({"java", "cpp", "c"})

    # File-extension -> language map (used by detect_language()).
    _EXT_LANGUAGE = {
        ".java": "java",
        ".c": "c",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".cxx": "cpp",
        ".c++": "cpp",
        ".h": "cpp",
        ".hpp": "cpp",
        ".hh": "cpp",
        ".hxx": "cpp",
    }

    @classmethod
    def detect_language(cls, file_path: str, fallback: str = "java") -> str:
        """Best-effort language from a file extension (cpp/c aware)."""
        suffix = Path(file_path).suffix.lower()
        return cls._EXT_LANGUAGE.get(suffix, (fallback or "java").lower())

    def __init__(self, context_lines: int = 20, use_ast: bool = True, language: str = "java"):
        """Initialize extractor.

        Args:
            context_lines: Number of context lines.
            use_ast: Whether to use AST-based slicing (requires tree-sitter).
            language: Target language (`'java'`, `'cpp'`/`'c'`).
        """
        self.context_lines = context_lines
        self.language = language.lower()
        self.use_ast = use_ast

        # Build the slicer via the canonical factory; returns `None` if the
        # requested tree-sitter grammar is unavailable, in which case the
        # extractor degrades to regex-only paths.
        self.slicer = None
        if self.use_ast:
            try:
                self.slicer = _build_slicer(self.language)
                if self.slicer is None:
                    # No AST slicer for this language: fall back to regex
                    self.use_ast = False
            except Exception as e:
                print(f"Warning: Failed to initialize {self.language} AST slicer: {e}")
                self.slicer = None
                self.use_ast = False
    
    def extract_observation(self, alert, project_root: str) -> Observation:
        """
        Extract code observation at alert location
        
        Args:
            alert: Alert object
            project_root: Project root directory

        Returns:
            Observation object containing precise AST slicing and security pattern detection
        """
        # Per-warning source-root override: the Infer combined report tags each
        # warning with its own `project_source_root`, and its `file` paths are
        # relative to THAT root (not the shared parent passed as project_root).
        # Honor it so multi-project C/C++ reports resolve to the right tree.
        effective_root = project_root
        meta = getattr(alert, 'rule_metadata', None) or getattr(alert, 'metadata', None)
        if isinstance(meta, dict):
            psr = meta.get('project_source_root')
            if psr:
                effective_root = psr

        # Build full file path
        file_path = self._resolve_file_path(alert.file_path, effective_root)
        
        if not file_path.exists():
            return self._create_empty_observation(alert)
        
        # Read source file
        source_content = file_path.read_text(encoding='utf-8')
        source_lines = source_content.split('\n')
        
        # Extract sink window + control-flow / variable contexts (regex-cheap, language-aware)
        sink_code = self._extract_sink_code(source_lines, alert.line_number)
        control_flow = self._extract_control_flow(source_lines, alert.line_number)
        variable_defs = self._extract_variable_definitions(source_lines, alert.line_number)

        # Full source code context window
        start_line = max(0, alert.line_number - self.context_lines)
        end_line = min(len(source_lines), alert.line_number + self.context_lines)
        source_code = '\n'.join(source_lines[start_line:end_line])

        # AST-based precise slicing (sets the canonical MethodSignature).
        slice_result = None
        security_patterns = []
        if self.slicer:
            try:
                slice_result = self.slicer.slice(
                    source_content,
                    alert.line_number,
                    direction=SliceDirection.BOTH
                )
                security_patterns = slice_result.security_patterns
            except Exception as e:
                print(f"Warning: AST slicing failed for {alert.file_path}:{alert.line_number}: {e}")

        # Method context: prefer the slicer's MethodSignature; regex is a fallback.
        # For C/C++, pass the tool-reported procedure start line as a hint.
        method_start_hint = 0
        if isinstance(meta, dict):
            try:
                method_start_hint = int(meta.get('procedure_start_line', 0) or 0)
            except (TypeError, ValueError):
                method_start_hint = 0
        method_context = self._extract_method_context(
            source_lines, alert.line_number, slice_result=slice_result,
            method_start_hint=method_start_hint,
        )
        
        # Traditional dataflow slice (as fallback or supplement)
        dataflow_slice = self._extract_dataflow_slice(source_lines, alert, project_root)
        
        return Observation(
            file_path=str(alert.file_path),
            line_number=alert.line_number,
            source_code=source_code,
            sink_code=sink_code,
            dataflow_slice=dataflow_slice,
            control_flow_context=control_flow,
            variable_definitions=variable_defs,
            method_context=method_context,
            language=self.language,
            slice_result=slice_result,
            security_patterns=security_patterns,
            # When the analyzer supplied a path, always show it (the fallback slice above is
            # only rendered when AST slicing fails).
            analyzer_path=dataflow_slice if getattr(alert, 'dataflow_path', None) else "",
        )

    def _resolve_file_path(self, file_path: str, project_root: str) -> Path:
        """
        Resolve file path relative to project root.

        Args:
            file_path: File path (absolute or relative)
            project_root: Project root directory

        Returns:
            Resolved Path object
        """
        # Remove URI prefix if present
        if file_path.startswith('file://'):
            file_path = file_path[7:]

        path = Path(file_path)

        # If absolute and exists, return directly
        if path.is_absolute():
            return path

        # Resolve relative to project root
        return Path(project_root) / file_path
    
    def _extract_sink_code(self, lines: List[str], line_number: int) -> str:
        """Extract sink point code"""
        if line_number <= 0 or line_number > len(lines):
            return ""
        
        # Get sink line and surrounding lines
        start = max(0, line_number - 3)
        end = min(len(lines), line_number + 2)
        
        result = []
        for i in range(start, end):
            prefix = ">>> " if i == line_number - 1 else "    "
            result.append(f"{prefix}{i+1}: {lines[i]}")
        
        return '\n'.join(result)
    
    def _extract_dataflow_slice(self, lines: List[str], alert, project_root: Optional[str] = None) -> str:
        """Extract dataflow slice (including CodeQL identified source/sink information)"""
        slice_parts = []
        
        # 1. Extract CodeQL marked source/sink information from SARIF raw_data codeFlows
        raw_data = getattr(alert, 'raw_data', None)
        if raw_data:
            code_flows = raw_data.get('codeFlows', [])
            if code_flows:
                for code_flow in code_flows:
                    thread_flows = code_flow.get('threadFlows', [])
                    for thread_flow in thread_flows:
                        locations = thread_flow.get('locations', [])
                        for loc in locations:
                            loc_obj = loc.get('location', {})
                            taxa = loc.get('taxa', [])
                            
                            # Extract CodeQL DataflowRole markers
                            for taxon in taxa:
                                props = taxon.get('properties', {})
                                role = props.get('CodeQL/DataflowRole', '')
                                msg = loc_obj.get('message', {}).get('text', '')
                                
                                if role == 'source' and msg:
                                    slice_parts.append(f"[SOURCE] {msg}")
                                elif role == 'sink' and msg:
                                    slice_parts.append(f"[SINK] {msg}")
                                elif role == 'step' and msg:
                                    slice_parts.append(f"[STEP] {msg}")
        
        # 2. Extract location information from alert.dataflow_path. Steps are either
        #    Location objects (line_number, same file) or SARIF-derived dicts
        #    {file, line, message}; the latter can span files, so each step's line is
        #    read from its own file (the analyzer's source -> sink path, incl. entry point).
        if alert.dataflow_path:
            file_cache = {}
            n = len(alert.dataflow_path)
            for i, loc in enumerate(alert.dataflow_path):
                label = "SOURCE" if i == 0 else ("SINK" if i == n - 1 else f"STEP {i}")
                if isinstance(loc, dict):
                    f, ln, msg = loc.get('file', ''), int(loc.get('line') or 0), loc.get('message', '')
                    if f not in file_cache:
                        try:
                            file_cache[f] = (Path(project_root) / f).read_text(errors='replace').splitlines() \
                                if project_root and f else []
                        except OSError:
                            file_cache[f] = []
                    src = file_cache[f]
                    code = src[ln - 1].strip() if 0 < ln <= len(src) else ""
                    slice_parts.append(f"[{label}] {f}:{ln}: {code}" + (f"   // {msg}" if msg else ""))
                elif loc.line_number > 0 and loc.line_number <= len(lines):
                    line_content = lines[loc.line_number - 1].strip()
                    slice_parts.append(f"[{label}] Line {loc.line_number}: {line_content}")
        
        # 3. If nothing extracted, try to infer from code
        if not slice_parts:
            return self._infer_dataflow_slice(lines, alert.line_number)
        
        return '\n'.join(slice_parts)
    
    # Language-specific identifiers to exclude when scanning for "variable names"
    # at the textual / regex layer. JavaASTSlicer already does this correctly via tree-sitter; these
    # tables are only used in regex fallback paths.
    _JAVA_RESERVED = frozenset({
        'if', 'else', 'for', 'while', 'return', 'new', 'null', 'true', 'false',
        'String', 'int', 'boolean', 'long', 'double', 'float', 'short', 'byte',
        'char', 'void', 'public', 'private', 'protected', 'static', 'final',
        'class', 'extends', 'implements', 'this', 'super', 'throw', 'throws',
        'try', 'catch', 'finally', 'switch', 'case', 'default', 'break',
        'continue', 'instanceof', 'package', 'import', 'interface', 'enum',
        'abstract', 'volatile', 'synchronized', 'transient', 'native',
    })
    # C / C++ reserved words + common standard types. Used by the regex
    # fallbacks (no tree-sitter C/C++ grammar is wired in), so this only needs
    # to filter the obvious keywords/types out of "variable name" scans.
    _CPP_RESERVED = frozenset({
        # control flow / statements
        'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default',
        'break', 'continue', 'return', 'goto',
        # storage / qualifiers / specifiers
        'const', 'static', 'extern', 'register', 'volatile', 'inline',
        'restrict', 'auto', 'typedef', 'sizeof', 'alignof', 'alignas',
        'constexpr', 'consteval', 'constinit', 'mutable', 'thread_local',
        # types
        'void', 'bool', 'char', 'short', 'int', 'long', 'float', 'double',
        'signed', 'unsigned', 'wchar_t', 'char8_t', 'char16_t', 'char32_t',
        'size_t', 'ssize_t', 'ptrdiff_t', 'intptr_t', 'uintptr_t',
        'int8_t', 'int16_t', 'int32_t', 'int64_t',
        'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'nullptr_t',
        # aggregates / OO
        'struct', 'union', 'enum', 'class', 'namespace', 'template',
        'typename', 'public', 'private', 'protected', 'virtual', 'override',
        'final', 'friend', 'explicit', 'operator', 'using', 'this',
        'new', 'delete', 'try', 'catch', 'throw', 'noexcept',
        # literals / values
        'true', 'false', 'nullptr', 'NULL',
        # common std/casts
        'static_cast', 'dynamic_cast', 'reinterpret_cast', 'const_cast',
    })

    def _reserved_keywords(self) -> frozenset:
        """Language-specific reserved-word set used by regex fallbacks."""
        if self.language in ('cpp', 'c'):
            return self._CPP_RESERVED
        return self._JAVA_RESERVED

    def _infer_dataflow_slice(self, lines: List[str], sink_line: int) -> str:
        """Infer dataflow slice from code (regex fallback when AST unavailable)."""
        if sink_line <= 0 or sink_line > len(lines):
            return "Cannot infer dataflow"

        sink_code = lines[sink_line - 1]
        var_pattern = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b')
        variables = set(var_pattern.findall(sink_code)) - self._reserved_keywords()

        slice_parts = []
        for i in range(sink_line - 2, max(0, sink_line - 50), -1):
            line = lines[i]
            for var in variables:
                if re.search(rf'\b{var}\s*=', line) or re.search(rf'{var}\s*\(', line):
                    slice_parts.insert(0, f"Line {i+1}: {line.strip()}")
                    break

        slice_parts.append(f"[SINK] Line {sink_line}: {sink_code.strip()}")
        return '\n'.join(slice_parts)
    
    def _extract_control_flow(self, lines: List[str], line_number: int) -> str:
        """Extract control flow context"""
        if line_number <= 0:
            return ""
        
        control_structures = []

        # Search upward for control structures
        for i in range(line_number - 1, max(0, line_number - 100), -1):
            line = lines[i]
            stripped = line.strip()
            
            # Detect control structures
            if re.match(r'^(if|else if|else|for|while|switch|try|catch)\s*[\(\{]?', stripped):
                indent = len(line) - len(line.lstrip())
                control_structures.insert(0, f"Line {i+1} (indent {indent}): {stripped}")
        
        if not control_structures:
            return "No enclosing control structures found"
        
        return '\n'.join(control_structures)
    
    def _extract_variable_definitions(self, lines: List[str], line_number: int) -> Dict[str, str]:
        """Extract variable definitions (regex fallback, language-aware)."""
        if line_number <= 0 or line_number > len(lines):
            return {}

        sink_line = lines[line_number - 1]
        var_pattern = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b')
        variables = set(var_pattern.findall(sink_line)) - self._reserved_keywords()

        definitions = {}
        for var in variables:
            for i in range(line_number - 2, max(0, line_number - 100), -1):
                line = lines[i]
                # Match assignment ("var = ...") or declaration ("Type var [=;]")
                if re.search(rf'\b{var}\s*=', line) or re.search(rf'\w+\s+{var}\s*[=;]', line):
                    definitions[var] = f"Line {i+1}: {line.strip()}"
                    break
        return definitions
    
    # Java method-declaration regex (modifier? returnType name (params))
    _JAVA_METHOD_RE = re.compile(
        r'\s*(public|private|protected)?\s*(static)?\s*\w+\s+\w+\s*\([^)]*\)\s*(throws\s+[\w,\s]+)?\s*\{?'
    )
    # C/C++ function-name line: `... name(` where the `(` opens the parameter
    # list. Matches whether or not the return type sits on the same line (K&R /
    # GNU style often put `static int` on its own line above the name). The
    # name is the last identifier before the `(`.
    _CPP_NAME_LINE_RE = re.compile(
        r'^\s*(?:[\w:<>,~\s\*&]*?[\s\*&])?'           # optional return type/qualifiers
        r'([A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*)'         # function name (maybe Class::name)
        r'\s*\('                                       # start of parameter list
    )
    # Lines that look like a header but are really control flow / not a function.
    _CPP_NON_METHOD = re.compile(
        r'^\s*(if|else|else\s+if|for|while|switch|catch|return|case|do|sizeof|'
        r'typedef|using|namespace|template|__attribute__)\b'
    )

    def _extract_method_context(
        self,
        lines: List[str],
        line_number: int,
        slice_result: Optional[SliceResult] = None,
        method_start_hint: int = 0,
    ) -> str:
        """Extract enclosing function/method body.

        Preferred path: use `slice_result.method_context` if available
        (AST-derived, robust). Regex + brace matching is the fallback.
        `method_start_hint` (1-based) is the tool-reported procedure start
        line, used by the C/C++ path when present.
        """
        if line_number <= 0:
            return ""

        # Preferred: use the slicer's MethodSignature for precise bounds.
        if (slice_result is not None
                and slice_result.method_context is not None
                and slice_result.method_context.start_line > 0):
            ms = slice_result.method_context
            start = max(0, ms.start_line - 1)
            end = min(len(lines), ms.end_line)
            return '\n'.join(lines[start:end])

        # C/C++ has no tree-sitter slicer wired in, so use a dedicated
        # header-scan + brace-match that rejects control-flow lines (an
        # `else if (...)` must NOT be taken as a function header).
        if self.language in ("cpp", "c"):
            return self._extract_cpp_method_context(
                lines, line_number, method_start_hint=method_start_hint
            )

        method_start = None
        for i in range(line_number - 1, max(0, line_number - 400), -1):
            if self._JAVA_METHOD_RE.match(lines[i]):
                method_start = i
                break

        if method_start is None:
            return "Method context not found"

        # Brace matching: only start counting once we see the first '{'
        # (headers can span multiple lines).
        brace_count = 0
        body_started = False
        method_end = min(len(lines), line_number + 300)

        for i in range(method_start, min(len(lines), line_number + 400)):
            open_count = lines[i].count('{')
            close_count = lines[i].count('}')
            if open_count:
                body_started = True
            brace_count += open_count - close_count
            if body_started and brace_count <= 0:
                method_end = i + 1
                break

        return '\n'.join(lines[method_start:min(method_end, len(lines))])

    def _extract_cpp_method_context(
        self, lines: List[str], line_number: int, method_start_hint: int = 0
    ) -> str:
        """Bound the enclosing C/C++ function around `line_number`.

        No AST grammar is wired in for C/C++, so this is a heuristic slicer:

        1. If the tool reported a `procedure_start_line` (`method_start_hint`,
           1-based), trust it as the function header (Infer's own boundary).
        2. Otherwise scan upward for the nearest function-NAME line (`name(`)
           that is NOT a control-flow statement (`if`/`else if`/`for`/...,
           see `_CPP_NON_METHOD`). C return types
           often sit on the line ABOVE the name (`static int\nfoo(...)`), so we
           also include a preceding return-type/qualifier line.

        Then brace-match forward (handling multi-line parameter lists, where the
        opening `{` lands several lines after the header) to find the close `}`.
        """
        method_start = None

        if method_start_hint and 0 < method_start_hint <= len(lines):
            method_start = method_start_hint - 1
        else:
            for i in range(line_number - 1, max(0, line_number - 800), -1):
                line = lines[i]
                if not line.strip():
                    continue
                if self._CPP_NON_METHOD.match(line):
                    continue
                if self._CPP_NAME_LINE_RE.match(line):
                    method_start = i
                    break

            if method_start is None:
                return "Method context not found"

            # Include a preceding return-type / qualifier line (e.g. a lone
            # `static int` above the `name(...)` line) so the header is complete.
            j = method_start - 1
            while j >= 0:
                prev = lines[j].strip()
                if not prev:
                    break
                if (prev.endswith((';', '}', '{', ')'))
                        or prev.startswith(('//', '/*', '*', '#'))
                        or self._CPP_NON_METHOD.match(lines[j])):
                    break
                # A bare type/qualifier line (no statement terminator) belongs
                # to this header; pull it in and keep looking upward.
                method_start = j
                j -= 1

        # Brace matching from the header. Start counting once the first '{'
        # appears; the brace can sit lines after a multi-line parameter list.
        brace_count = 0
        body_started = False
        method_end = min(len(lines), line_number + 400)

        for i in range(method_start, min(len(lines), line_number + 800)):
            open_count = lines[i].count('{')
            close_count = lines[i].count('}')
            if open_count:
                body_started = True
            brace_count += open_count - close_count
            if body_started and brace_count <= 0:
                method_end = i + 1
                break

        return '\n'.join(lines[method_start:min(method_end, len(lines))])

    def _create_empty_observation(self, alert) -> Observation:
        """Create empty observation object"""
        return Observation(
            file_path=alert.file_path,
            line_number=alert.line_number,
            source_code="Source file not found",
            sink_code="",
            dataflow_slice="",
            control_flow_context="",
            slice_result=None,
            security_patterns=[]
        )
