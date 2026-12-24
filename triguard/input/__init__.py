"""TriGuard input layer.

Public API:
- Report parsing: `SASTReportParser`, `Alert`
- Rule context: `RuleExtractor`, `Intent`, `Mechanism`
- Code observation: `CodeContextExtractor`, `Observation`
- AST slicing: `make_slicer`, `JavaASTSlicer`
- Language helpers: `detect_language`, `code_fence`, `glob_for_language`,
  `SUPPORTED_LANGUAGES`
"""
from pathlib import Path
from typing import Optional

from .report_parser import SASTReportParser, Alert
from .rule_extractor import RuleExtractor, Intent, Mechanism
from .code_extractor import CodeContextExtractor, Observation
from .ast_slicer import (
    JavaASTSlicer,
    SliceResult,
    SliceNode,
    SliceDirection,
    SecurityPattern,
    BoundaryMarker,
    BoundaryType,
    MethodSignature,
    CallSite,
    TREE_SITTER_AVAILABLE,
)

# ---------------------------------------------------------------------------
# Language helpers: single source of truth for tools.py and code_extractor.py
# ---------------------------------------------------------------------------

SUPPORTED_LANGUAGES = frozenset({"java"})

_EXT_LANGUAGE = {
    ".java": "java",
}

# Default file glob used by search_codebase and config discovery.
_GLOBS = {
    "java": "**/*.java",
}


def detect_language(file_path: str, fallback: Optional[str] = None) -> str:
    """Best-effort language detection.

    Precedence:
    1. Explicit `fallback` (e.g. `ctx.language`) wins.
    2. File extension (`.java` → java).
    3. Default to `'java'`.
    """
    if fallback:
        return fallback.lower()
    return _EXT_LANGUAGE.get(Path(file_path).suffix.lower(), "java")


def make_slicer(
    language: str,
    **kwargs,
) -> Optional[JavaASTSlicer]:
    """Build the AST slicer for `language`.

    Returns `None` when:
    - `language` is not in `SUPPORTED_LANGUAGES`, or
    - the underlying tree-sitter grammar is not installed.
    """
    lang = (language or "").lower()
    if lang == "java" and TREE_SITTER_AVAILABLE:
        return JavaASTSlicer(**kwargs)
    return None


def code_fence(language: str) -> str:
    """Return the Markdown code-fence label for `language`."""
    lang = (language or "").lower()
    return lang if lang in SUPPORTED_LANGUAGES else "text"


def glob_for_language(language: str) -> str:
    """Default source-file glob for `language`."""
    return _GLOBS.get((language or "").lower(), "**/*")


__all__ = [
    # Report parsing
    "SASTReportParser", "Alert",
    # Rule context
    "RuleExtractor", "Intent", "Mechanism",
    # Code observation
    "CodeContextExtractor", "Observation",
    # AST slicer
    "JavaASTSlicer",
    "SliceResult", "SliceNode", "SliceDirection",
    "BoundaryMarker", "BoundaryType",
    "SecurityPattern", "MethodSignature", "CallSite",
    # Language helpers (single source of truth)
    "make_slicer", "detect_language", "code_fence", "glob_for_language",
    "SUPPORTED_LANGUAGES",
]
