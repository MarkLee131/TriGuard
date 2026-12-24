"""
Java source access for BugLens (replaces helper/get_func_def.py + helper/codequery.py).

Original BugLens reads C functions by scanning for brace-delimited definitions and
resolves symbols (functions, structs, globals, macros) with a codequery index over
the kernel tree. Here the same operations are served from a tree-sitter Java index:

    read_func / read_func_first_part / read_line   -> enclosing method text
    need_func_def        -> method definitions by name
    need_class_def       -> class declaration (fields + method signatures), the
                            Java counterpart of a struct definition
    need_field_def       -> field / constant declaration, the counterpart of a
                            global variable or macro definition

Symbol lookup searches the file of the current alert first, then the shared
(non-testcode) sources, mirroring codequery's project-wide scope without pulling in
unrelated OWASP test cases.
"""

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import tree_sitter_java as tsj
from tree_sitter import Language, Parser

JAVA = Language(tsj.language())

UNSUPPORTED_MSG = "// source code not available\n"

_METHOD_TYPES = ("method_declaration", "constructor_declaration")
_CLASS_TYPES = ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration")
_MEMBER_SIGNATURE_TYPES = _METHOD_TYPES


@dataclass
class Symbol:
    name: str
    kind: str          # method | class | field
    file: str          # path relative to project root
    start: int         # 1-indexed, inclusive
    end: int           # 1-indexed, inclusive
    node: Any


class JavaFile:
    def __init__(self, rel_path: str, abs_path: Path):
        self.rel_path = rel_path
        self.source = abs_path.read_bytes()
        self.lines = self.source.decode("utf-8", errors="ignore").split("\n")
        tree = Parser(JAVA).parse(self.source)
        self.methods: List[Symbol] = []
        self.classes: List[Symbol] = []
        self.fields: List[Symbol] = []
        self._walk(tree.root_node)

    def _walk(self, node):
        t = node.type
        if t in _METHOD_TYPES or t in _CLASS_TYPES:
            name = node.child_by_field_name("name")
            sym = Symbol(name.text.decode() if name else "", "method" if t in _METHOD_TYPES else "class",
                         self.rel_path, node.start_point[0] + 1, node.end_point[0] + 1, node)
            (self.methods if t in _METHOD_TYPES else self.classes).append(sym)
        elif t in ("field_declaration", "constant_declaration"):
            for decl in node.children_by_field_name("declarator"):
                name = decl.child_by_field_name("name")
                if name is not None:
                    self.fields.append(Symbol(name.text.decode(), "field", self.rel_path,
                                              node.start_point[0] + 1, node.end_point[0] + 1, node))
        for child in node.children:
            self._walk(child)

    def text(self, start: int, end: int) -> str:
        return "\n".join(self.lines[start - 1:end])

    def enclosing_method(self, line: int) -> Optional[Symbol]:
        best = None
        for m in self.methods:
            if m.start <= line <= m.end and (best is None or m.start >= best.start):
                best = m
        return best

    def class_summary(self, cls: Symbol) -> str:
        """Class header, fields and member signatures (bodies elided)."""
        out = []
        body = cls.node.child_by_field_name("body")
        header_end = body.start_point[0] + 1 if body is not None else cls.start
        out.append(self.text(cls.start, header_end))
        if body is not None:
            for child in body.named_children:
                if child.type in ("field_declaration", "constant_declaration", "enum_constant"):
                    out.append(self.text(child.start_point[0] + 1, child.end_point[0] + 1))
                elif child.type in _MEMBER_SIGNATURE_TYPES:
                    child_body = child.child_by_field_name("body")
                    sig_end = child_body.start_point[0] + 1 if child_body is not None else child.end_point[0] + 1
                    sig = self.text(child.start_point[0] + 1, sig_end).rstrip()
                    if sig.endswith("{"):
                        sig = sig[:-1].rstrip()
                    out.append(sig + " { ... }")
                elif child.type in _CLASS_TYPES:
                    name = child.child_by_field_name("name")
                    out.append(f"    // nested type {name.text.decode() if name else ''} (request need_class_def for details)")
        out.append("}")
        return "\n".join(out)


class JavaProject:
    """Per-project parse cache and symbol index."""

    def __init__(self, proj_dir: str, shared_glob_exclude: str = "/testcode/"):
        self.proj_dir = Path(proj_dir)
        self._files: Dict[str, JavaFile] = {}
        self._lock = threading.Lock()
        self._shared_exclude = shared_glob_exclude
        self._shared_files: Optional[List[str]] = None

    # ------------------------------------------------------------------ files
    def get_file(self, rel_path: str) -> Optional[JavaFile]:
        rel_path = rel_path.lstrip("/")
        with self._lock:
            jf = self._files.get(rel_path)
            if jf is None:
                abs_path = self.proj_dir / rel_path
                if not abs_path.exists():
                    return None
                jf = JavaFile(rel_path, abs_path)
                self._files[rel_path] = jf
            return jf

    def shared_files(self) -> List[str]:
        with self._lock:
            if self._shared_files is None:
                src_root = self.proj_dir / "src"
                self._shared_files = sorted(
                    str(p.relative_to(self.proj_dir)) for p in src_root.rglob("*.java")
                    if self._shared_exclude not in str(p)
                )
            return self._shared_files

    def _search_order(self, prefer_files: List[str]) -> List[str]:
        seen, order = set(), []
        for f in list(prefer_files) + self.shared_files():
            if f not in seen:
                seen.add(f)
                order.append(f)
        return order

    # ------------------------------------------------------- function reading
    def read_line(self, rel_path: str, line: int) -> str:
        jf = self.get_file(rel_path)
        if jf is None or not (1 <= line <= len(jf.lines)):
            return ""
        return jf.lines[line - 1]

    def func_start_line(self, rel_path: str, line: int) -> Optional[int]:
        jf = self.get_file(rel_path)
        if jf is None:
            return None
        m = jf.enclosing_method(line)
        return m.start if m else None

    def func_name(self, rel_path: str, line: int) -> str:
        jf = self.get_file(rel_path)
        m = jf.enclosing_method(line) if jf else None
        return m.name if m else "<field initializer>"

    def read_func(self, rel_path: str, line: int) -> str:
        jf = self.get_file(rel_path)
        if jf is None:
            return UNSUPPORTED_MSG
        m = jf.enclosing_method(line)
        if m is None:
            # statement outside any method (field initializer): show a small window
            return jf.text(max(1, line - 5), min(len(jf.lines), line + 5))
        return jf.text(m.start, m.end)

    def read_func_first_part(self, rel_path: str, line: int) -> str:
        """Method text from its start up to the sink line, followed by '...' (as in BugLens)."""
        jf = self.get_file(rel_path)
        if jf is None:
            return UNSUPPORTED_MSG
        m = jf.enclosing_method(line)
        if m is None:
            return jf.text(max(1, line - 5), line) + "\n...\n"
        return jf.text(m.start, line - 1) + "\n" + jf.lines[line - 1] + "\n...\n}\n"

    # ------------------------------------------------------------ PKA lookups
    def find_methods(self, name: str, prefer_files: List[str], limit: int = 3) -> List[Tuple[str, str]]:
        cls_hint = None
        if "." in name:
            cls_hint, name = name.rsplit(".", 1)
            cls_hint = cls_hint.split(".")[-1]
        name = name.split("(")[0].strip()
        for rel in self._search_order(prefer_files):
            jf = self.get_file(rel)
            if jf is None:
                continue
            hits = [m for m in jf.methods if m.name == name]
            if cls_hint:
                in_cls = [m for m in hits if any(c.name == cls_hint and c.start <= m.start <= c.end for c in jf.classes)]
                if not in_cls and not any(c.name == cls_hint for c in jf.classes):
                    continue
                hits = in_cls or hits
            if hits:
                return [(rel, jf.text(m.start, m.end)) for m in hits[:limit]]
        return []

    def find_class(self, name: str, prefer_files: List[str]) -> Optional[Tuple[str, str]]:
        name = name.split(".")[-1].strip()
        for rel in self._search_order(prefer_files):
            jf = self.get_file(rel)
            if jf is None:
                continue
            for c in jf.classes:
                if c.name == name:
                    return rel, jf.class_summary(c)
        return None

    def find_field(self, name: str, prefer_files: List[str]) -> Optional[Tuple[str, str]]:
        name = name.split(".")[-1].strip()
        for rel in self._search_order(prefer_files):
            jf = self.get_file(rel)
            if jf is None:
                continue
            for f in jf.fields:
                if f.name == name:
                    return rel, jf.text(f.start, f.end)
        return None
