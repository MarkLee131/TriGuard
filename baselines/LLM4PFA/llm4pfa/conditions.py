"""
Critical path conditional expression extraction (LLM4PFA paper, Section 3.2.1).

    N_cs(S_f, T_f) = N_e(T_f) ∪ N_jump(S_f, T_f)
    FPE(S_f, T_f)  = {expr | expr in N_e(T_f)} ∪ {¬expr_if | expr_if in N_jump(S_f, T_f)}

The paper works on a CFG of C functions; here the same sets are read off the
tree-sitter Java AST of the method:
  * N_e(T_f): if / else / switch / while / for statements enclosing T_f. Being in
    the else branch contributes the negated condition; a switch case contributes
    `subject == label` (a `default` case contributes nothing).
  * N_jump(S_f, T_f): for each return between S_f and T_f, and each break / continue
    between them whose loop encloses T_f, the conditions enclosing that jump but not
    T_f; the jump contributes one ¬(c1 && c2 ...), i.e. "this early jump is not taken".
Java has no goto; throw and do-while are not in the paper's list and are ignored.
"""

from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

_STOP = ("method_declaration", "constructor_declaration", "lambda_expression", "class_body")
_LOOPS = ("while_statement", "for_statement")
_BREAKABLE = ("while_statement", "for_statement", "enhanced_for_statement", "do_statement")
_JUMPS = ("return_statement", "break_statement", "continue_statement")


@dataclass
class CondExpr:
    expr: str                      # Java expression text, possibly wrapped in !( ... )
    line: int                      # line of the conditional statement (or jump)
    kind: str                      # "enclosing" | "jump"
    nodes: list = field(default_factory=list, repr=False)   # AST condition nodes (for call lookup)


def _key(n) -> Tuple[int, int]:
    return (n.start_byte, n.end_byte)


def _text(n) -> str:
    return n.text.decode("utf-8", errors="ignore")


def _strip_parens(s: str) -> str:
    s = s.strip()
    return s[1:-1].strip() if s.startswith("(") and s.endswith(")") else s


def node_at(root, line: int, col: Optional[int], lines: List[str]):
    """Smallest named node at (line, col); col defaults to the first non-blank column."""
    text = lines[line - 1] if 1 <= line <= len(lines) else ""
    c = (col - 1) if col else (len(text) - len(text.lstrip()))
    c = max(0, min(c, max(len(text) - 1, 0)))
    return root.named_descendant_for_point_range((line - 1, c), (line - 1, c))


def _guards(node) -> List[Tuple[Any, str, Any]]:
    """Enclosing conditionals of `node` up to its method: (statement node, condition text, cond node)."""
    out = []
    child, cur = node, node.parent
    while cur is not None and cur.type not in _STOP:
        t = cur.type
        if t == "if_statement":
            cond = cur.child_by_field_name("condition")
            cons, alt = cur.child_by_field_name("consequence"), cur.child_by_field_name("alternative")
            if cons is not None and _key(child) == _key(cons):
                out.append((cur, _strip_parens(_text(cond)), cond))
            elif alt is not None and _key(child) == _key(alt):
                out.append((cur, f"!({_strip_parens(_text(cond))})", cond))
        elif t in _LOOPS:
            cond, body = cur.child_by_field_name("condition"), cur.child_by_field_name("body")
            if cond is not None and body is not None and _key(child) == _key(body):
                out.append((cur, _strip_parens(_text(cond)), cond))
        elif t in ("switch_block_statement_group", "switch_rule") and child.type != "switch_label":
            sw = cur.parent.parent if cur.parent is not None else None
            subj = sw.child_by_field_name("condition") if sw is not None else None
            labels = [c for c in cur.named_children if c.type == "switch_label"]
            prev = cur.prev_named_sibling   # fall-through: `case 1: case 2: ...` is split into groups
            while prev is not None and prev.type == "switch_block_statement_group" and \
                    all(c.type == "switch_label" for c in prev.named_children):
                labels = [c for c in prev.named_children if c.type == "switch_label"] + labels
                prev = prev.prev_named_sibling
            vals, has_default = [], False
            for lab in labels:
                exprs = lab.named_children
                if not exprs:
                    has_default = True
                vals += [_text(e) for e in exprs]
            if subj is not None and vals and not has_default:
                s = _strip_parens(_text(subj))
                out.append((sw, " || ".join(f"{s} == {v}" for v in vals), subj))
        child, cur = cur, cur.parent
    return out


def _method_of(node):
    cur = node.parent
    while cur is not None and cur.type not in _STOP:
        cur = cur.parent
    return cur


def _jumps(scope):
    """Jump statements inside `scope` that belong to it (not to nested lambdas / classes)."""
    stack = list(scope.named_children)
    while stack:
        n = stack.pop()
        if n.type in _JUMPS:
            yield n
        if n.type in ("lambda_expression", "class_body"):
            continue
        stack.extend(n.named_children)


def _innermost_loop(node):
    cur = node.parent
    while cur is not None and cur.type not in _STOP:
        if cur.type in _BREAKABLE or cur.type in ("switch_block", "switch_expression"):
            return cur
        cur = cur.parent
    return None


def extract_fpe(root, lines: List[str], s_line: int, t_line: int, t_col: Optional[int]) -> List[CondExpr]:
    t_node = node_at(root, t_line, t_col, lines)
    if t_node is None:
        return []
    t_guards = _guards(t_node)
    t_anc = set()
    cur = t_node
    while cur is not None:
        t_anc.add(_key(cur))
        cur = cur.parent

    fpe = [CondExpr(txt, stmt.start_point[0] + 1, "enclosing", [cn]) for stmt, txt, cn in reversed(t_guards)]

    scope = _method_of(t_node)
    if scope is None:
        return fpe
    for j in sorted(_jumps(scope), key=lambda n: n.start_byte):
        jl = j.start_point[0] + 1
        if not (s_line <= jl < t_line):
            continue
        if j.type != "return_statement":
            loop = _innermost_loop(j)
            if loop is None or loop.type not in _BREAKABLE or _key(loop) not in t_anc:
                continue
        g = [(stmt, txt, cn) for stmt, txt, cn in _guards(j) if _key(stmt) not in t_anc]
        if not g:
            continue
        conj = " && ".join(f"({txt})" for _, txt, _ in reversed(g))
        fpe.append(CondExpr(f"!({conj})", jl, "jump", [cn for _, _, cn in g]))
    return fpe


def calls_in(cond: CondExpr) -> List[Tuple[str, str, str]]:
    """Method invocations inside the condition nodes: (callee name, call text, argument text)."""
    out = []
    for n in cond.nodes:
        stack = [n]
        while stack:
            x = stack.pop()
            if x.type == "method_invocation":
                name = x.child_by_field_name("name")
                obj = x.child_by_field_name("object")
                args = x.child_by_field_name("arguments")
                callee = (_text(obj) + "." if obj is not None else "") + (_text(name) if name else "")
                out.append((callee, _text(x), _text(args) if args is not None else ""))
            stack.extend(x.named_children)
    return out
