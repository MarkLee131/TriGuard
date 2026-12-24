"""
Execute an LLM-generated Z3 script (a check_constraints() function) in a subprocess.
"""

import re
import subprocess
import sys
import tempfile
from typing import Optional, Tuple

# check_constraints() returns a bool (paper App. C.2), which folds Z3's `unknown` into
# False. The paper filters a warning only on UNSAT and keeps it on solving failure
# (Sections 3.3, 4.4), so the harness records every check() result: False with no
# `unsat` observed is reported as UNKNOWN, i.e. a solving failure.
_HARNESS = """import z3 as _z3
_seen = []
for _cls in (_z3.Solver, _z3.Optimize):
    def _check(self, *a, _orig=_cls.check, **k):
        r = _orig(self, *a, **k)
        _seen.append(str(r))
        return r
    _cls.check = _check

from z3 import *
{script}

_r = check_constraints()
if not isinstance(_r, bool):
    raise TypeError("check_constraints() must return a bool, got %r" % (_r,))
if _r is False and "unsat" not in _seen:
    _r = "UNKNOWN"
print("__LLM4PFA_RESULT__", _r)
"""

_CODE_BLOCK = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL)


def extract_code(text: str) -> str:
    blocks = _CODE_BLOCK.findall(text or "")
    return (blocks[-1] if blocks else (text or "")).strip()


UNKNOWN = "solver returned unknown"

_BOOL_DECL = re.compile(r"(\w+)\s*=\s*(?:z3\.)?Bool\(\s*['\"]")


def unasserted_condition_vars(script: str) -> list:
    """Boolean variables that only appear in `== ...` bindings inside solver.add(...), i.e. the
    conditional expression is defined but never required to hold. Such a script is trivially
    SAT (the solver just sets the variable to False), so it is sent back for a fix like any
    other script error."""
    out = []
    for b in dict.fromkeys(_BOOL_DECL.findall(script or "")):
        wb = rf"\b{re.escape(b)}\b"
        bound = re.search(rf"\.add\(\s*{wb}\s*==", script) or re.search(rf"==\s*{wb}\s*\)", script)
        asserted = re.search(rf"\.add\(\s*{wb}\s*[,)]", script)
        used = re.search(rf"\b(And|Or|Implies|Not|If|Xor)\([^\n]*{wb}", script)
        if bound and not asserted and not used:
            out.append(b)
    return out


def run_script(script: str, timeout: int = 60) -> Tuple[Optional[bool], str]:
    """Returns (True=SAT / False=UNSAT, ""), (None, UNKNOWN) or (None, error message)."""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=True) as f:
        f.write(_HARNESS.format(script=script))
        f.flush()
        try:
            p = subprocess.run([sys.executable, f.name], capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, f"Execution timed out after {timeout} seconds."
    m = re.search(r"__LLM4PFA_RESULT__ (True|False|UNKNOWN)", p.stdout)
    if p.returncode == 0 and m:
        return (None, UNKNOWN) if m.group(1) == "UNKNOWN" else (m.group(1) == "True", "")
    err = (p.stderr or p.stdout).strip()
    return None, err[-2000:] or f"exit code {p.returncode}"
