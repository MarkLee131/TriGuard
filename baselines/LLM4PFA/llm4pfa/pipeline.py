"""
LLM4PFA iterative path feasibility analysis (paper Section 3, Figs. 2-4).

For each function in the source-to-sink trace, in order:
  1. extract the feasible path conditional expressions FPE(S_f, T_f)      (3.2.1)
  2. for each expression, one by one:
       - LLM variable symbolic range reasoning under initial states P      (3.2.2)
       - LLM-agent return-range reasoning for constraint-related calls,
         search_context tool, <= 5 iterations, memory keyed by (call, P)   (3.2.2, Fig. 3)
       - LLM converts expression + ranges to SMT constraints, merges them
         into the script, Z3 runs it; <= 3 fix rounds on errors            (3.3, Fig. 4)
       - UNSAT -> the function, hence the path, is INFEASIBLE: stop
  3. P for the next function = P + this function's feasible path constraints.
The warning is a false positive iff some function is INFEASIBLE.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from tree_sitter import Parser

from buglens.adapter import Alert, extract_var_name
from buglens.java_code import JAVA, UNSUPPORTED_MSG, JavaProject

from . import prompts as P_
from .conditions import CondExpr, calls_in, extract_fpe
from .llm import LLMClient, Usage
from .smt import UNKNOWN, extract_code, run_script, unasserted_condition_vars

MAX_AGENT_ITERATIONS = 5
MAX_FIX_ROUNDS = 3
_IDENT = re.compile(r"^[A-Za-z_]\w*$")


@dataclass
class FuncCtx:
    file: str
    name: str
    start: int
    end: int
    s_line: int
    t_line: int
    t_col: Optional[int]
    tracked: List[str] = field(default_factory=list)


def build_trace(alert: Alert, proj: JavaProject) -> List[FuncCtx]:
    """Functions of the codeFlow in order of first appearance; S_f = the function's entry (paper 3.2:
    "the CFG entry point S_f"), T_f = the last codeFlow step in f."""
    trace: List[FuncCtx] = []
    for step in alert.steps:
        jf = proj.get_file(step.file)
        m = jf.enclosing_method(step.line) if jf else None
        if m is None:
            continue
        var = extract_var_name(proj.read_line(step.file, step.line), step.start_col, step.end_col)
        fc = next((f for f in trace if f.file == step.file and f.start == m.start), None)
        if fc is None:
            s_line = m.start
            fc = FuncCtx(step.file, m.name, m.start, m.end, s_line, step.line, step.start_col)
            trace.append(fc)
        fc.t_line, fc.t_col = step.line, step.start_col
        if _IDENT.match(var) and var not in fc.tracked:
            fc.tracked.append(var)
    return trace


def initial_state(alert: Alert, proj: JavaProject) -> str:
    if not alert.has_dataflow:
        return "initial state that no specific precondition holds"
    s = alert.steps[0]
    src = proj.read_line(s.file, s.line).strip()
    var = extract_var_name(proj.read_line(s.file, s.line), s.start_col, s.end_col)
    return (f"initial state that the target variable `{var}` holds arbitrary external input "
            f"returned by the source `{src}` (line {s.line})")


class LLM4PFA:
    def __init__(self, llm: LLMClient, proj: JavaProject):
        self.llm = llm
        self.proj = proj
        self.parser = Parser(JAVA)

    # ------------------------------------------------------------- per warning
    def analyze(self, alert: Alert) -> dict:
        usage = Usage()
        memory: Dict[Tuple[str, str], str] = {}
        trace = build_trace(alert, self.proj)
        P = initial_state(alert, self.proj)
        template: Optional[str] = None
        funcs_log = []
        result = {"detect_result": True, "infeasible_at": None}

        for fc in trace:
            jf = self.proj.get_file(fc.file)
            root = self.parser.parse(jf.source).root_node
            fpe = extract_fpe(root, jf.lines, fc.s_line, fc.t_line, fc.t_col)
            code = jf.text(fc.start, fc.end)
            flog = {"function": fc.name, "file": fc.file, "S": fc.s_line, "T": fc.t_line,
                    "tracked": fc.tracked, "P": P, "expressions": []}
            funcs_log.append(flog)
            script: Optional[str] = None
            feasible: List[str] = []
            for ce in fpe:
                if template is None:
                    template = extract_code(self.llm.ask(P_.TEMPLATE_SYSTEM, P_.TEMPLATE_USER, usage))
                elog = self._analyze_expr(ce, fc, code, P, script or template, memory, usage)
                flog["expressions"].append(elog)
                if elog["sat"] is False:
                    result = {"detect_result": False, "infeasible_at": {"function": fc.name, "expr": ce.expr}}
                    return self._finish(result, funcs_log, usage)
                if elog["sat"] is True:
                    script = elog["script"]
                    feasible.append(f"`{ce.expr}` -> {elog['smt']}")
            if feasible:
                P = (f"{P}; and the feasible path constraints from the preceding function `{fc.name}`:\n"
                     + "\n".join(feasible))
        return self._finish(result, funcs_log, usage)

    @staticmethod
    def _finish(result: dict, funcs_log: list, usage: Usage) -> dict:
        return {**result, "functions": funcs_log, "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens, "llm_calls": usage.calls}

    # ---------------------------------------------------------- per expression
    def _analyze_expr(self, ce: CondExpr, fc: FuncCtx, code: str, P: str, base_script: str,
                      memory: Dict[Tuple[str, str], str], usage: Usage) -> dict:
        cond = f"`{ce.expr}`"
        var_ranges = self.llm.ask(P_.VAR_SYSTEM, P_.VAR_USER.format(cond=cond, P=P, code=code), usage)

        call_ranges = []
        for callee, call_text, args in calls_in(ce):
            if not any(re.search(rf"\b{re.escape(v)}\b", args) for v in fc.tracked):
                continue
            key = (callee, P)
            if key not in memory:
                memory[key] = self._call_range(callee, ce.expr, P, fc.file, usage)
            call_ranges.append((call_text, memory[key]))

        exprs = f"\nConditional expression: {ce.expr}\nVariable symbolic ranges:\n{var_ranges}\n"
        for call_text, rng in call_ranges:
            exprs += f"Return value symbolic range of `{call_text}`:\n{rng}\n"
        smt = extract_code(self.llm.ask(P_.SMT_SYSTEM, P_.SMT_USER.format(exprs=exprs, rules=P_.SMT_RULES), usage))

        sat, script, fixes, err = self._merge_and_solve(base_script, smt, usage)
        return {"expr": ce.expr, "kind": ce.kind, "line": ce.line, "var_ranges": var_ranges,
                "call_ranges": call_ranges, "smt": smt, "script": script, "sat": sat,
                "fix_rounds": fixes, "error": err}

    def _call_range(self, callee: str, cond: str, P: str, prefer_file: str, usage: Usage) -> str:
        name = callee.split(".")[-1]
        hits = self.proj.find_methods(callee, [prefer_file])
        body = hits[0][1] if hits else UNSUPPORTED_MSG
        msgs: List[Dict[str, Any]] = [{"role": "system", "content": P_.CTX_SYSTEM},
                {"role": "user", "content": P_.CTX_USER.format(name=name, body=body, P=P, code=cond)}]
        for _ in range(MAX_AGENT_ITERATIONS):
            msg = self.llm.chat(msgs, usage, tools=[P_.SEARCH_CONTEXT_TOOL])
            if not msg.tool_calls:
                return msg.content or ""
            msgs.append({"role": "assistant", "content": msg.content or "",
                         "tool_calls": [{"id": tc.id, "type": "function",
                                         "function": {"name": tc.function.name,
                                                      "arguments": tc.function.arguments}}
                                        for tc in msg.tool_calls]})
            for tc in msg.tool_calls:
                try:
                    fname = json.loads(tc.function.arguments).get("function_name", "")
                except (json.JSONDecodeError, AttributeError):
                    fname = ""
                found = self.proj.find_methods(fname, [prefer_file]) if fname else []
                msgs.append({"role": "tool", "tool_call_id": tc.id,
                             "content": "\n\n".join(f"// {f}\n{b}" for f, b in found) or UNSUPPORTED_MSG})
        return "unknown (maximum iteration limit reached)"

    def _merge_and_solve(self, base_script: str, smt: str, usage: Usage):
        msgs: List[Dict[str, Any]] = [{"role": "system", "content": P_.MERGE_SYSTEM},
                {"role": "user", "content": P_.MERGE_USER.format(script=base_script, constraints=smt)}]
        reply = self.llm.chat(msgs, usage).content or ""
        script = extract_code(reply)
        err = ""
        for fix in range(MAX_FIX_ROUNDS + 1):
            sat, err = run_script(script)
            loose = unasserted_condition_vars(script) if sat is not None else []
            if loose:   # condition defined but never asserted -> trivially SAT; ask for a fix
                sat, err = None, (f"The Boolean variable(s) {', '.join(loose)} encode the conditional "
                                  f"expression but are never asserted, so the expression does not constrain "
                                  f"the solver. Assert the conditional expression itself.")
            if sat is not None:
                return sat, script, fix, ""
            if err == UNKNOWN:          # a solving failure, not a script error: nothing to fix
                return None, script, fix, err
            if fix == MAX_FIX_ROUNDS:
                break
            msgs += [{"role": "assistant", "content": reply},
                     {"role": "user", "content": P_.FIX_USER.format(error=err, rules=P_.SMT_RULES)}]
            reply = self.llm.chat(msgs, usage).content or ""
            script = extract_code(reply)
        return None, script, MAX_FIX_ROUNDS, err
