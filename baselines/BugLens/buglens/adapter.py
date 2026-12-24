"""
Data adapter for BugLens - loads SARIF/ground truth and builds BugLens contexts.

Alert selection reuses the LLM4SA/LLift filtering (CWE matching + one alert per
(test, CWE)), so all baselines see the same 1,946 OWASP warnings.

Context construction follows BugLens's parse_sarif.py: CodeQL dataflow steps are
grouped per enclosing function (FunctionCall), each step becomes an Instruction
(file, line, tainted expression from the SARIF columns, source line), and the
analysis context is the function holding the sink. Two adjustments for Java:
  * the function containing the final (sink) step is always the last entry of
    func_list; parse_sarif orders functions by first appearance, which picks a
    helper instead of the sink method when a flow returns from a callee;
  * alerts without codeFlows (e.g., weak crypto, insecure cookie) get a one-step
    flow at the primary location; parse_sarif would leave them context-free and
    BugLens would then drop them as not_a_bug.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .java_code import JavaProject


@dataclass
class GroundTruth:
    test_name: str
    category: str
    is_vulnerable: bool
    cwe: int


@dataclass
class Step:
    file: str
    line: int
    start_col: Optional[int]
    end_col: Optional[int]


@dataclass
class Alert:
    test_name: str
    rule_id: str
    file_path: str
    line_number: int
    message: str
    category: str
    cwe: int
    steps: List[Step]
    has_dataflow: bool


# ---------------------------------------------------------------- BugLens model

class Instruction:
    def __init__(self, file, lineno, var_name, inst):
        self.file = file
        self.lineno = lineno
        self.var_name = var_name
        self.inst = inst

    def __repr__(self) -> str:
        return f"{self.file}:{self.lineno} {self.var_name} at {self.inst}"


@dataclass
class FunctionCall:
    file: str
    start_line: Optional[int]
    name: str
    full_function_definition: str
    instructions: List[Instruction] = field(default_factory=list)
    desc: str = ""
    sink_line: int = 0


@dataclass
class BugGroup:
    alert: Alert
    func_list: List[FunctionCall]

    def get_last_context(self) -> Optional[FunctionCall]:
        return self.func_list[-1] if self.func_list else None

    def call_chain(self) -> List[str]:
        return [f.name for f in self.func_list]


def extract_var_name(line: str, start_column: Optional[int], end_column: Optional[int]) -> str:
    """Same as BugLens parse_sarif.extract_var_name (1-indexed, end exclusive)."""
    start_idx = start_column - 1 if start_column is not None else None
    end_idx = end_column - 1 if end_column is not None else None
    if start_idx is None or start_idx < 0 or start_idx >= len(line):
        return "unknown"
    if end_idx is not None and end_idx > start_idx and end_idx <= len(line):
        word = line[start_idx:end_idx]
        if word.strip():
            return word.strip()
    left = right = start_idx
    while left > 0 and (line[left - 1].isalnum() or line[left - 1] == "_"):
        left -= 1
    while right < len(line) and (line[right].isalnum() or line[right] == "_"):
        right += 1
    return line[left:right] or "unknown"


def build_bug_group(alert: Alert, proj: JavaProject) -> BugGroup:
    desc = f"{alert.rule_id}: {alert.message.splitlines()[0] if alert.message else ''}"
    funcs: List[FunctionCall] = []
    for step in alert.steps:
        src = proj.read_line(step.file, step.line)
        inst = Instruction(step.file, step.line, extract_var_name(src, step.start_col, step.end_col), src.strip())
        start = proj.func_start_line(step.file, step.line)
        for fc in funcs:
            if fc.file == step.file and fc.start_line == start:
                fc.instructions.append(inst)
                fc.sink_line = step.line
                break
        else:
            funcs.append(FunctionCall(
                file=step.file, start_line=start, name=proj.func_name(step.file, step.line),
                full_function_definition=proj.read_func(step.file, step.line),
                instructions=[inst], desc=desc, sink_line=step.line))

    if alert.steps:
        last = alert.steps[-1]
        sink_start = proj.func_start_line(last.file, last.line)
        idx = next(i for i, fc in enumerate(funcs) if fc.file == last.file and fc.start_line == sink_start)
        sink_fc = funcs.pop(idx)
        sink_fc.sink_line = last.line
        funcs.append(sink_fc)
    return BugGroup(alert=alert, func_list=funcs)


# ------------------------------------------------------------ loading (shared)

def load_rules_kb(kb_path: Optional[str] = None) -> Dict[str, List[int]]:
    path = Path(kb_path) if kb_path else \
        Path(__file__).resolve().parents[3] / "tools-data" / "codeql" / "codeql-java-rules-full.json"
    if not path.exists():
        return {}
    kb = json.loads(path.read_text(encoding="utf-8"))
    rule_cwes = {}
    for rule_id, rule_info in kb.get("rules", {}).items():
        cwes = set()
        meta = rule_info.get("metadata", {})
        for cwe_id in meta.get("cwe_ids", []):
            m = re.search(r"(\d+)", str(cwe_id))
            if m:
                cwes.add(int(m.group(1)))
        for tag in meta.get("tags", []):
            if "cwe" in tag.lower():
                m = re.search(r"cwe[/-]?(\d+)", tag, re.IGNORECASE)
                if m:
                    cwes.add(int(m.group(1)))
        rule_cwes[rule_id] = list(cwes)
    return rule_cwes


def load_ground_truth(gt_path: str) -> Dict[str, GroundTruth]:
    gt = {}
    with open(gt_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            if len(parts) < 4:
                continue
            try:
                cwe = int(parts[3].strip())
            except ValueError:
                cwe = 0
            gt[parts[0].strip()] = GroundTruth(parts[0].strip(), parts[1].strip().lower(),
                                               parts[2].strip().lower() == "true", cwe)
    return gt


def load_sarif(sarif_path: str, ground_truth: Dict[str, GroundTruth],
               rules_kb_path: Optional[str] = None) -> List[Alert]:
    sarif = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
    rule_cwes = load_rules_kb(rules_kb_path)
    alerts: List[Alert] = []
    seen: Set[Tuple[str, int]] = set()
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            alert = _parse_sarif_result(result)
            if not alert or alert.test_name not in ground_truth:
                continue
            gt_cwe = ground_truth[alert.test_name].cwe
            if gt_cwe not in rule_cwes.get(alert.rule_id, []):
                continue
            key = (alert.test_name, gt_cwe)
            if key in seen:
                continue
            seen.add(key)
            alert.cwe = gt_cwe
            alerts.append(alert)
    return alerts


def _region_step(phys: Dict) -> Optional[Step]:
    uri = phys.get("artifactLocation", {}).get("uri", "")
    region = phys.get("region", {})
    line = region.get("startLine")
    if not uri or line is None:
        return None
    end_col = region.get("endColumn")
    if region.get("endLine", line) != line:
        end_col = None
    return Step(uri, line, region.get("startColumn"), end_col)


def _parse_sarif_result(result: Dict) -> Optional[Alert]:
    rule_id = result.get("ruleId", "")
    locations = result.get("locations", [])
    if not locations:
        return None
    primary = _region_step(locations[0].get("physicalLocation", {}))
    if primary is None:
        return None
    m = re.search(r"(BenchmarkTest\d+)", primary.file)
    if not m:
        return None

    steps: List[Step] = []
    flows = result.get("codeFlows", [])
    if flows:
        # BugLens iterates every threadFlow; CodeQL emits alternative paths as separate
        # codeFlows, so use the first (shortest reported) path to keep one coherent flow.
        tf = flows[0].get("threadFlows", [{}])[0]
        for loc in tf.get("locations", []):
            s = _region_step(loc.get("location", {}).get("physicalLocation", {}))
            if s is not None:
                steps.append(s)
    has_dataflow = bool(steps)
    if not steps:
        steps = [primary]

    return Alert(test_name=m.group(1), rule_id=rule_id, file_path=primary.file,
                 line_number=primary.line, message=result.get("message", {}).get("text", ""),
                 category=_get_category(rule_id), cwe=0, steps=steps, has_dataflow=has_dataflow)


def _get_category(rule_id: str) -> str:
    r = rule_id.lower()
    for keys, cat in ((("sql",), "sqli"), (("xss", "cross-site"), "xss"), (("command",), "cmdi"),
                      (("path",), "pathtraver"), (("ldap",), "ldapi"), (("xpath",), "xpathi"),
                      (("crypto", "cipher", "des"), "crypto"), (("hash", "md5", "sha1"), "hash"),
                      (("random",), "weakrand"), (("trust", "session"), "trustbound"),
                      (("cookie",), "securecookie")):
        if any(k in r for k in keys):
            return cat
    return "unknown"
