"""
BugLens pipeline (port of prompts/call_api.py, prompts/llm_analysis.py and
helper/callbacks.py from https://github.com/seclab-ucr/BugLens-Code).

Per warning, the three stages run in order, as in run.py:
  1. infer_variable_name  -> tainted variable + sink          (<infer_res>)
  2. smart_bug_analysis   -> SecIA: potential_bug / not_a_bug  (<bug_eval>)
  3. sanitizer_detection  -> ConA with PKA callbacks, only if SecIA did not say
                             not_a_bug                          (<final_res>)
Each stage uses run_with_majority_voting (default max_iters=1). The postgres store
of the original is replaced by an in-memory per-case record; the prompt arguments
(get_tainted_value, get_analysis_result, ...) read from that record instead.

The final label is mapped with BugLens's own demo/logic.py:fuzzy_map.
"""

import logging
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from .adapter import BugGroup
from .java_code import JavaProject
from .llm import LLMClient

logger = logging.getLogger(__name__)

CALLBACK_ITER_MAX_LIMIT = 15

PROMPT = yaml.safe_load((Path(__file__).parent / "prompts.yaml").read_text())

# demo/logic.py:fuzzy_map
NOT_A_BUG = {"not_exploitable", "likely_safe", "eliminated", "not_a_bug", None}
STILL_A_BUG = {"still_a_bug", "likely_unsafe", "uncertain"}


def fuzzy_map(sanitize_result: Optional[str]) -> str:
    if sanitize_result in NOT_A_BUG:
        return "not_a_bug"
    if sanitize_result in STILL_A_BUG:
        return "still_a_bug"
    return sanitize_result or "not_a_bug"


def get_from_response(response: str, xml_tag: str = "response") -> Optional[str]:
    m = re.search(f"<{xml_tag}>(.*?)</{xml_tag}>", response, re.DOTALL)
    return m.group(1).strip() if m else None


def get_request_list(body: str) -> List[Dict]:
    try:
        root = ET.fromstring(f"<root>{body}</root>")
        return [{"name": req.find("name").text.strip(),
                 "args": [(a.text or "").strip() for a in req.find("args").findall("arg")]}
                for req in root.findall("request")]
    except Exception as e:
        logger.debug(f"request parse error: {e}")
        return []


@dataclass
class CaseRecord:
    """Replaces the `cases` table row for one warning."""
    var_name: Optional[str] = None
    analysis_result: Optional[str] = None
    sanitize_result: Optional[str] = None
    stages: Dict[str, List[Dict]] = field(default_factory=dict)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    llm_calls: int = 0
    callbacks: int = 0
    errors: List[str] = field(default_factory=list)


class BugLensCase:
    def __init__(self, group: BugGroup, proj: JavaProject, llm: LLMClient):
        self.group = group
        self.proj = proj
        self.llm = llm
        self.ctx = group.get_last_context()
        self.rec = CaseRecord()
        self._caller_pos: Optional[int] = None

    # ------------------------------------------------------------ ARGS_MAP
    def _sink_file_line(self):
        return self.ctx.file, self.ctx.sink_line

    def _fence(self, file: str, body: str) -> str:
        return f"File: {file}\n```java\n{body}\n```\n"

    def arg(self, name: str) -> Optional[str]:
        ctx = self.ctx
        if name == "get_function":
            return self._fence(ctx.file, self.proj.read_func(*self._sink_file_line()))
        if name == "get_function_first_part":
            return self._fence(ctx.file, self.proj.read_func_first_part(*self._sink_file_line()))
        if name == "get_insts_from_ctx":
            return "```\n" + "".join(str(i) + "\n" for i in ctx.instructions) + "```\n"
        if name == "get_source_line_set":
            return "".join(f"{i.file.split('/')[-1]} Line :{i.lineno}: {self.proj.read_line(i.file, i.lineno)}\n"
                           for i in sorted({(i.file, i.lineno): i for i in ctx.instructions}.values(),
                                           key=lambda i: i.lineno))
        if name == "get_tainted_value":
            return self.rec.var_name
        if name == "get_bug_detector":
            return ctx.desc
        if name == "get_analysis_result":
            return self.rec.analysis_result
        if name == "get_call_chain":
            return " -> ".join(self.group.call_chain())
        raise ValueError(f"Unknown arg: {name}")

    # ----------------------------------------------------------- CALLBACKS
    def _prefer_files(self) -> List[str]:
        return list(dict.fromkeys([self.ctx.file] + [f.file for f in self.group.func_list]))

    def cb_func_def(self, args: List[str]) -> str:
        out = ""
        for fn in args:
            hits = self.proj.find_methods(fn, self._prefer_files())
            if not hits:
                out += f"Function {fn} is not found.\n"
                continue
            for rel, body in hits:
                out += f"Function {fn} is defined as: \n```java\n// {rel}\n{body}\n```\n"
        return out

    def cb_caller(self, args: List[str]) -> str:
        # SARIF case: walk the dataflow function list backwards (callbacks._get_caller_callback)
        cur = args[0] if args else "current function"
        funcs = self.group.func_list
        if self._caller_pos is None:
            self._caller_pos = len(funcs) - 1
        if self._caller_pos == 0:
            return f"No caller of {cur}"
        self._caller_pos -= 1
        caller = funcs[self._caller_pos]
        return f"The caller of {cur} is defined as follow:\n```java\n// {caller.file}\n{caller.full_function_definition}\n```\n"

    def cb_struct_def(self, args: List[str]) -> str:
        out = ""
        for name in args:
            name = name[7:] if name.startswith("struct ") else name
            hit = self.proj.find_class(name, self._prefer_files())
            if not hit:
                out += f"Struct {name} is not found.\n"
                continue
            out += f"Struct {name} is defined as: \n```java\n// {hit[0]}\n{hit[1]}\n```\n"
        return out

    def cb_global_var(self, args: List[str]) -> str:
        out = ""
        for name in args:
            if not name:
                out += "Error: empty variable name.\n"
                continue
            hit = self.proj.find_field(name, self._prefer_files())
            if not hit:
                out += f"{name} is not found.\n"
                continue
            out += f"Global variable {name} is defined as: \n```java\n// {hit[0]}\n{hit[1]}\n```\n"
        return out

    CALLBACKS = {
        "need_func_def": cb_func_def,
        "need_caller": cb_caller,
        "need_struct_def": cb_struct_def,
        "need_global_var_def": cb_global_var,
    }

    # ------------------------------------------------ do_request_series
    def do_request_series(self, prompts: List[Dict], task_id: str) -> Optional[List[Dict]]:
        messages: List[Dict[str, str]] = []
        self._caller_pos = None  # cb.clear_counter()
        log = self.rec.stages.setdefault(task_id, [])
        for index, cur in enumerate(prompts):
            if "args" in cur:
                params = [self.arg(a) for a in cur["args"]]
                if any(p is None for p in params):
                    self.rec.errors.append(f"{task_id}: missing params for {cur['args']}")
                    return None
                prompt = cur["text"].format(*params)
            else:
                prompt = cur["text"]

            for cb_iter in range(CALLBACK_ITER_MAX_LIMIT):
                messages.append({"role": "user", "content": prompt})
                ret, pt, ct = self.llm.chat(messages)
                self.rec.llm_calls += 1
                self.rec.prompt_tokens += pt
                self.rec.completion_tokens += ct
                if ret is None:
                    self.rec.errors.append(f"{task_id}: API failure")
                    return None
                messages.append({"role": "assistant", "content": ret})
                log.append({"round": f"{index + 1}" + (f"-cb{cb_iter}" if cb_iter else ""),
                            "prompt": prompt, "response": ret})

                finished = True
                prompt = ""
                if "callback" in cur:
                    body = get_from_response(ret, "requests")
                    if body:
                        reqs = get_request_list(body)
                        if not reqs:
                            finished = False
                            prompt = "I don't understand your request, please request as the format\n"
                        for req in reqs:
                            handler = self.CALLBACKS.get(req["name"])
                            if handler is None:
                                logger.debug(f"Callback function {req['name']} not found.")
                                break
                            prompt += handler(self, req["args"])
                            self.rec.callbacks += 1
                            finished = False
                if finished:
                    break
        return messages

    def run_with_majority_voting(self, prompts, task_id: str, xml_tag: str, max_iters: int) -> Optional[str]:
        res_count: Dict[str, int] = {}
        one_more_iter, failed_before = True, False
        abs_majority = max_iters // 2 + 1
        # as in the original, range() is fixed up front, so the "uncertain" bump below
        # does not add an iteration
        for _ in range(max_iters):
            msgs = self.do_request_series(prompts, task_id)
            if msgs is None:
                if failed_before:
                    return None
                failed_before = True
                continue
            res = get_from_response(msgs[-1]["content"], xml_tag)
            if not res:
                continue
            res_count[res] = res_count.get(res, 0) + 1
            if res == "uncertain" and one_more_iter:
                max_iters += 1
                one_more_iter = False
            if max(res_count.values()) >= abs_majority:
                break
        return max(res_count, key=res_count.get) if res_count else None

    # -------------------------------------------------------------- stages
    def run(self, max_iters: int = 1) -> CaseRecord:
        if self.ctx is None:
            self.rec.errors.append("no context")
            return self.rec
        self.rec.var_name = self.run_with_majority_voting(
            PROMPT["infer_variable_name"], "var_name", "infer_res", max_iters)

        self.rec.analysis_result = self.run_with_majority_voting(
            PROMPT["smart_bug_analysis"], "smart_bug_analysis", "bug_eval", max_iters)

        # llm_analysis.__is_false_alarm_by_analysis
        if self.rec.analysis_result is None or "not_a_bug" in self.rec.analysis_result:
            self.rec.sanitize_result = "not_a_bug"
            return self.rec

        res = self.run_with_majority_voting(
            PROMPT["sanitizer_detection"], "sanitizer_detection", "final_res", max_iters)
        self.rec.sanitize_result = res if res else "error"
        return self.rec


def analyze(group: BugGroup, proj: JavaProject, llm: LLMClient, max_iters: int = 1) -> Dict:
    t0 = time.time()
    rec = BugLensCase(group, proj, llm).run(max_iters)
    label = fuzzy_map(rec.sanitize_result)
    return {
        "var_name": rec.var_name,
        "analysis_result": rec.analysis_result,
        "sanitize_result": rec.sanitize_result,
        "buglens_label": label,
        "prediction": "FP" if label == "not_a_bug" else "TP",
        "prompt_tokens": rec.prompt_tokens,
        "completion_tokens": rec.completion_tokens,
        "tokens": rec.prompt_tokens + rec.completion_tokens,
        "llm_calls": rec.llm_calls,
        "callbacks": rec.callbacks,
        "errors": rec.errors,
        "seconds": round(time.time() - t0, 2),
        "stages": rec.stages,
    }
