"""
Baseline LLM agent for SAST false-positive validation.

Pipeline: one or two LLM-driven sanity checks followed by a programmatic binary
verdict.

    Code-Pattern Check  — Is the rule's claimed code pattern actually present
                          at the alert location?
    Exploitability Check — If present, is the alert a real, exploitable
                          vulnerability in this code context?

Verdict composition (no LLM final-verdict synthesis):
    Code-Pattern absent                              → FP
    Code-Pattern present + not exploitable           → FP
    Code-Pattern present + exploitable               → TP
    otherwise                                        → UNKNOWN

The class inherits the project's agent plumbing (LLM client, tools, trace,
rule extractor, code-context extractor) and supplies its own prompts.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional

from triguard.agent.executor import TriGuardAgent
from triguard.agent.state import AlertContext
from triguard.agent.trace import AgentTrace
from triguard.input.code_extractor import CodeContextExtractor
from triguard.input.rule_extractor import RuleExtractor

_PROMPT_DIR = Path(__file__).parent / "prompts" / "baseline"

_PAT_RE = re.compile(r"<pattern_present>\s*(true|false)\s*</pattern_present>", re.IGNORECASE)
_VULN_RE = re.compile(r"<real_vulnerability>\s*(true|false)\s*</real_vulnerability>", re.IGNORECASE)


def _extract_bool(text: str, pattern: re.Pattern) -> Optional[bool]:
    m = pattern.search(text or "")
    if not m:
        return None
    return m.group(1).lower() == "true"


class BaselineAgent(TriGuardAgent):
    """LLM baseline with programmatic binary verdict."""

    def __init__(self, *args, single_check_only: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self.prompts = dict(self.prompts) if self.prompts else {}
        self.prompts["system"] = (_PROMPT_DIR / "system.txt").read_text(encoding="utf-8")
        self._check1_prompt = (_PROMPT_DIR / "check1.txt").read_text(encoding="utf-8")
        self._check2_prompt = (_PROMPT_DIR / "check2.txt").read_text(encoding="utf-8")
        self._single_check_only = single_check_only

    CONTEXT_LINES = 10

    def _simple_window(self, alert: AlertContext) -> str:
        """Return the source lines within CONTEXT_LINES of the alert location."""
        try:
            cx = CodeContextExtractor(language=self.language or "java")
            fp = cx._resolve_file_path(alert.file_path, self.project_root)
            lines = Path(fp).read_text(encoding="utf-8", errors="replace").split("\n")
        except Exception:
            return "(source unavailable)"
        n = alert.line_number or 1
        w = self.CONTEXT_LINES
        lo, hi = max(0, n - 1 - w), min(len(lines), n - 1 + w + 1)
        body = "\n".join(f"{i + 1}: {lines[i]}" for i in range(lo, hi))
        return f"```\n{body}\n```"

    def analyze(
        self,
        alert: AlertContext,
        max_iterations: int = 31,
        output_dir: Optional[str] = None,
        cached_im_context: Optional[str] = None,  # accepted for API parity
    ) -> Dict[str, Any]:
        trace_dir = Path(output_dir) / "traces" if output_dir else None
        self.trace = AgentTrace(
            enabled=self.enable_logging,
            output_dir=str(trace_dir) if trace_dir else None,
            model=self.model,
            provider=self.provider,
        )
        self.trace.start_run(
            alert.alert_id,
            {
                "rule_id": alert.rule_id,
                "file_path": alert.file_path,
                "line_number": alert.line_number,
                "message": alert.message,
                "mode": "baseline",
            },
        )

        from triguard.config import get_config

        cfg = get_config()
        kb_path = (
            cfg.sast_tool.rules_knowledge_base
            if getattr(cfg, "sast_tool", None) and cfg.sast_tool.rules_knowledge_base
            else None
        )
        rule_extractor = RuleExtractor(rules_path=kb_path)
        intent = rule_extractor.extract_intent(alert.rule_id)
        mechanism = rule_extractor.extract_mechanism(alert.rule_id)
        code_context = self._simple_window(alert)

        try:
            intent_ctx = intent.to_prompt_context()
        except TypeError:
            intent_ctx = intent.to_prompt_context()

        format_args = {
            "rule_id": alert.rule_id,
            "file_path": alert.file_path,
            "line_number": alert.line_number,
            "message": alert.message,
            "intent": intent_ctx,
            "mechanism": mechanism.to_prompt_context(),
            "code_context": code_context,
        }

        result: Dict[str, Any] = {
            "alert_id": alert.alert_id,
            "verdict": "UNKNOWN",
            "failure_type": None,
            "failure_reason": "",
            "explanation": "",
            "check1_result": None,
            "check2_result": None,
            "early_terminated": False,
            "early_termination_phase": None,
        }

        try:
            check1_prompt = self._check1_prompt.format(**format_args)
            check1_text = self._run_phase(
                check1_prompt, use_tools=True, max_iterations=max_iterations
            )
            result["check1_result"] = check1_text
            pattern_present = _extract_bool(check1_text, _PAT_RE)

            if self._single_check_only:
                if pattern_present is False:
                    result.update(
                        verdict="FP",
                        failure_type="pattern_absent",
                        failure_reason="Code-Pattern Check: pattern not present.",
                        explanation="The rule's claimed code pattern is not actually present at the alert location.",
                        early_terminated=True,
                        early_termination_phase="check1",
                    )
                elif pattern_present is True:
                    result.update(
                        verdict="TP",
                        explanation="Code-Pattern Check passed.",
                    )
                else:
                    result.update(
                        verdict="UNKNOWN",
                        explanation="Could not determine pattern_present.",
                    )
            else:
                if pattern_present is False:
                    result.update(
                        verdict="FP",
                        failure_type="pattern_absent",
                        failure_reason="Code-Pattern Check: pattern not present.",
                        explanation="The rule's claimed code pattern is not actually present at the alert location.",
                        early_terminated=True,
                        early_termination_phase="check1",
                    )
                else:
                    check2_prompt = self._check2_prompt.format(**format_args)
                    check2_text = self._run_phase(
                        check2_prompt, use_tools=True, max_iterations=max_iterations
                    )
                    result["check2_result"] = check2_text
                    real_vuln = _extract_bool(check2_text, _VULN_RE)

                    if real_vuln is False:
                        result.update(
                            verdict="FP",
                            failure_type="not_exploitable",
                            failure_reason="Exploitability Check: not a real vulnerability in this context.",
                            explanation="The pattern is present but the alert does not represent an exploitable vulnerability here.",
                            early_terminated=True,
                            early_termination_phase="check2",
                        )
                    elif pattern_present is True and real_vuln is True:
                        result.update(
                            verdict="TP",
                            explanation="Both Code-Pattern and Exploitability checks passed.",
                        )
                    else:
                        result.update(
                            verdict="UNKNOWN",
                            explanation="Could not determine pattern_present and/or real_vulnerability.",
                        )
        except Exception as exc:  # noqa: BLE001
            result.update(
                verdict="UNKNOWN",
                explanation=f"Error: {exc}",
                failure_reason=str(exc),
            )
            self.trace.log_error(str(exc), error_type=type(exc).__name__)

        trace_summary = self.trace.get_summary() if self.trace else {}
        result["tool_call_count"] = trace_summary.get("tool_calls", 0)
        self.trace.end_run(
            verdict=result["verdict"],
            success=result["verdict"] in ("TP", "FP"),
            failure_type=result.get("failure_type"),
            failure_reason=result.get("failure_reason", ""),
            explanation=result.get("explanation", ""),
        )
        result["trace_file"] = self.trace.save() if self.trace else None
        result["trace_summary"] = trace_summary
        return result
