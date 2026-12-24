"""
TriGuard - Agent-based SAST Alert Validator

Main TriGuard implementation using LangGraph Agent.
"""

from typing import Dict, Optional, Any
from pathlib import Path
from dataclasses import dataclass

from triguard.input.report_parser import SASTReportParser, Alert
from triguard.agent.state import AlertContext
from triguard.agent.executor import TriGuardAgent
from triguard.agent.im_cache import IMCache
from triguard.config import DEFAULT_MODEL


@dataclass
class ValidationResult:
    """Validation result for a single alert"""
    alert_id: str
    verdict: str  # "TP", "FP", "UNKNOWN", "RULE_ISSUE"
    explanation: str

    # Consistency check details
    im_check: Dict[str, Any]
    mo_check: Dict[str, Any]
    io_check: Dict[str, Any]

    # Failure information
    failure_type: Optional[str] = None
    failure_reason: str = ""

    # Tool call count
    tool_call_count: int = 0

    # Trace file path
    trace_file: Optional[str] = None

    # Trace summary
    trace_summary: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'alert_id': self.alert_id,
            'verdict': self.verdict,
            'explanation': self.explanation,
            'im_check': self.im_check,
            'mo_check': self.mo_check,
            'io_check': self.io_check,
            'failure_type': self.failure_type,
            'failure_reason': self.failure_reason,
            'tool_call_count': self.tool_call_count,
            'trace_file': self.trace_file,
            'trace_summary': self.trace_summary
        }


class TriGuard:
    """
    TriGuard - SAST Alert Validator

    Uses LangGraph Agent with tool calling for intelligent false positive analysis.
    Based on the Semantic Consistency Triangle (I-M-O) framework.

    Supported LLM providers:
    - "openai": OpenAI API (default)
    - "anthropic": Claude API
    - "gemini": Gemini API (e.g. gemini-3.1-pro-preview)
    - "deepseek": DeepSeek API (e.g. deepseek-v4-flash)
    - "glm": Z.ai GLM API (e.g. glm-5.3)

    Usage:
        from triguard import TriGuard

        triguard = TriGuard(
            project_root="/path/to/project",
            llm_provider="openai"
        )

        # Validate SARIF report
        results = triguard.validate(report_path="/path/to/report.sarif")

        # Or validate single alert
        result = triguard.validate_alert(
            rule_id="java/sql-injection",
            file_path="src/App.java",
            line_number=42,
            message="SQL injection"
        )
    """

    def __init__(
        self,
        project_root: str,
        llm_provider: str = "openai",
        model: str = DEFAULT_MODEL,
        api_key: Optional[str] = None,
        config_path: Optional[str] = None,
        codeql_rules_path: Optional[str] = None,
        codeql_packages_dir: Optional[str] = None,
        verbose: bool = False,
        enable_logging: bool = False,
        enable_im_cache: bool = True,
        persistent_im_cache: bool = False,
        cache_dir: Optional[str] = None
    ):
        """
        Initialize TriGuard

        Args:
            project_root: Project root directory
            llm_provider: LLM provider ("openai", "anthropic", "gemini", "deepseek", "glm")
            model: Model name
            api_key: API key (optional, loads from .api_key.env by default)
            config_path: Path to YAML config file (optional)
            codeql_rules_path: Path to CodeQL rules JSON (overrides config)
            codeql_packages_dir: CodeQL packages directory (overrides config)
            verbose: Verbose logging
            enable_logging: Enable detailed logging (traces saved to output_dir/traces/)
            enable_im_cache: Enable I-M analysis caching (default: True)
                - Within same report: same rule_id shares I-M analysis
            persistent_im_cache: Persist I-M cache across sessions (default: False)
                - When True, I-M analysis is saved to disk and reused across reports
            cache_dir: Directory for persistent cache (default: project_root/.triguard_cache)
        """
        self.project_root = project_root
        self.verbose = verbose
        self.model = model
        self.llm_provider = llm_provider

        # Initialize Agent
        self.agent = TriGuardAgent(
            llm_provider=llm_provider,
            model=model,
            api_key=api_key,
            project_root=project_root,
            config_path=config_path,
            codeql_rules_path=codeql_rules_path,
            codeql_packages_dir=codeql_packages_dir,
            verbose=verbose,
            enable_logging=enable_logging
        )

        # Report parser
        self.report_parser = SASTReportParser()

        # I-M Cache
        self.enable_im_cache = enable_im_cache
        self.persistent_im_cache = persistent_im_cache

        if enable_im_cache:
            cache_path = cache_dir or str(Path(project_root) / ".triguard_cache")
            self.im_cache = IMCache(
                persistent=persistent_im_cache,
                cache_dir=cache_path,
                model=model
            )
        else:
            self.im_cache = None

    def validate(
        self,
        report_path: str,
        max_alerts: Optional[int] = None,
        max_iterations: int = 31,
        output_dir: Optional[str] = None
    ) -> Dict[str, ValidationResult]:
        """
        Validate SAST report

        Args:
            report_path: Report file path (SARIF format)
            max_alerts: Maximum number of alerts to process
            max_iterations: Maximum iterations per alert
            output_dir: Output directory (optional)

        Returns:
            Dictionary of validation results
        """
        alerts = self.report_parser.parse(report_path)

        if max_alerts:
            alerts = alerts[:max_alerts]

        if self.verbose:
            print(f"Loaded {len(alerts)} alerts from {report_path}")
            if self.enable_im_cache:
                # Count unique rules
                unique_rules = len(set(a.rule_id for a in alerts))
                print(f"I-M Cache enabled: {unique_rules} unique rules, will cache I-M analysis")

        results = {}

        for i, alert in enumerate(alerts):
            if self.verbose:
                print(f"\n[{i+1}/{len(alerts)}] {alert.rule_id} at {alert.file_path}:{alert.line_number}")

            alert_ctx = self._convert_alert(alert)

            # Check I-M cache
            cached_im_context = None
            if self.im_cache and self.im_cache.has(alert.rule_id):
                cached_im_context = self.im_cache.to_prompt_context(alert.rule_id)
                if self.verbose:
                    print(f"  [I-M Cache HIT] Reusing I-M analysis for {alert.rule_id}")

            result = self.agent.analyze(
                alert_ctx,
                max_iterations=max_iterations,
                output_dir=output_dir,
                cached_im_context=cached_im_context
            )

            # Cache I-M result if this was a fresh analysis
            if self.im_cache and not cached_im_context:
                im_cache_data = result.get('im_cache_data')
                if im_cache_data:
                    self.im_cache.put(
                        rule_id=alert.rule_id,
                        intent=im_cache_data.get('intent', {}),
                        mechanism=im_cache_data.get('mechanism', {}),
                        im_consistent=im_cache_data.get('im_consistent', True),
                        im_issues=im_cache_data.get('im_issues', []),
                        im_evidence=im_cache_data.get('im_evidence', [])
                    )
                    if self.verbose:
                        print(f"  [I-M Cache STORE] Cached I-M analysis for {alert.rule_id}")

            validation_result = ValidationResult(
                alert_id=alert.alert_id,
                verdict=result.get('verdict', 'UNKNOWN'),
                explanation=result.get('explanation', ''),
                im_check=result.get('im_result', {}),
                mo_check=result.get('mo_result', {}),
                io_check=result.get('io_result', {}),
                failure_type=result.get('failure_type'),
                failure_reason=result.get('failure_reason', ''),
                tool_call_count=result.get('tool_call_count', 0),
                trace_file=result.get('trace_file'),
                trace_summary=result.get('trace_summary')
            )

            results[alert.alert_id] = validation_result

            if self.verbose:
                print(f"  Verdict: {validation_result.verdict}")

        # Print cache stats at end
        if self.verbose and self.im_cache:
            stats = self.im_cache.get_stats()
            print(f"\n[I-M Cache Stats] Hits: {stats['hits']}, Misses: {stats['misses']}, "
                  f"Hit Rate: {stats['hit_rate']*100:.1f}%")

        if output_dir:
            self._save_results(results, output_dir)

        return results

    def validate_alert(
        self,
        rule_id: str,
        file_path: str,
        line_number: int,
        message: str = "",
        alert_id: Optional[str] = None,
        max_iterations: int = 31,
        output_dir: Optional[str] = None,
        use_im_cache: bool = True
    ) -> ValidationResult:
        """
        Validate a single alert

        Args:
            rule_id: Rule ID (e.g., 'java/sql-injection')
            file_path: File path
            line_number: Line number
            message: Alert message
            alert_id: Alert ID (auto-generated if not provided)
            max_iterations: Maximum iterations
            output_dir: Output directory for traces (traces saved to output_dir/traces/)
            use_im_cache: Whether to use I-M cache for this alert (default: True)

        Returns:
            Validation result
        """
        alert_ctx = AlertContext(
            alert_id=alert_id or f"{rule_id}_{line_number}",
            rule_id=rule_id,
            file_path=file_path,
            line_number=line_number,
            message=message
        )

        # Check I-M cache
        cached_im_context = None
        if use_im_cache and self.im_cache and self.im_cache.has(rule_id):
            cached_im_context = self.im_cache.to_prompt_context(rule_id)
            if self.verbose:
                print(f"  [I-M Cache HIT] Reusing I-M analysis for {rule_id}")

        result = self.agent.analyze(
            alert_ctx,
            max_iterations=max_iterations,
            output_dir=output_dir,
            cached_im_context=cached_im_context
        )

        # Cache I-M result if this was a fresh analysis
        if use_im_cache and self.im_cache and not cached_im_context:
            im_cache_data = result.get('im_cache_data')
            if im_cache_data:
                self.im_cache.put(
                    rule_id=rule_id,
                    intent=im_cache_data.get('intent', {}),
                    mechanism=im_cache_data.get('mechanism', {}),
                    im_consistent=im_cache_data.get('im_consistent', True),
                    im_issues=im_cache_data.get('im_issues', []),
                    im_evidence=im_cache_data.get('im_evidence', [])
                )
                if self.verbose:
                    print(f"  [I-M Cache STORE] Cached I-M analysis for {rule_id}")

        return ValidationResult(
            alert_id=alert_ctx.alert_id,
            verdict=result.get('verdict', 'UNKNOWN'),
            explanation=result.get('explanation', ''),
            im_check=result.get('im_result', {}),
            mo_check=result.get('mo_result', {}),
            io_check=result.get('io_result', {}),
            failure_type=result.get('failure_type'),
            failure_reason=result.get('failure_reason', ''),
            tool_call_count=result.get('tool_call_count', 0),
            trace_file=result.get('trace_file'),
            trace_summary=result.get('trace_summary')
        )

    def get_im_cache_stats(self) -> Optional[Dict[str, Any]]:
        """Get I-M cache statistics"""
        if self.im_cache:
            return self.im_cache.get_stats()
        return None

    def clear_im_cache(self):
        """Clear I-M cache"""
        if self.im_cache:
            self.im_cache.clear()
            if self.verbose:
                print("[I-M Cache] Cleared")

    def _convert_alert(self, alert: Alert) -> AlertContext:
        """Convert Alert to AlertContext"""
        source_loc = None
        sink_loc = None
        dataflow_path = []

        if alert.dataflow_path:
            source_loc = {
                'file_path': alert.dataflow_path[0].file_path,
                'line_number': alert.dataflow_path[0].line_number
            }
            sink_loc = {
                'file_path': alert.dataflow_path[-1].file_path,
                'line_number': alert.dataflow_path[-1].line_number
            }
            dataflow_path = [
                {
                    'file_path': loc.file_path,
                    'line_number': loc.line_number,
                    'snippet': loc.snippet
                }
                for loc in alert.dataflow_path
            ]

        return AlertContext(
            alert_id=alert.alert_id,
            rule_id=alert.rule_id,
            file_path=alert.file_path,
            line_number=alert.line_number,
            message=alert.message,
            severity=alert.severity,
            source_location=source_loc,
            sink_location=sink_loc,
            dataflow_path=dataflow_path,
            rule_metadata=alert.rule_metadata,
            raw_data=getattr(alert, 'raw_data', None)
        )

    def _save_results(self, results: Dict[str, ValidationResult], output_dir: str):
        """Save results to file"""
        import json

        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        json_path = output_path / "results.json"
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(
                {k: v.to_dict() for k, v in results.items()},
                f,
                indent=2,
                ensure_ascii=False
            )

        summary = self._generate_summary(results)
        summary_path = output_path / "summary.txt"
        with open(summary_path, 'w', encoding='utf-8') as f:
            f.write(summary)

        if self.verbose:
            print(f"\nResults saved to {output_path}")

    def _generate_summary(self, results: Dict[str, ValidationResult]) -> str:
        """Generate result summary"""
        total = len(results)
        if total == 0:
            return "No results"

        tp_count = sum(1 for r in results.values() if r.verdict == "TP")
        fp_count = sum(1 for r in results.values() if r.verdict == "FP")
        unknown_count = sum(1 for r in results.values() if r.verdict == "UNKNOWN")

        fp_by_type = {}
        for r in results.values():
            if r.verdict == "FP" and r.failure_type:
                fp_by_type[r.failure_type] = fp_by_type.get(r.failure_type, 0) + 1

        lines = [
            "=" * 60,
            "TriGuard Analysis Summary",
            "=" * 60,
            "",
            f"Total Alerts: {total}",
            f"True Positives: {tp_count} ({tp_count/total*100:.1f}%)",
            f"False Positives: {fp_count} ({fp_count/total*100:.1f}%)",
            f"Unknown: {unknown_count} ({unknown_count/total*100:.1f}%)",
            "",
        ]

        if fp_by_type:
            lines.append("False Positive Breakdown:")
            for ftype, count in fp_by_type.items():
                lines.append(f"  - {ftype}: {count}")
            lines.append("")

        return '\n'.join(lines)


