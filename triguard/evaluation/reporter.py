"""
Evaluation Report Generator

Generates evaluation reports in multiple formats (JSON, CSV, TXT).
"""
import csv
import json
import glob
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime

from triguard.evaluation.runner import EvaluationResult, TriGuardResult, EvaluationCase


class EvalReportGenerator:
    """Generate evaluation reports in multiple formats"""

    def __init__(self, output_dir: str):
        """
        Initialize report generator.

        Args:
            output_dir: Directory to write reports to
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._cost_summary: Optional[Dict[str, Any]] = None

    def _aggregate_costs_from_traces(self) -> Dict[str, Any]:
        """Aggregate cost and performance metrics from trace files"""
        traces_dir = self.output_dir / "traces"
        if not traces_dir.exists():
            return {}

        total_cost = 0.0
        total_tokens = 0
        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_cached_tokens = 0
        total_duration = 0.0
        total_llm_calls = 0
        total_tool_calls = 0
        trace_count = 0

        for trace_file in traces_dir.glob("*.json"):
            try:
                with open(trace_file, 'r', encoding='utf-8') as f:
                    trace = json.load(f)

                metrics = trace.get('metrics', {})
                cost_info = metrics.get('cost', {})
                token_info = metrics.get('tokens', {})
                metadata = trace.get('metadata', {})

                total_cost += cost_info.get('total_cost_usd', 0)
                total_tokens += token_info.get('total', 0)
                total_prompt_tokens += token_info.get('prompt', 0)
                total_completion_tokens += token_info.get('completion', 0)
                total_cached_tokens += token_info.get('cached', 0)
                total_duration += metadata.get('duration_seconds', 0) or 0
                total_llm_calls += metrics.get('llm_calls', 0)
                total_tool_calls += metrics.get('tool_calls', 0)
                trace_count += 1
            except Exception:
                continue

        if trace_count == 0:
            return {}

        return {
            'total_traces': trace_count,
            'total_cost_usd': round(total_cost, 4),
            'total_tokens': total_tokens,
            'prompt_tokens': total_prompt_tokens,
            'completion_tokens': total_completion_tokens,
            'cached_tokens': total_cached_tokens,
            'total_duration_seconds': round(total_duration, 1),
            'total_duration_minutes': round(total_duration / 60, 1),
            'total_llm_calls': total_llm_calls,
            'total_tool_calls': total_tool_calls,
            'avg_cost_per_alert': round(total_cost / trace_count, 4),
            'avg_tokens_per_alert': round(total_tokens / trace_count),
            'avg_duration_per_alert': round(total_duration / trace_count, 1),
            'avg_llm_calls_per_alert': round(total_llm_calls / trace_count, 1),
            'avg_tool_calls_per_alert': round(total_tool_calls / trace_count, 1),
        }

    def generate(
        self,
        eval_result: EvaluationResult,
        triguard_results: List[TriGuardResult],
        cases: Optional[List[EvaluationCase]] = None,
        formats: Optional[List[str]] = None
    ):
        """
        Generate evaluation reports.

        Args:
            eval_result: Evaluation result
            triguard_results: List of TriGuard results
            cases: Optional list of evaluation cases
            formats: List of formats to generate (default: ['json', 'csv', 'txt'])
        """
        formats = formats or ['json', 'csv', 'txt']

        # Aggregate costs from trace files
        self._cost_summary = self._aggregate_costs_from_traces()

        if 'json' in formats:
            self._generate_json(eval_result, triguard_results)

        if 'txt' in formats:
            self._generate_summary(eval_result)

        if 'csv' in formats:
            self._generate_csv(eval_result)

        print(f"\nReports generated in: {self.output_dir}")

    def _generate_json(
        self,
        eval_result: EvaluationResult,
        triguard_results: List[TriGuardResult]
    ):
        """Generate JSON results"""
        data = {
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'total_alerts': eval_result.total_alerts,
                'total_evaluated': eval_result.total_evaluated,
                'true_positives': eval_result.true_positives,
                'false_positives': eval_result.false_positives,
                'false_negatives': eval_result.false_negatives,
                'true_negatives': eval_result.true_negatives,
                'unknown': eval_result.unknown,
                'precision': eval_result.precision,
                'recall': eval_result.recall,
                'f1_score': eval_result.f1_score,
                'accuracy': eval_result.accuracy
            },
            'cost_summary': self._cost_summary or {},
            'by_type': {},
            'details': eval_result.details,
            # Rule-level defect set G (I-M + systematic M-O)
            'rule_defects': getattr(eval_result, 'rule_defects', []),
        }

        for cat, type_result in eval_result.by_type.items():
            data['by_type'][cat] = {
                'true_positives': type_result.true_positives,
                'false_positives': type_result.false_positives,
                'false_negatives': type_result.false_negatives,
                'true_negatives': type_result.true_negatives,
                'unknown': type_result.unknown,
                'precision': type_result.precision,
                'recall': type_result.recall,
                'f1_score': type_result.f1_score
            }

        json_path = self.output_dir / 'evaluation_results.json'
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def _generate_summary(self, eval_result: EvaluationResult):
        """Generate text summary"""
        lines = [
            "=" * 70,
            "TriGuard Benchmark Evaluation Summary",
            "=" * 70,
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "## Overall Results",
            "",
            f"Total Alerts Evaluated: {eval_result.total_evaluated}",
            f"Unknown Verdicts: {eval_result.unknown}",
            "",
            "### FP Detection Performance",
            "(Positive class = detecting False Positives)",
            "",
            f"  True Positives (correctly identified FP):  {eval_result.true_positives}",
            f"  False Positives (wrongly called FP):       {eval_result.false_positives}",
            f"  False Negatives (missed FP):               {eval_result.false_negatives}",
            f"  True Negatives (correctly identified TP):  {eval_result.true_negatives}",
            "",
            f"  Precision: {eval_result.precision:.3f}",
            f"  Recall:    {eval_result.recall:.3f}",
            f"  F1 Score:  {eval_result.f1_score:.3f}",
            f"  Accuracy:  {eval_result.accuracy:.3f}",
            "",
        ]

        # Add cost summary if available
        if self._cost_summary:
            lines.extend([
                "### Cost & Performance Metrics",
                "",
                f"  Total Duration: {self._cost_summary.get('total_duration_minutes', 0):.1f} minutes",
                f"  Total Cost: ${self._cost_summary.get('total_cost_usd', 0):.4f}",
                f"  Total Tokens: {self._cost_summary.get('total_tokens', 0):,}",
                f"    - Prompt: {self._cost_summary.get('prompt_tokens', 0):,}",
                f"    - Completion: {self._cost_summary.get('completion_tokens', 0):,}",
                f"    - Cached: {self._cost_summary.get('cached_tokens', 0):,}",
                f"  Total LLM Calls: {self._cost_summary.get('total_llm_calls', 0):,}",
                f"  Total Tool Calls: {self._cost_summary.get('total_tool_calls', 0):,}",
                "",
                "  Per-Alert Averages:",
                f"    - Cost: ${self._cost_summary.get('avg_cost_per_alert', 0):.4f}",
                f"    - Tokens: {self._cost_summary.get('avg_tokens_per_alert', 0):,}",
                f"    - Duration: {self._cost_summary.get('avg_duration_per_alert', 0):.1f}s",
                f"    - LLM Calls: {self._cost_summary.get('avg_llm_calls_per_alert', 0):.1f}",
                f"    - Tool Calls: {self._cost_summary.get('avg_tool_calls_per_alert', 0):.1f}",
                "",
            ])

        if eval_result.by_type:
            lines.append("## Results by Vulnerability Type")
            lines.append("")

            for cat, type_result in sorted(eval_result.by_type.items()):
                total = (type_result.true_positives + type_result.false_positives +
                         type_result.false_negatives + type_result.true_negatives)
                lines.append(f"### {cat.upper()} (n={total})")
                lines.append(f"  TP: {type_result.true_positives}, FP: {type_result.false_positives}, "
                            f"FN: {type_result.false_negatives}, TN: {type_result.true_negatives}")
                lines.append(f"  Precision: {type_result.precision:.3f}, "
                            f"Recall: {type_result.recall:.3f}, "
                            f"F1: {type_result.f1_score:.3f}")
                lines.append("")

        summary_path = self.output_dir / 'summary.txt'
        with open(summary_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))

        # Also print to console
        print('\n'.join(lines))

    def _generate_csv(self, eval_result: EvaluationResult):
        """Generate CSV details"""
        csv_path = self.output_dir / 'details.csv'

        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'test_name', 'category', 'rule_id',
                'ground_truth', 'triguard_verdict', 'correct'
            ])

            for detail in eval_result.details:
                gt = detail.get('ground_truth', 'Unknown')
                verdict = detail.get('triguard_verdict', 'Unknown')
                correct = 'yes' if gt == verdict else 'no' if gt != 'Unknown' else 'unknown'

                writer.writerow([
                    detail.get('test_name', ''),
                    detail.get('category', ''),
                    detail.get('rule_id', ''),
                    gt,
                    verdict,
                    correct
                ])
