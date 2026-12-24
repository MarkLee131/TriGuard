#!/usr/bin/env python3
"""
Tool Call Analysis Script

Analyzes tool call distribution and statistics from TriGuard evaluation traces.
Supports analysis of individual trace files or directories of traces.

Usage:
    python scripts/analyze_tool_calls.py --traces-dir results/traces
    python scripts/analyze_tool_calls.py --evaluation-result results/evaluation.json
    python scripts/analyze_tool_calls.py --traces-dir results/traces --output analysis.json
"""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional
from collections import defaultdict
from dataclasses import dataclass, field, asdict

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))


@dataclass
class ToolCallStats:
    """Statistics for a single tool"""
    name: str
    total_calls: int = 0
    calls_per_case: List[int] = field(default_factory=list)
    avg_calls_per_case: float = 0.0
    max_calls_in_case: int = 0
    cases_using_tool: int = 0
    usage_rate: float = 0.0  # percentage of cases that used this tool

    # By verdict
    calls_in_tp: int = 0
    calls_in_fp: int = 0
    calls_in_unknown: int = 0

    def compute_stats(self, total_cases: int):
        """Compute derived statistics"""
        if self.calls_per_case:
            self.avg_calls_per_case = sum(self.calls_per_case) / len(self.calls_per_case)
            self.max_calls_in_case = max(self.calls_per_case)
        self.cases_using_tool = len([c for c in self.calls_per_case if c > 0])
        self.usage_rate = self.cases_using_tool / total_cases if total_cases > 0 else 0.0


@dataclass
class AnalysisResult:
    """Overall analysis result"""
    total_cases: int = 0
    total_tool_calls: int = 0
    total_llm_calls: int = 0
    avg_tool_calls_per_case: float = 0.0
    avg_llm_calls_per_case: float = 0.0

    # Token statistics
    total_tokens: int = 0
    total_cached_tokens: int = 0
    avg_tokens_per_case: float = 0.0
    cache_hit_rate: float = 0.0

    # Cost statistics
    total_cost_usd: float = 0.0
    avg_cost_per_case: float = 0.0

    # By verdict
    tp_cases: int = 0
    fp_cases: int = 0
    unknown_cases: int = 0

    # Tool statistics
    tool_stats: Dict[str, ToolCallStats] = field(default_factory=dict)

    # Per-case details
    case_details: List[Dict] = field(default_factory=list)


def load_trace_file(trace_path: Path) -> Optional[Dict]:
    """Load a single trace file"""
    try:
        with open(trace_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f"Warning: Failed to load {trace_path}: {e}")
        return None


def extract_tool_calls_from_trace(trace: Dict) -> List[Dict]:
    """Extract tool call information from a trace"""
    tool_calls = []

    for step in trace.get('steps', []):
        if step.get('type') == 'tool_call':
            tool_info = step.get('tool', {})
            tool_calls.append({
                'name': tool_info.get('name', 'unknown'),
                'input': tool_info.get('input', {}),
                'output_length': tool_info.get('output_length', 0),
                'duration_ms': step.get('duration_ms', 0),
            })

    return tool_calls


def analyze_traces(traces: List[Dict]) -> AnalysisResult:
    """Analyze a list of traces"""
    result = AnalysisResult()
    result.total_cases = len(traces)

    # Per-tool tracking
    tool_calls_by_tool: Dict[str, List[int]] = defaultdict(list)
    tool_calls_by_verdict: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for trace in traces:
        # Extract metrics
        metrics = trace.get('metrics', {})
        result_info = trace.get('result', {})

        tool_call_count = metrics.get('tool_calls', 0)
        llm_call_count = metrics.get('llm_calls', 0)
        verdict = result_info.get('verdict', 'UNKNOWN')

        result.total_tool_calls += tool_call_count
        result.total_llm_calls += llm_call_count

        # Token stats
        tokens = metrics.get('tokens', {})
        result.total_tokens += tokens.get('total', 0)
        result.total_cached_tokens += tokens.get('cached', 0)

        # Cost stats
        cost = metrics.get('cost', {})
        result.total_cost_usd += cost.get('total_cost_usd', 0)

        # Verdict counting
        if verdict == 'TP':
            result.tp_cases += 1
        elif verdict == 'FP':
            result.fp_cases += 1
        else:
            result.unknown_cases += 1

        # Extract tool calls
        tool_calls = extract_tool_calls_from_trace(trace)

        # Count per tool
        tool_counts = defaultdict(int)
        for tc in tool_calls:
            tool_name = tc['name']
            tool_counts[tool_name] += 1
            tool_calls_by_verdict[tool_name][verdict] += 1

        # Record per-case counts for each tool
        all_tools = set(tool_calls_by_tool.keys()) | set(tool_counts.keys())
        for tool_name in all_tools:
            tool_calls_by_tool[tool_name].append(tool_counts.get(tool_name, 0))

        # Case details
        result.case_details.append({
            'alert_id': trace.get('alert_id', 'unknown'),
            'verdict': verdict,
            'failure_type': result_info.get('failure_type'),
            'tool_calls': tool_call_count,
            'llm_calls': llm_call_count,
            'tokens': tokens.get('total', 0),
            'cached_tokens': tokens.get('cached', 0),
            'cost_usd': cost.get('total_cost_usd', 0),
            'tools_used': list(tool_counts.keys()),
            'tool_counts': dict(tool_counts),
        })

    # Compute averages
    if result.total_cases > 0:
        result.avg_tool_calls_per_case = result.total_tool_calls / result.total_cases
        result.avg_llm_calls_per_case = result.total_llm_calls / result.total_cases
        result.avg_tokens_per_case = result.total_tokens / result.total_cases
        result.avg_cost_per_case = result.total_cost_usd / result.total_cases

    if result.total_tokens > 0:
        result.cache_hit_rate = result.total_cached_tokens / result.total_tokens

    # Build tool stats
    for tool_name, calls_list in tool_calls_by_tool.items():
        stats = ToolCallStats(name=tool_name)
        stats.total_calls = sum(calls_list)
        stats.calls_per_case = calls_list
        stats.calls_in_tp = tool_calls_by_verdict[tool_name].get('TP', 0)
        stats.calls_in_fp = tool_calls_by_verdict[tool_name].get('FP', 0)
        stats.calls_in_unknown = tool_calls_by_verdict[tool_name].get('UNKNOWN', 0)
        stats.compute_stats(result.total_cases)
        result.tool_stats[tool_name] = stats

    return result


def print_analysis_report(result: AnalysisResult):
    """Print analysis report to console"""
    print("\n" + "=" * 70)
    print("TOOL CALL ANALYSIS REPORT")
    print("=" * 70)

    print(f"\n## Overview")
    print(f"Total Cases: {result.total_cases}")
    print(f"  - TP: {result.tp_cases}")
    print(f"  - FP: {result.fp_cases}")
    print(f"  - Unknown: {result.unknown_cases}")

    print(f"\n## Call Statistics")
    print(f"Total Tool Calls: {result.total_tool_calls}")
    print(f"Total LLM Calls: {result.total_llm_calls}")
    print(f"Avg Tool Calls/Case: {result.avg_tool_calls_per_case:.2f}")
    print(f"Avg LLM Calls/Case: {result.avg_llm_calls_per_case:.2f}")

    print(f"\n## Token Statistics")
    print(f"Total Tokens: {result.total_tokens:,}")
    print(f"Cached Tokens: {result.total_cached_tokens:,}")
    print(f"Cache Hit Rate: {result.cache_hit_rate:.1%}")
    print(f"Avg Tokens/Case: {result.avg_tokens_per_case:,.0f}")

    print(f"\n## Cost Statistics")
    print(f"Total Cost: ${result.total_cost_usd:.4f}")
    print(f"Avg Cost/Case: ${result.avg_cost_per_case:.6f}")

    print(f"\n## Tool Usage Statistics")
    print("-" * 70)
    print(f"{'Tool Name':<30} {'Total':<8} {'Avg/Case':<10} {'Usage%':<8} {'TP':<6} {'FP':<6}")
    print("-" * 70)

    # Sort by total calls
    sorted_tools = sorted(result.tool_stats.values(), key=lambda x: x.total_calls, reverse=True)

    for stats in sorted_tools:
        print(f"{stats.name:<30} {stats.total_calls:<8} {stats.avg_calls_per_case:<10.2f} "
              f"{stats.usage_rate:<8.1%} {stats.calls_in_tp:<6} {stats.calls_in_fp:<6}")

    print("-" * 70)


def save_analysis_result(result: AnalysisResult, output_path: Path):
    """Save analysis result to JSON"""
    # Convert to dict
    output = {
        'summary': {
            'total_cases': result.total_cases,
            'tp_cases': result.tp_cases,
            'fp_cases': result.fp_cases,
            'unknown_cases': result.unknown_cases,
            'total_tool_calls': result.total_tool_calls,
            'total_llm_calls': result.total_llm_calls,
            'avg_tool_calls_per_case': result.avg_tool_calls_per_case,
            'avg_llm_calls_per_case': result.avg_llm_calls_per_case,
            'total_tokens': result.total_tokens,
            'cached_tokens': result.total_cached_tokens,
            'cache_hit_rate': result.cache_hit_rate,
            'avg_tokens_per_case': result.avg_tokens_per_case,
            'total_cost_usd': result.total_cost_usd,
            'avg_cost_per_case': result.avg_cost_per_case,
        },
        'tool_stats': {
            name: {
                'name': stats.name,
                'total_calls': stats.total_calls,
                'avg_calls_per_case': stats.avg_calls_per_case,
                'max_calls_in_case': stats.max_calls_in_case,
                'cases_using_tool': stats.cases_using_tool,
                'usage_rate': stats.usage_rate,
                'calls_in_tp': stats.calls_in_tp,
                'calls_in_fp': stats.calls_in_fp,
                'calls_in_unknown': stats.calls_in_unknown,
            }
            for name, stats in result.tool_stats.items()
        },
        'case_details': result.case_details,
    }

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"\nAnalysis saved to: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze tool call distribution from TriGuard evaluation traces"
    )
    parser.add_argument(
        "--traces-dir", "-t",
        help="Directory containing trace JSON files"
    )
    parser.add_argument(
        "--evaluation-result", "-e",
        help="Evaluation result JSON file (contains trace_file paths)"
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file for analysis results (JSON)"
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress console output"
    )

    args = parser.parse_args()

    if not args.traces_dir and not args.evaluation_result:
        parser.error("Either --traces-dir or --evaluation-result must be provided")

    # Load traces
    traces = []

    if args.traces_dir:
        traces_dir = Path(args.traces_dir)
        if not traces_dir.exists():
            print(f"Error: Traces directory not found: {traces_dir}")
            sys.exit(1)

        for trace_file in traces_dir.glob("*_trace.json"):
            trace = load_trace_file(trace_file)
            if trace:
                traces.append(trace)

        print(f"Loaded {len(traces)} traces from {traces_dir}")

    if args.evaluation_result:
        eval_path = Path(args.evaluation_result)
        if not eval_path.exists():
            print(f"Error: Evaluation result not found: {eval_path}")
            sys.exit(1)

        with open(eval_path, 'r', encoding='utf-8') as f:
            eval_result = json.load(f)

        # Extract trace file paths from evaluation result
        details = eval_result.get('details', [])
        for detail in details:
            trace_file = detail.get('trace_file')
            if trace_file:
                trace = load_trace_file(Path(trace_file))
                if trace:
                    traces.append(trace)

        print(f"Loaded {len(traces)} traces from evaluation result")

    if not traces:
        print("No traces found to analyze")
        sys.exit(1)

    # Analyze
    result = analyze_traces(traces)

    # Print report
    if not args.quiet:
        print_analysis_report(result)

    # Save if output specified
    if args.output:
        save_analysis_result(result, Path(args.output))


if __name__ == "__main__":
    main()
