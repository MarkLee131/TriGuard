#!/usr/bin/env python3
"""Analyze early termination patterns from trace files."""

import argparse
import json
from pathlib import Path
from collections import defaultdict
import statistics

def load_traces(trace_dir: str) -> list:
    """Load all trace JSON files from a directory."""
    traces = []
    trace_path = Path(trace_dir)
    for json_file in trace_path.glob("*_trace.json"):
        try:
            with open(json_file, 'r') as f:
                data = json.load(f)
                traces.append(data)
        except Exception as e:
            print(f"Error loading {json_file}: {e}")
    return traces


def analyze_termination(traces: list):
    """Analyze early termination patterns."""
    # Count phases executed based on steps
    termination_stats = {
        'after_mo': {'count': 0, 'tokens': [], 'verdicts': []},  # FP detected at M-O
        'after_io': {'count': 0, 'tokens': [], 'verdicts': []},  # FP detected at I-O
        'full': {'count': 0, 'tokens': [], 'verdicts': []},       # All phases completed
    }

    phase_patterns = defaultdict(int)

    for trace in traces:
        steps = trace.get('steps', [])
        result = trace.get('result', {})
        verdict = result.get('verdict', 'UNKNOWN')
        metrics = trace.get('metrics', {})
        tokens = metrics.get('tokens', {}).get('total', 0)

        # Analyze phases from steps
        phases_seen = set()
        for step in steps:
            content = ''
            if step.get('type') == 'llm_call':
                input_msgs = step.get('input', {}).get('messages', [])
                for msg in input_msgs:
                    if msg.get('role') == 'human':
                        content = msg.get('content', '')
                        break

            if 'Phase 1' in content or 'Intent-Mechanism' in content:
                phases_seen.add('IM')
            if 'Phase 2' in content or 'Mechanism-Observation' in content:
                phases_seen.add('MO')
            if 'Phase 3' in content or 'Intent-Observation' in content:
                phases_seen.add('IO')
            if 'Final Verdict' in content:
                phases_seen.add('FINAL')

        pattern = '-'.join(sorted(phases_seen))
        phase_patterns[pattern] += 1

        # Determine termination point
        if 'IO' in phases_seen and 'FINAL' in phases_seen:
            termination_stats['full']['count'] += 1
            termination_stats['full']['tokens'].append(tokens)
            termination_stats['full']['verdicts'].append(verdict)
        elif 'IO' in phases_seen:
            termination_stats['after_io']['count'] += 1
            termination_stats['after_io']['tokens'].append(tokens)
            termination_stats['after_io']['verdicts'].append(verdict)
        elif 'MO' in phases_seen:
            termination_stats['after_mo']['count'] += 1
            termination_stats['after_mo']['tokens'].append(tokens)
            termination_stats['after_mo']['verdicts'].append(verdict)

    print("=" * 70)
    print("Early Termination Analysis")
    print("=" * 70)

    print("\n## Phase Patterns Observed\n")
    for pattern, count in sorted(phase_patterns.items(), key=lambda x: -x[1]):
        print(f"  {pattern}: {count}")

    print("\n## Termination Point Statistics\n")
    total = len(traces)

    for point, stats in termination_stats.items():
        n = stats['count']
        if n > 0:
            avg_tokens = statistics.mean(stats['tokens'])
            tp_count = stats['verdicts'].count('TP')
            fp_count = stats['verdicts'].count('FP')
            print(f"\n### {point.upper()}")
            print(f"  Count:        {n} ({n/total*100:.1f}%)")
            print(f"  Avg Tokens:   {avg_tokens:,.0f}")
            print(f"  TP verdicts:  {tp_count}")
            print(f"  FP verdicts:  {fp_count}")

    # Calculate potential savings from early termination
    print("\n## Token Savings Analysis\n")
    if termination_stats['full']['tokens']:
        full_avg = statistics.mean(termination_stats['full']['tokens'])
        print(f"  Full check avg tokens:    {full_avg:,.0f}")

        for point in ['after_mo', 'after_io']:
            if termination_stats[point]['tokens']:
                avg = statistics.mean(termination_stats[point]['tokens'])
                savings = (full_avg - avg) / full_avg * 100
                print(f"  {point} avg tokens: {avg:,.0f} ({savings:.1f}% savings vs full)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("trace_dir", help="directory of *_trace.json files")
    trace_dir = ap.parse_args().trace_dir
    print(f"Loading traces from: {trace_dir}")
    traces = load_traces(trace_dir)
    print(f"Loaded {len(traces)} traces\n")

    analyze_termination(traces)


if __name__ == "__main__":
    main()
