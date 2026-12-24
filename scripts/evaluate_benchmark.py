#!/usr/bin/env python3
"""
TriGuard Benchmark Evaluation Script

Config-driven evaluation of TriGuard on OWASP BenchmarkJava.

Usage:
    # Run with config file
    python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml

    # Dry run (show stats only)
    python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml --dry-run

    # Override sampling
    python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml --sample 10 --fps-only
"""

import argparse
import os
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from triguard.config import load_config
from triguard.evaluation import EvaluationRunner, EvalReportGenerator


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate TriGuard on OWASP BenchmarkJava"
    )

    # Config file
    parser.add_argument(
        '--config',
        type=str,
        required=True,
        help='Path to YAML config file'
    )

    # CLI overrides for sampling
    parser.add_argument(
        '--sample',
        type=int,
        default=None,
        help='Override sample size'
    )
    parser.add_argument(
        '--fps-only',
        action='store_true',
        help='Only evaluate false positive cases'
    )
    parser.add_argument(
        '--tps-only',
        action='store_true',
        help='Only evaluate true positive cases'
    )
    parser.add_argument(
        '--balanced',
        action='store_true',
        help='Use balanced sampling (equal FP and TP)'
    )
    parser.add_argument(
        '--vuln-type',
        type=str,
        default=None,
        help='Filter by vulnerability type (sqli, xss, cmdi, etc.)'
    )
    parser.add_argument(
        '--seed',
        type=int,
        default=None,
        help='Override random seed'
    )

    # Parallel execution
    parser.add_argument(
        '--parallel',
        action='store_true',
        help='Enable parallel execution with multiple workers'
    )
    parser.add_argument(
        '--workers',
        type=int,
        default=5,
        help='Number of parallel workers (default: 5)'
    )
    parser.add_argument(
        '--resume',
        action='store_true',
        help='Resume from previous run, skip cases with existing trace files'
    )

    # Analysis mode
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Show statistics only, do not run analysis'
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Verbose output'
    )

    args = parser.parse_args()

    # Load config
    config = load_config(args.config)

    # Apply CLI overrides
    if args.sample is not None:
        config.sampling.size = args.sample
    if args.fps_only:
        config.sampling.fps_only = True
        config.sampling.tps_only = False
    if args.tps_only:
        config.sampling.tps_only = True
        config.sampling.fps_only = False
    if args.balanced:
        config.sampling.strategy = 'balanced'
    if args.vuln_type:
        config.sampling.vuln_type = args.vuln_type
    if args.seed is not None:
        config.sampling.seed = args.seed
    if args.verbose:
        config.analysis.verbose = True

    # Check API key
    api_key_env = config.llm.api_key_env
    if not args.dry_run and not os.environ.get(api_key_env):
        print(f"Error: {api_key_env} environment variable not set")
        print(f"Set it with: export {api_key_env}='your-key'")
        sys.exit(1)

    # Print config summary
    print("=" * 70)
    print("TriGuard Benchmark Evaluation")
    print("=" * 70)
    print(f"Config: {args.config}")
    print(f"SAST Tool: {config.sast_tool.name}")
    print(f"Result File: {config.sast_tool.result_file}")
    print(f"Ground Truth: {config.ground_truth.file}")
    print(f"Output: {config.output.dir}")
    print(f"LLM: {config.llm.provider}/{config.llm.model}")
    print()

    # Initialize runner
    runner = EvaluationRunner(config)

    # Load data
    print("Loading data...")
    alerts, gt_loader = runner.load_data()
    gt_stats = gt_loader.get_statistics()

    print(f"  Total test cases: {gt_stats['total']}")
    print(f"  Real vulnerabilities: {gt_stats['real_vulns']}")
    print(f"  Non-vulnerabilities (potential FPs): {gt_stats['non_vulns']}")
    print(f"  Total CodeQL alerts on Benchmark tests: {len(alerts)}")

    # Prepare cases
    print("\nPreparing evaluation cases...")
    cases = runner.prepare_cases(alerts)

    fp_count = sum(1 for c in cases if c.is_fp_by_ground_truth is True)
    tp_count = sum(1 for c in cases if c.is_fp_by_ground_truth is False)
    print(f"  Cases to evaluate: {len(cases)} (FP: {fp_count}, TP: {tp_count})")

    # Show sample details
    if config.analysis.verbose or len(cases) <= 20:
        print("\nSampled cases:")
        for i, case in enumerate(cases[:20]):
            gt_label = case.ground_truth.label if case.ground_truth else 'Unknown'
            print(f"  {i+1}. {case.alert.test_name} [{case.alert.rule_id}] -> {gt_label}")
        if len(cases) > 20:
            print(f"  ... and {len(cases) - 20} more")

    if args.dry_run:
        print("\n[Dry run - not running actual analysis]")
        return

    # Run evaluation
    print("\n" + "=" * 70)
    print("Starting TriGuard Analysis")
    print("=" * 70)

    if args.parallel:
        print(f"Mode: Parallel ({args.workers} workers)")
        if args.resume:
            print("Resume: Enabled (will skip completed cases)")
        triguard_results, eval_result = runner.run_parallel(
            cases, max_workers=args.workers, resume=args.resume
        )
    else:
        print("Mode: Serial")
        triguard_results, eval_result = runner.run(cases)

    # Generate reports
    print("\n" + "=" * 70)
    print("Generating Reports")
    print("=" * 70)

    reporter = EvalReportGenerator(config.output.dir)
    reporter.generate(eval_result, triguard_results, cases, config.output.formats)


if __name__ == '__main__':
    main()
