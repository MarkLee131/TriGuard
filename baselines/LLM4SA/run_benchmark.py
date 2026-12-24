#!/usr/bin/env python3
"""
LLM4SA Benchmark Evaluation Script

Evaluates LLM4SA on the OWASP Benchmark Java dataset.

Usage:
    python run_benchmark.py --config config.yaml
    python run_benchmark.py --sarif results.sarif --gt expected.csv --src src/
"""

import os
import sys
import json
import logging
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from llm4sa.llm import LLMClient
from llm4sa.adapter import (
    load_sarif, load_ground_truth, load_source_code,
    prepare_analysis_input, Alert, GroundTruth
)
from llm4sa.analyzer import LLM4SAAnalyzer, AnalysisResult

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class EvaluationMetrics:
    """Metrics for FP detection performance."""
    total: int = 0
    true_positives: int = 0   # Correctly identified FP
    false_positives: int = 0  # Incorrectly called FP (was TP)
    false_negatives: int = 0  # Missed FP (called TP but was FP)
    true_negatives: int = 0   # Correctly identified TP
    unknown: int = 0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def accuracy(self) -> float:
        total = self.true_positives + self.false_positives + \
                self.false_negatives + self.true_negatives
        return (self.true_positives + self.true_negatives) / total if total > 0 else 0.0


@dataclass
class EvaluationResult:
    """Full evaluation result."""
    metrics: EvaluationMetrics = field(default_factory=EvaluationMetrics)
    by_category: Dict[str, EvaluationMetrics] = field(default_factory=dict)
    details: List[Dict] = field(default_factory=list)
    total_tokens: int = 0
    runtime_seconds: float = 0.0


def load_checkpoint(output_dir: str) -> Dict[str, dict]:
    """Load existing results for checkpoint/resume."""
    checkpoint_file = Path(output_dir) / "detailed_results.json"
    if checkpoint_file.exists():
        try:
            with open(checkpoint_file) as f:
                data = json.load(f)
                return {r['test_name']: r for r in data.get('results', [])}
        except Exception as e:
            logger.warning(f"Failed to load checkpoint: {e}")
    return {}


def save_checkpoint(output_dir: str, details: List[dict], model: str, n_samples: int):
    """Save intermediate results for checkpoint/resume."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    with open(out_path / "detailed_results.json", 'w') as f:
        json.dump({
            'method': 'LLM4SA',
            'model': model,
            'n_samples': n_samples,
            'timestamp': datetime.now().isoformat(),
            'total_warnings': len(details),
            'results': details,
        }, f, indent=2)


def evaluate(
    sarif_path: str,
    gt_path: str,
    src_dir: str,
    model: str = "gpt-4o",
    n_samples: int = 7,
    sample_size: Optional[int] = None,
    output_dir: Optional[str] = None,
    verbose: bool = False,
    n_workers: int = 8,
) -> EvaluationResult:
    """
    Run LLM4SA evaluation on OWASP Benchmark.

    Args:
        sarif_path: Path to CodeQL SARIF file
        gt_path: Path to ground truth CSV
        src_dir: Directory containing Java source files
        model: LLM model to use
        n_samples: Number of samples for voting
        sample_size: Limit number of cases (None = all)
        output_dir: Directory to save results
        verbose: Print detailed progress
        n_workers: Number of parallel workers (default: 8)

    Returns:
        EvaluationResult with metrics and details
    """
    start_time = datetime.now()

    # Create output directory
    if output_dir:
        Path(output_dir).mkdir(parents=True, exist_ok=True)

    # Load checkpoint if exists (for resume)
    completed_cases = load_checkpoint(output_dir) if output_dir else {}
    if completed_cases:
        logger.info(f"Loaded checkpoint with {len(completed_cases)} completed cases")

    # Load ground truth first (needed for filtering)
    logger.info(f"Loading ground truth from {gt_path}")
    ground_truth = load_ground_truth(gt_path)
    logger.info(f"Loaded {len(ground_truth)} ground truth entries")

    # Load SARIF with CWE-based filtering (same logic as TriGuard)
    logger.info(f"Loading SARIF from {sarif_path}")
    matched_alerts = load_sarif(sarif_path, ground_truth=ground_truth)
    logger.info(f"Loaded {len(matched_alerts)} alerts after CWE matching and deduplication")

    # Sample if requested
    if sample_size and sample_size < len(matched_alerts):
        import random
        random.seed(42)
        matched_alerts = random.sample(matched_alerts, sample_size)
        logger.info(f"Sampled {sample_size} alerts")

    # Prepare cases (skip already completed ones)
    cases = []
    skipped = 0
    for alert in matched_alerts:
        if alert.test_name in completed_cases:
            skipped += 1
            continue

        source_code = load_source_code(src_dir, alert.test_name)
        if source_code is None:
            logger.warning(f"Source not found for {alert.test_name}, skipping")
            continue

        bug_report, code_snippet = prepare_analysis_input(alert, source_code)
        cases.append((alert, code_snippet, bug_report, ground_truth[alert.test_name]))

    logger.info(f"Prepared {len(cases)} cases for analysis (skipped {skipped} already completed)")

    # Initialize results with checkpoint data
    details = list(completed_cases.values())
    details_lock = threading.Lock()
    progress_lock = threading.Lock()
    completed_count = [len(completed_cases)]
    total_cases = len(cases) + len(completed_cases)

    def analyze_case(case_data: Tuple) -> dict:
        """Analyze a single case (thread-safe)."""
        alert, code_snippet, bug_report, gt = case_data

        # Each thread needs its own analyzer instance
        llm_client = LLMClient(model=model)
        analyzer = LLM4SAAnalyzer(llm_client, n_samples=n_samples)

        try:
            result = analyzer.analyze(alert, code_snippet, bug_report)
        except Exception as e:
            logger.error(f"Analysis failed for {alert.test_name}: {e}")
            result = AnalysisResult(
                alert=alert,
                verdict="UNKNOWN",
                raw_responses=[],
                votes={"tp": 0, "fp": 0, "unknown": 0},
                total_tokens=0,
            )

        gt_is_fp = not gt.is_vulnerable
        pred_is_fp = result.verdict == "FP"

        detail = {
            'test_name': alert.test_name,
            'category': alert.category,
            'rule_id': alert.rule_id,
            'file_path': alert.file_path,
            'line_number': alert.line_number,
            'ground_truth': 'FP' if gt_is_fp else 'TP',
            'prediction': result.verdict,
            'votes': result.votes,
            'correct': (gt_is_fp == pred_is_fp) if result.verdict != "UNKNOWN" else None,
            'tokens': result.total_tokens,
            'raw_responses': result.raw_responses,
        }

        with progress_lock:
            completed_count[0] += 1
            logger.info(f"[{completed_count[0]}/{total_cases}] {alert.test_name} ({alert.category}): "
                       f"GT={'FP' if gt_is_fp else 'TP'}, Pred={result.verdict}, Votes={result.votes}")

        return detail

    # Run analysis in parallel
    logger.info(f"Starting parallel analysis with {n_workers} workers...")

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = {executor.submit(analyze_case, case): case[0].test_name for case in cases}

        for future in as_completed(futures):
            test_name = futures[future]
            try:
                detail = future.result()
                with details_lock:
                    details.append(detail)
                    # Save checkpoint every 50 cases
                    if len(details) % 50 == 0 and output_dir:
                        save_checkpoint(output_dir, details, model, n_samples)
            except Exception as e:
                logger.error(f"Failed to process {test_name}: {e}")

    # Final checkpoint save
    if output_dir:
        save_checkpoint(output_dir, details, model, n_samples)

    # Calculate metrics from all details (including checkpoint data)
    metrics = EvaluationMetrics()
    by_category: Dict[str, EvaluationMetrics] = {}
    total_tokens = 0
    for d in details:
        gt_is_fp = d['ground_truth'] == 'FP'
        pred_is_fp = d['prediction'] == 'FP'
        total_tokens += d.get('tokens', 0)

        if d['prediction'] == "UNKNOWN":
            metrics.unknown += 1
        elif gt_is_fp and pred_is_fp:
            metrics.true_positives += 1
        elif not gt_is_fp and pred_is_fp:
            metrics.false_positives += 1
        elif gt_is_fp and not pred_is_fp:
            metrics.false_negatives += 1
        else:
            metrics.true_negatives += 1
        metrics.total += 1

        # Track by category
        cat = d['category']
        if cat not in by_category:
            by_category[cat] = EvaluationMetrics()
        cat_metrics = by_category[cat]
        if d['prediction'] == "UNKNOWN":
            cat_metrics.unknown += 1
        elif gt_is_fp and pred_is_fp:
            cat_metrics.true_positives += 1
        elif not gt_is_fp and pred_is_fp:
            cat_metrics.false_positives += 1
        elif gt_is_fp and not pred_is_fp:
            cat_metrics.false_negatives += 1
        else:
            cat_metrics.true_negatives += 1
        cat_metrics.total += 1

    # Calculate runtime
    runtime = (datetime.now() - start_time).total_seconds()

    # Build result
    eval_result = EvaluationResult(
        metrics=metrics,
        by_category=by_category,
        details=details,
        total_tokens=total_tokens,
        runtime_seconds=runtime,
    )

    # Print summary
    print_summary(eval_result, model, n_samples)

    # Save results
    if output_dir:
        save_results(eval_result, output_dir, model, n_samples)

    return eval_result


def print_summary(result: EvaluationResult, model: str = "unknown", n_samples: int = 7):
    """Print evaluation summary."""
    m = result.metrics

    # Calculate token statistics
    tokens_list = [d['tokens'] for d in result.details if d['tokens'] > 0]
    avg_tokens = sum(tokens_list) / len(tokens_list) if tokens_list else 0
    min_tokens = min(tokens_list) if tokens_list else 0
    max_tokens = max(tokens_list) if tokens_list else 0

    print("\n" + "=" * 70)
    print("LLM4SA EVALUATION RESULTS")
    print("=" * 70)

    print(f"\nModel: {model}")
    print(f"Samples per warning: {n_samples}")
    print(f"\nTotal evaluated: {m.total}")
    print(f"Unknown verdicts: {m.unknown}")
    print(f"Runtime: {result.runtime_seconds:.1f}s")

    print(f"\nToken Statistics:")
    print(f"  Total tokens:       {result.total_tokens:,}")
    print(f"  Avg per warning:    {avg_tokens:,.1f}")
    print(f"  Min per warning:    {min_tokens:,}")
    print(f"  Max per warning:    {max_tokens:,}")

    print(f"\nConfusion Matrix (FP Detection):")
    print(f"  TP (correctly identified FP): {m.true_positives}")
    print(f"  FP (wrongly called FP):       {m.false_positives}")
    print(f"  FN (missed FP):               {m.false_negatives}")
    print(f"  TN (correctly identified TP): {m.true_negatives}")

    print(f"\nMetrics:")
    print(f"  Precision: {m.precision:.4f}")
    print(f"  Recall:    {m.recall:.4f}")
    print(f"  F1 Score:  {m.f1:.4f}")
    print(f"  Accuracy:  {m.accuracy:.4f}")

    print("\n" + "-" * 70)
    print("Results by Category:")
    print("-" * 70)
    print(f"{'Category':<15} {'Total':>6} {'TP':>5} {'FP':>5} {'FN':>5} {'TN':>5} {'Prec':>7} {'Rec':>7} {'F1':>7}")

    for cat in sorted(result.by_category.keys()):
        cm = result.by_category[cat]
        print(f"{cat:<15} {cm.total:>6} {cm.true_positives:>5} {cm.false_positives:>5} "
              f"{cm.false_negatives:>5} {cm.true_negatives:>5} "
              f"{cm.precision:>7.3f} {cm.recall:>7.3f} {cm.f1:>7.3f}")

    print("=" * 70)


def save_results(result: EvaluationResult, output_dir: str, model: str = "unknown", n_samples: int = 7):
    """Save results to files."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Calculate token statistics
    tokens_list = [d['tokens'] for d in result.details if d['tokens'] > 0]
    avg_tokens = sum(tokens_list) / len(tokens_list) if tokens_list else 0
    min_tokens = min(tokens_list) if tokens_list else 0
    max_tokens = max(tokens_list) if tokens_list else 0

    # Save summary results (without raw responses)
    summary_dict = {
        'method': 'LLM4SA',
        'model': model,
        'n_samples': n_samples,
        'timestamp': datetime.now().isoformat(),
        'metrics': {
            'total': result.metrics.total,
            'true_positives': result.metrics.true_positives,
            'false_positives': result.metrics.false_positives,
            'false_negatives': result.metrics.false_negatives,
            'true_negatives': result.metrics.true_negatives,
            'unknown': result.metrics.unknown,
            'precision': result.metrics.precision,
            'recall': result.metrics.recall,
            'f1': result.metrics.f1,
            'accuracy': result.metrics.accuracy,
        },
        'token_stats': {
            'total_tokens': result.total_tokens,
            'avg_tokens_per_warning': round(avg_tokens, 2),
            'min_tokens': min_tokens,
            'max_tokens': max_tokens,
        },
        'by_category': {
            cat: {
                'total': m.total,
                'true_positives': m.true_positives,
                'false_positives': m.false_positives,
                'false_negatives': m.false_negatives,
                'true_negatives': m.true_negatives,
                'precision': m.precision,
                'recall': m.recall,
                'f1': m.f1,
            }
            for cat, m in result.by_category.items()
        },
        'runtime_seconds': result.runtime_seconds,
    }

    with open(out_path / 'summary.json', 'w') as f:
        json.dump(summary_dict, f, indent=2)

    # Save detailed results (with raw responses) for archiving
    details_for_archive = []
    for d in result.details:
        details_for_archive.append({
            'test_name': d['test_name'],
            'category': d['category'],
            'rule_id': d['rule_id'],
            'file_path': d.get('file_path', ''),
            'line_number': d.get('line_number', 0),
            'ground_truth': d['ground_truth'],
            'prediction': d['prediction'],
            'votes': d['votes'],
            'correct': d['correct'],
            'tokens': d['tokens'],
            'raw_responses': d.get('raw_responses', []),
        })

    with open(out_path / 'detailed_results.json', 'w') as f:
        json.dump({
            'method': 'LLM4SA',
            'model': model,
            'n_samples': n_samples,
            'timestamp': datetime.now().isoformat(),
            'total_warnings': len(details_for_archive),
            'total_tokens': result.total_tokens,
            'results': details_for_archive,
        }, f, indent=2)

    # Save per-warning token statistics as CSV for easy analysis
    import csv
    with open(out_path / 'token_stats.csv', 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['test_name', 'category', 'ground_truth', 'prediction', 'correct', 'tokens', 'votes_tp', 'votes_fp', 'votes_unknown'])
        for d in result.details:
            writer.writerow([
                d['test_name'],
                d['category'],
                d['ground_truth'],
                d['prediction'],
                d['correct'],
                d['tokens'],
                d['votes'].get('tp', 0),
                d['votes'].get('fp', 0),
                d['votes'].get('unknown', 0),
            ])

    logger.info(f"Results saved to {out_path}")
    logger.info(f"  - summary.json: Metrics and token statistics")
    logger.info(f"  - detailed_results.json: Full results with raw LLM responses")
    logger.info(f"  - token_stats.csv: Per-warning token statistics")


def main():
    parser = argparse.ArgumentParser(
        description='LLM4SA Evaluation on OWASP Benchmark'
    )

    parser.add_argument(
        '--sarif', '-s',
        default='../../evaluation/BenchmarkJava/results/Benchmark_1.2-codeql_java-security-extended.sarif',
        help='Path to SARIF file'
    )
    parser.add_argument(
        '--gt', '-g',
        default='../../evaluation/BenchmarkJava/expectedresults-1.2.csv',
        help='Path to ground truth CSV'
    )
    parser.add_argument(
        '--src', '-d',
        default='../../evaluation/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode',
        help='Path to source directory'
    )
    parser.add_argument(
        '--model', '-m',
        default='gpt-5.4-mini',
        help='LLM model to use'
    )
    parser.add_argument(
        '--samples', '-n',
        type=int, default=7,
        help='Number of samples for voting (default: 7)'
    )
    parser.add_argument(
        '--limit', '-l',
        type=int, default=None,
        help='Limit number of cases to analyze'
    )
    parser.add_argument(
        '--output', '-o',
        default='./results',
        help='Output directory'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Verbose output'
    )
    parser.add_argument(
        '--workers', '-w',
        type=int, default=8,
        help='Number of parallel workers (default: 8)'
    )

    args = parser.parse_args()

    # Resolve paths relative to script location
    script_dir = Path(__file__).parent
    sarif_path = (script_dir / args.sarif).resolve()
    gt_path = (script_dir / args.gt).resolve()
    src_dir = (script_dir / args.src).resolve()

    # Check files exist
    if not sarif_path.exists():
        logger.error(f"SARIF file not found: {sarif_path}")
        sys.exit(1)
    if not gt_path.exists():
        logger.error(f"Ground truth file not found: {gt_path}")
        sys.exit(1)
    if not src_dir.exists():
        logger.error(f"Source directory not found: {src_dir}")
        sys.exit(1)

    # Run evaluation
    evaluate(
        sarif_path=str(sarif_path),
        gt_path=str(gt_path),
        src_dir=str(src_dir),
        model=args.model,
        n_samples=args.samples,
        sample_size=args.limit,
        output_dir=args.output,
        verbose=args.verbose,
        n_workers=args.workers,
    )


if __name__ == '__main__':
    main()
