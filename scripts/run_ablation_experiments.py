#!/usr/bin/env python3
"""
Run ablation experiments for TriGuard with full metrics calculation.

This script runs ablation experiments and calculates F1, Precision, Recall.

Ablation modes:
1. no_rule_semantics: Agent without Intent/Mechanism context
2. no_im_check: Skip I-M consistency check
3. no_mo_check: Skip M-O consistency check
4. im_only: Only I-M check determines verdict
5. mo_only: Only M-O check determines verdict
6. no_io_check: Skip I-O consistency check
"""

import argparse
import json
import csv
import sys
import time
import random
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from triguard.config import load_config, TriGuardConfig, AblationConfig
from triguard.adapters import get_sast_adapter
from triguard.agent.executor import TriGuardAgent
from triguard.agent.state import AlertContext


# Ablation modes (driven by AblationConfig(mode=...); no separate config files needed)
ABLATION_MODES = ["no_rule_semantics", "no_im_check", "no_mo_check", "im_only", "no_io_check", "mo_only"]


@dataclass
class AblationMetrics:
    """Metrics for an ablation experiment."""
    mode: str
    total_cases: int = 0

    # Confusion matrix (for FP detection task)
    # TP = correctly identified FP (predicted FP, actual FP)
    # FP = incorrectly identified FP (predicted FP, actual TP)
    # FN = missed FP (predicted TP, actual FP)
    # TN = correctly identified TP (predicted TP, actual TP)
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    unknown: int = 0

    # Cost metrics
    total_duration_sec: float = 0.0
    total_tool_calls: int = 0

    details: List[Dict] = field(default_factory=list)

    @property
    def precision(self) -> float:
        """Precision for FP detection."""
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        """Recall for FP detection."""
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        """F1 score for FP detection."""
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def accuracy(self) -> float:
        """Overall accuracy."""
        total = self.true_positives + self.false_positives + \
                self.false_negatives + self.true_negatives
        return (self.true_positives + self.true_negatives) / total if total > 0 else 0.0

    def to_dict(self) -> Dict:
        return {
            'mode': self.mode,
            'total_cases': self.total_cases,
            'confusion_matrix': {
                'TP': self.true_positives,
                'FP': self.false_positives,
                'FN': self.false_negatives,
                'TN': self.true_negatives,
                'unknown': self.unknown,
            },
            'metrics': {
                'precision': f"{self.precision:.4f}",
                'recall': f"{self.recall:.4f}",
                'f1_score': f"{self.f1_score:.4f}",
                'accuracy': f"{self.accuracy:.4f}",
            },
            'cost': {
                'total_duration_sec': f"{self.total_duration_sec:.2f}",
                'avg_duration_sec': f"{self.total_duration_sec / self.total_cases:.2f}" if self.total_cases > 0 else "0.00",
                'total_tool_calls': self.total_tool_calls,
            }
        }

    def print_summary(self):
        """Print a formatted summary of metrics."""
        print(f"\n{'='*60}")
        print(f"ABLATION RESULTS: {self.mode}")
        print(f"{'='*60}")
        print(f"Total cases evaluated: {self.total_cases}")
        print()
        print("Confusion Matrix (FP detection):")
        print(f"  TP (correct FP): {self.true_positives}")
        print(f"  FP (wrong FP):   {self.false_positives}")
        print(f"  FN (missed FP):  {self.false_negatives}")
        print(f"  TN (correct TP): {self.true_negatives}")
        print(f"  Unknown:         {self.unknown}")
        print()
        print("Metrics:")
        print(f"  Precision: {self.precision:.4f} ({self.precision*100:.2f}%)")
        print(f"  Recall:    {self.recall:.4f} ({self.recall*100:.2f}%)")
        print(f"  F1 Score:  {self.f1_score:.4f} ({self.f1_score*100:.2f}%)")
        print(f"  Accuracy:  {self.accuracy:.4f} ({self.accuracy*100:.2f}%)")
        print()
        print("Cost:")
        print(f"  Total time: {self.total_duration_sec:.2f}s")
        if self.total_cases > 0:
            print(f"  Avg time/case: {self.total_duration_sec/self.total_cases:.2f}s")
        print(f"  Total tool calls: {self.total_tool_calls}")
        print(f"{'='*60}\n")


def load_ground_truth(gt_file: str) -> Dict[str, bool]:
    """
    Load ground truth from CSV file.

    Returns:
        Dict mapping test_name -> is_real_vulnerability (True = TP, False = FP)
    """
    ground_truth = {}
    with open(gt_file, 'r') as f:
        reader = csv.reader(f)
        next(reader)  # Skip header
        for row in reader:
            if len(row) >= 3:
                test_name = row[0].strip()
                is_real_vuln = row[2].strip().lower() == 'true'
                ground_truth[test_name] = is_real_vuln
    return ground_truth


def load_ground_truth_with_category(gt_file: str) -> Dict[str, Tuple[bool, str]]:
    """
    Load ground truth with category from CSV file.

    Returns:
        Dict mapping test_name -> (is_real_vulnerability, category)
    """
    ground_truth = {}
    with open(gt_file, 'r') as f:
        reader = csv.reader(f)
        next(reader)  # Skip header
        for row in reader:
            if len(row) >= 3:
                test_name = row[0].strip()
                category = row[1].strip().lower()
                is_real_vuln = row[2].strip().lower() == 'true'
                ground_truth[test_name] = (is_real_vuln, category)
    return ground_truth


# Rule to vulnerability category mapping (must match for valid cases)
RULE_CATEGORY_MAP = {
    'java/sql-injection': ['sqli'],
    'java/concatenated-sql-query': ['sqli'],
    'java/xss': ['xss'],
    'java/command-line-injection': ['cmdi'],
    'java/concatenated-command-line': ['cmdi'],
    'java/exec-tainted-environment': ['cmdi'],
    'java/path-injection': ['pathtraver'],
    'java/ldap-injection': ['ldapi'],
    'java/xml/xpath-injection': ['xpathi'],
    'java/insecure-randomness': ['weakrand'],
    'java/weak-cryptographic-algorithm': ['hash', 'crypto'],
    'java/potentially-weak-cryptographic-algorithm': ['hash', 'crypto'],
    'java/trust-boundary-violation': ['trustbound'],
    'java/insecure-cookie': ['securecookie'],
}

# Rules to include (exclude stack-trace-exposure, error-message-exposure, etc.)
INCLUDED_RULES = set(RULE_CATEGORY_MAP.keys())


def load_alerts_with_gt(config: TriGuardConfig) -> List[Tuple[AlertContext, bool]]:
    """
    Load alerts and match with ground truth.

    Filtering logic (consistent with main experiment):
    1. Filter to included rules only (exclude rules with no GT category)
    2. Filter to rule-category matched cases only (skip cross-category alerts)
    3. Deduplicate by test file name (one alert per test file)
    4. FP = not is_real_vuln

    Returns:
        List of (AlertContext, is_fp_by_ground_truth) tuples
    """
    # Load SARIF results
    adapter = get_sast_adapter(config.sast_tool.name)
    sast_alerts = adapter.parse(config.sast_tool.result_file)

    # Load ground truth with category
    gt = load_ground_truth_with_category(config.ground_truth.file)

    # Match alerts with ground truth and convert to AlertContext
    # Deduplicate by test file name (keep first alert per test file)
    seen_tests = set()
    cases = []
    for sast_alert in sast_alerts:
        rule_id = sast_alert.rule_id

        # Filter: only included rules
        if rule_id not in INCLUDED_RULES:
            continue

        # Extract test name from file path
        file_name = Path(sast_alert.file_path).stem

        # Skip if we already have an alert for this test file
        if file_name in seen_tests:
            continue

        if file_name not in gt:
            continue

        is_real_vuln, category = gt[file_name]

        # Filter: only rule-category matched cases (skip cross-category alerts)
        expected_categories = RULE_CATEGORY_MAP.get(rule_id, [])
        if category not in expected_categories:
            continue

        seen_tests.add(file_name)

        # FP = not a real vulnerability
        is_fp = not is_real_vuln

        # Convert SASTAlert to AlertContext. Omit dataflow_path to match
        # evaluation/runner.py (the main evaluation) so the ablation uses the
        # same observation-extraction path.
        alert = AlertContext(
            alert_id=sast_alert.alert_id,
            rule_id=sast_alert.rule_id,
            file_path=sast_alert.file_path,
            line_number=sast_alert.line_number,
            message=sast_alert.message,
            severity="warning",
        )
        cases.append((alert, is_fp))

    return cases


def run_single_case(
    agent: TriGuardAgent,
    alert: AlertContext,
    is_fp_gt: bool,
    output_dir: str,
    verbose: bool = False
) -> Dict:
    """Run analysis on a single case and return result."""
    start_time = time.time()

    try:
        result = agent.analyze(alert, output_dir=output_dir)
        duration = time.time() - start_time

        verdict = result.get('verdict', 'UNKNOWN').upper()

        # Determine correctness
        # predicted_fp = True if verdict == 'FP'
        # is_fp_gt = True if ground truth says it's FP
        predicted_fp = verdict == 'FP'

        if predicted_fp and is_fp_gt:
            classification = 'TP'  # Correctly identified FP
        elif predicted_fp and not is_fp_gt:
            classification = 'FP'  # Incorrectly identified as FP (was actually TP)
        elif not predicted_fp and is_fp_gt:
            classification = 'FN'  # Missed FP (predicted TP but was FP)
        elif not predicted_fp and not is_fp_gt:
            classification = 'TN'  # Correctly identified TP
        else:
            classification = 'UNKNOWN'

        if verdict == 'UNKNOWN':
            classification = 'UNKNOWN'

        return {
            'alert_id': alert.alert_id,
            'test_name': Path(alert.file_path).stem,
            'rule_id': alert.rule_id,
            'verdict': verdict,
            'ground_truth': 'FP' if is_fp_gt else 'TP',
            'classification': classification,
            'duration_sec': duration,
            'tool_calls': result.get('tool_call_count', 0),
            'explanation': result.get('explanation', ''),
            'error': None
        }

    except Exception as e:
        return {
            'alert_id': alert.alert_id,
            'test_name': Path(alert.file_path).stem,
            'rule_id': alert.rule_id,
            'verdict': 'ERROR',
            'ground_truth': 'FP' if is_fp_gt else 'TP',
            'classification': 'UNKNOWN',
            'duration_sec': time.time() - start_time,
            'tool_calls': 0,
            'explanation': '',
            'error': str(e)
        }


def load_completed_cases(trace_dir: Path) -> Dict[str, Dict]:
    """Load already completed cases from trace files for resume functionality."""
    completed = {}
    if not trace_dir.exists():
        return completed

    for trace_file in trace_dir.glob("**/*_trace.json"):
        try:
            with open(trace_file, 'r') as f:
                trace_data = json.load(f)
                alert_id = trace_data.get('alert_id', '')
                if alert_id:
                    # Extract result info for metrics
                    result = trace_data.get('result', {})
                    metadata = trace_data.get('metadata', {})
                    completed[alert_id] = {
                        'verdict': result.get('verdict', 'UNKNOWN'),
                        'explanation': result.get('explanation', ''),
                        'duration_sec': metadata.get('duration_seconds', 0),
                        'tool_calls': trace_data.get('metrics', {}).get('tool_calls', 0)
                    }
        except Exception as e:
            continue

    return completed


def run_ablation(
    mode: str,
    config: TriGuardConfig,
    cases: List[Tuple[AlertContext, bool]],
    output_dir: Path,
    verbose: bool = False,
    parallel: bool = False,
    workers: int = 3,
    resume: bool = False
) -> AblationMetrics:
    """Run ablation experiment and return metrics."""
    metrics = AblationMetrics(mode=mode, total_cases=len(cases))

    # Create ablation config
    ablation_config = AblationConfig(mode=mode)

    # Create agent with ablation config
    agent = TriGuardAgent(
        llm_provider=config.llm.provider,
        model=config.llm.model,
        project_root=config.project.root,
        codeql_rules_path=config.rules.codeql_rules_path,
        verbose=verbose,
        enable_logging=True,
        ablation_config=ablation_config
    )

    trace_dir = output_dir / "traces"
    trace_dir.mkdir(parents=True, exist_ok=True)

    # Check for completed cases if resuming
    completed_cases = {}
    if resume:
        completed_cases = load_completed_cases(trace_dir)
        if completed_cases:
            print(f"[Resume] Found {len(completed_cases)} completed cases")

    # Filter out already completed cases and restore their results
    pending_cases = []
    skipped_count = 0
    for alert, is_fp_gt in cases:
        if alert.alert_id in completed_cases:
            # Restore completed case to metrics
            cached = completed_cases[alert.alert_id]
            verdict = cached['verdict'].upper()
            predicted_fp = verdict == 'FP'

            if verdict == 'UNKNOWN' or verdict == 'ERROR':
                classification = 'UNKNOWN'
            elif predicted_fp and is_fp_gt:
                classification = 'TP'
            elif predicted_fp and not is_fp_gt:
                classification = 'FP'
            elif not predicted_fp and is_fp_gt:
                classification = 'FN'
            else:
                classification = 'TN'

            result = {
                'alert_id': alert.alert_id,
                'test_name': Path(alert.file_path).stem,
                'rule_id': alert.rule_id,
                'verdict': verdict,
                'ground_truth': 'FP' if is_fp_gt else 'TP',
                'classification': classification,
                'duration_sec': cached['duration_sec'],
                'tool_calls': cached['tool_calls'],
                'explanation': cached['explanation'],
                'error': None
            }
            metrics.details.append(result)
            _update_metrics(metrics, result)
            skipped_count += 1
        else:
            pending_cases.append((alert, is_fp_gt))

    print(f"\nRunning ablation: {mode}")
    print(f"Total cases: {len(cases)}")
    if skipped_count > 0:
        print(f"[Resume] Restored {skipped_count} completed cases from cache")
    print(f"Pending cases to evaluate: {len(pending_cases)}")

    if not pending_cases:
        print("All cases already completed!")
        return metrics

    if parallel:
        # TriGuardAgent holds per-run state (self.trace); give each worker its own.
        lock = threading.Lock()
        completed_count = [skipped_count]
        tls = threading.local()

        def get_agent():
            if not hasattr(tls, "agent"):
                tls.agent = TriGuardAgent(
                    llm_provider=config.llm.provider,
                    model=config.llm.model,
                    project_root=config.project.root,
                    codeql_rules_path=config.rules.codeql_rules_path,
                    verbose=verbose,
                    enable_logging=True,
                    ablation_config=ablation_config,
                )
            return tls.agent

        def process_case(case_data):
            alert, is_fp_gt = case_data
            result = run_single_case(get_agent(), alert, is_fp_gt, str(trace_dir), verbose)
            with lock:
                completed_count[0] += 1
                if verbose or completed_count[0] % 10 == 0:
                    print(f"  [{completed_count[0]}/{len(cases)}] {result['test_name']}: {result['verdict']} ({result['classification']})")
            return result

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(process_case, case) for case in pending_cases]
            for future in as_completed(futures):
                result = future.result()
                metrics.details.append(result)
                _update_metrics(metrics, result)
    else:
        # Serial execution
        for i, (alert, is_fp_gt) in enumerate(pending_cases):
            result = run_single_case(agent, alert, is_fp_gt, str(trace_dir), verbose)
            metrics.details.append(result)
            _update_metrics(metrics, result)

            current = skipped_count + i + 1
            if verbose or current % 10 == 0:
                print(f"  [{current}/{len(cases)}] {result['test_name']}: {result['verdict']} ({result['classification']})")

    return metrics


def _update_metrics(metrics: AblationMetrics, result: Dict):
    """Update metrics based on a single result."""
    classification = result['classification']
    if classification == 'TP':
        metrics.true_positives += 1
    elif classification == 'FP':
        metrics.false_positives += 1
    elif classification == 'FN':
        metrics.false_negatives += 1
    elif classification == 'TN':
        metrics.true_negatives += 1
    else:
        metrics.unknown += 1

    metrics.total_duration_sec += result['duration_sec']
    metrics.total_tool_calls += result['tool_calls']


def save_results(metrics: AblationMetrics, output_dir: Path):
    """Save results to JSON and CSV files."""
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save summary JSON
    summary_file = output_dir / f"ablation_{metrics.mode}_summary.json"
    with open(summary_file, 'w') as f:
        json.dump(metrics.to_dict(), f, indent=2)
    print(f"Summary saved to: {summary_file}")

    # Save detailed CSV
    details_file = output_dir / f"ablation_{metrics.mode}_details.csv"
    if metrics.details:
        with open(details_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=metrics.details[0].keys())
            writer.writeheader()
            writer.writerows(metrics.details)
        print(f"Details saved to: {details_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Run TriGuard ablation experiments with metrics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ablation Modes:
  no_rule_semantics  - Agent without Intent/Mechanism context
  no_im_check        - Skip I-M consistency check phase
  no_mo_check        - Skip M-O consistency check phase
  no_io_check        - Skip I-O consistency check phase
  im_only            - Only I-M check determines verdict
  mo_only            - Only M-O check determines verdict
  all                - Run all ablation experiments

Examples:
  python scripts/run_ablation_experiments.py --mode all --sample 50
  python scripts/run_ablation_experiments.py --mode no_rule_semantics --dry-run

  # Resume is enabled by default - auto-detects latest run directory:
  python scripts/run_ablation_experiments.py --mode no_rule_semantics --parallel

  # Force fresh start (no resume):
  python scripts/run_ablation_experiments.py --mode no_rule_semantics --no-resume
        """
    )

    parser.add_argument(
        "--mode",
        choices=list(ABLATION_MODES) + ["all", "loo", "full"],
        default="loo",
        help="Ablation mode (default: loo = full + leave-one-out variants, same conditions)"
    )
    parser.add_argument(
        "--config",
        type=str,
        default="configs/benchmark_java_codeql_full.yaml",
        help="Base config file (default: configs/benchmark_java_codeql_full.yaml)"
    )
    parser.add_argument(
        "--sample",
        type=int,
        default=None,
        help="Number of samples to evaluate (default: all)"
    )
    parser.add_argument(
        "--balanced",
        action="store_true",
        help="Use balanced sampling (equal FP and TP)"
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for sampling (default: 42)"
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Explicit output directory (overrides --results-base)"
    )
    parser.add_argument(
        "--results-base",
        type=str,
        default="results/RQ3_ablation/ablation",
        help="Base dir for run outputs (default: results/RQ3_ablation/ablation)"
    )
    parser.add_argument(
        "--parallel",
        action="store_true",
        help="Enable parallel execution"
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=3,
        help="Number of parallel workers (default: 3)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show stats only, don't run evaluation"
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Disable auto-resume, start fresh (default: resume enabled)"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Verbose output"
    )

    args = parser.parse_args()

    # Resume is enabled by default
    args.resume = not args.no_resume

    # Load base config
    config_path = PROJECT_ROOT / args.config
    if not config_path.exists():
        print(f"Error: Config file not found: {config_path}")
        sys.exit(1)

    config = load_config(str(config_path))

    # Load cases
    print("Loading alerts and ground truth...")
    all_cases = load_alerts_with_gt(config)

    fp_cases = [(a, gt) for a, gt in all_cases if gt is True]
    tp_cases = [(a, gt) for a, gt in all_cases if gt is False]

    print(f"Total cases: {len(all_cases)} (FP: {len(fp_cases)}, TP: {len(tp_cases)})")

    # Sample if requested
    random.seed(args.seed)
    if args.sample:
        if args.balanced:
            n = args.sample // 2
            sampled_fp = random.sample(fp_cases, min(n, len(fp_cases)))
            sampled_tp = random.sample(tp_cases, min(n, len(tp_cases)))
            cases = sampled_fp + sampled_tp
        else:
            cases = random.sample(all_cases, min(args.sample, len(all_cases)))
        random.shuffle(cases)
        print(f"Sampled: {len(cases)} cases")
    else:
        cases = all_cases

    if args.dry_run:
        print("\n[Dry run - not running actual analysis]")
        return

    # Determine modes to run
    if args.mode == "all":
        modes = list(ABLATION_MODES)
    elif args.mode == "loo":
        # Full + leave-one-out variants, all under identical conditions
        # so the per-edge deltas are clean (same model / cases / seed / harness).
        modes = ["full", "no_mo_check", "no_io_check", "no_im_check"]
    else:
        modes = [args.mode]

    results_base = args.results_base
    def find_latest_run_dir(mode: str) -> Optional[Path]:
        """Find the latest run directory for a mode (for resume)."""
        mode_dir = PROJECT_ROOT / results_base / mode
        if not mode_dir.exists():
            return None
        # Find directories matching YYYYMMDD_HHMMSS pattern
        run_dirs = [d for d in mode_dir.iterdir() if d.is_dir() and len(d.name) == 15 and d.name[8] == '_']
        if not run_dirs:
            return None
        # Return the most recent one
        return max(run_dirs, key=lambda d: d.name)

    # Run experiments
    all_results = {}
    for mode in modes:
        if args.output_dir:
            output_dir = Path(args.output_dir)
        elif args.resume:
            # Auto-detect latest run directory for resume
            latest_dir = find_latest_run_dir(mode)
            if latest_dir:
                output_dir = latest_dir
                print(f"[Resume] Auto-detected latest run: {output_dir}")
            else:
                output_dir = PROJECT_ROOT / results_base / mode / datetime.now().strftime("%Y%m%d_%H%M%S")
                print(f"[Resume] No previous run found, creating new: {output_dir}")
        else:
            output_dir = PROJECT_ROOT / results_base / mode / datetime.now().strftime("%Y%m%d_%H%M%S")

        metrics = run_ablation(
            mode=mode,
            config=config,
            cases=cases,
            output_dir=output_dir,
            verbose=args.verbose,
            parallel=args.parallel,
            workers=args.workers,
            resume=args.resume
        )

        metrics.print_summary()
        save_results(metrics, output_dir)
        all_results[mode] = metrics

    # Print comparison table
    if len(all_results) > 1:
        print("\n" + "=" * 80)
        print("ABLATION COMPARISON SUMMARY")
        print("=" * 80)
        print(f"{'Mode':<25} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Accuracy':>10}")
        print("-" * 80)
        for mode, m in all_results.items():
            print(f"{mode:<25} {m.precision:>10.4f} {m.recall:>10.4f} {m.f1_score:>10.4f} {m.accuracy:>10.4f}")
        print("=" * 80)


if __name__ == "__main__":
    main()
