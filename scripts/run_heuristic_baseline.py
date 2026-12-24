#!/usr/bin/env python3
"""
Simplified Heuristic Baseline Evaluation

Runs heuristic pattern matching to classify SAST alerts as TP/FP.
"""

import re
import csv
import json
from pathlib import Path
from typing import Dict, List, Set, Tuple
from dataclasses import dataclass


# Heuristic patterns for FP detection
HEURISTIC_PATTERNS = {
    # SQL Injection
    "sqli": [
        r'PreparedStatement\s+\w+\s*=',
        r'\.prepareStatement\s*\(',
        r'setString\s*\(\s*\d+\s*,',
        r'setInt\s*\(\s*\d+\s*,',
        r'setObject\s*\(\s*\d+\s*,',
        r'\.setParameter\s*\(',
    ],
    # XSS
    "xss": [
        r'ESAPI\.encoder\(\)',
        r'encodeForHTML\s*\(',
        r'encodeForJavaScript\s*\(',
        r'HtmlUtils\.htmlEscape\s*\(',
        r'StringEscapeUtils\.escapeHtml',
    ],
    # Command Injection
    "cmdi": [
        r'"[a-zA-Z0-9_\-/]+"\s*\)',  # Hardcoded command
        r'ALLOWED_COMMANDS',
        r'WHITELIST',
    ],
    # Path Traversal
    "pathtraver": [
        r'\.getCanonicalPath\s*\(',
        r'\.toRealPath\s*\(',
        r'FilenameUtils\.normalize\s*\(',
        r'\.startsWith\s*\(',
    ],
    # LDAP Injection
    "ldapi": [
        r'LdapEncoder\.filterEncode\s*\(',
        r'escapeLDAPSearchFilter\s*\(',
    ],
    # XPath Injection
    "xpathi": [
        r'escapeXPath\s*\(',
    ],
    # Weak Cryptography - generally harder to detect via heuristics
    "crypto": [],
    "hash": [],
    "weakrand": [],
    "trustbound": [],
    "securecookie": [],
}


@dataclass
class Alert:
    test_name: str
    rule_id: str
    file_path: str
    line_number: int
    category: str


def load_ground_truth(gt_file: str) -> Dict[str, str]:
    """Load ground truth CSV"""
    gt = {}
    with open(gt_file, 'r') as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) >= 3:
                test_name = row[0].strip()
                is_real_vuln = row[2].strip().lower() == 'true'
                gt[test_name] = 'TP' if is_real_vuln else 'FP'
    return gt


def load_sarif_alerts(sarif_file: str) -> List[Alert]:
    """Load alerts from SARIF file"""
    with open(sarif_file, 'r') as f:
        sarif = json.load(f)

    alerts = []
    for run in sarif.get('runs', []):
        for result in run.get('results', []):
            rule_id = result.get('ruleId', '')
            locations = result.get('locations', [])
            if not locations:
                continue

            loc = locations[0].get('physicalLocation', {})
            artifact = loc.get('artifactLocation', {})
            file_path = artifact.get('uri', '')
            region = loc.get('region', {})
            line_number = region.get('startLine', 0)

            # Extract test name from file path
            if 'BenchmarkTest' in file_path:
                test_name = Path(file_path).stem
            else:
                continue

            # Determine category from rule_id
            category = get_category(rule_id)

            alerts.append(Alert(
                test_name=test_name,
                rule_id=rule_id,
                file_path=file_path,
                line_number=line_number,
                category=category
            ))

    return alerts


def get_category(rule_id: str) -> str:
    """Determine vulnerability category from rule ID"""
    rule_lower = rule_id.lower()
    if 'sql' in rule_lower:
        return 'sqli'
    if 'xss' in rule_lower or 'cross-site' in rule_lower:
        return 'xss'
    if 'command' in rule_lower:
        return 'cmdi'
    if 'path' in rule_lower:
        return 'pathtraver'
    if 'ldap' in rule_lower:
        return 'ldapi'
    if 'xpath' in rule_lower:
        return 'xpathi'
    if 'crypto' in rule_lower or 'cipher' in rule_lower or 'des' in rule_lower:
        return 'crypto'
    if 'hash' in rule_lower or 'md5' in rule_lower or 'sha1' in rule_lower:
        return 'hash'
    if 'random' in rule_lower:
        return 'weakrand'
    if 'trust' in rule_lower or 'session' in rule_lower:
        return 'trustbound'
    if 'cookie' in rule_lower:
        return 'securecookie'
    return 'unknown'


def analyze_with_heuristics(code: str, category: str) -> str:
    """Apply heuristic patterns to determine verdict"""
    patterns = HEURISTIC_PATTERNS.get(category, [])

    # Also check general patterns
    general_patterns = [
        r'final\s+String\s+\w+\s*=\s*"[^"]*"',  # Final string constant
        r'static\s+final\s+\w+\s*=',  # Static final
    ]

    all_patterns = patterns + general_patterns

    for pattern in all_patterns:
        try:
            if re.search(pattern, code, re.IGNORECASE | re.MULTILINE):
                return "FP"  # Sanitization/safe pattern found
        except:
            continue

    return "TP"  # No safe pattern found


def main():
    # Paths
    project_root = Path(__file__).parent.parent
    benchmark_dir = project_root / "evaluation" / "BenchmarkJava"
    sarif_file = benchmark_dir / "results" / "Benchmark_1.2-codeql_java-security-extended.sarif"
    gt_file = benchmark_dir / "expectedresults-1.2.csv"
    src_dir = benchmark_dir / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"

    print("=" * 70)
    print("HEURISTIC BASELINE EVALUATION")
    print("=" * 70)

    # Load data
    print(f"\nLoading ground truth from {gt_file}...")
    ground_truth = load_ground_truth(str(gt_file))
    print(f"Loaded {len(ground_truth)} ground truth entries")

    print(f"\nLoading alerts from {sarif_file}...")
    alerts = load_sarif_alerts(str(sarif_file))
    print(f"Loaded {len(alerts)} alerts")

    # Evaluate
    results = []
    tp = fp = fn = tn = unknown = 0

    by_category = {}

    for alert in alerts:
        gt = ground_truth.get(alert.test_name)
        if gt is None:
            unknown += 1
            continue

        # Read source file
        code_file = src_dir / f"{alert.test_name}.java"
        if not code_file.exists():
            unknown += 1
            continue

        try:
            code = code_file.read_text()
        except:
            unknown += 1
            continue

        # Apply heuristics
        verdict = analyze_with_heuristics(code, alert.category)

        # Calculate metrics
        gt_is_fp = gt == "FP"
        pred_is_fp = verdict == "FP"

        if gt_is_fp and pred_is_fp:
            tp += 1
            correct = True
        elif not gt_is_fp and pred_is_fp:
            fp += 1
            correct = False
        elif gt_is_fp and not pred_is_fp:
            fn += 1
            correct = False
        else:  # gt=TP, pred=TP
            tn += 1
            correct = True

        # Track by category
        cat = alert.category
        if cat not in by_category:
            by_category[cat] = {'tp': 0, 'fp': 0, 'fn': 0, 'tn': 0}

        if gt_is_fp and pred_is_fp:
            by_category[cat]['tp'] += 1
        elif not gt_is_fp and pred_is_fp:
            by_category[cat]['fp'] += 1
        elif gt_is_fp and not pred_is_fp:
            by_category[cat]['fn'] += 1
        else:
            by_category[cat]['tn'] += 1

        results.append({
            'test_name': alert.test_name,
            'category': alert.category,
            'ground_truth': gt,
            'heuristic_verdict': verdict,
            'correct': correct
        })

    # Calculate metrics
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0

    # Print results
    print("\n" + "=" * 70)
    print("OVERALL RESULTS")
    print("=" * 70)
    print(f"Total evaluated: {tp + fp + fn + tn}")
    print(f"Unknown/skipped: {unknown}")
    print(f"\nConfusion Matrix (FP Detection):")
    print(f"  TP (correctly identified FP): {tp}")
    print(f"  FP (wrongly called FP):       {fp}")
    print(f"  FN (missed FP):               {fn}")
    print(f"  TN (correctly identified TP): {tn}")
    print(f"\nMetrics:")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1 Score:  {f1:.4f}")
    print(f"  Accuracy:  {accuracy:.4f}")

    print("\n" + "=" * 70)
    print("RESULTS BY CATEGORY")
    print("=" * 70)
    print(f"{'Category':<15} {'TP':>6} {'FP':>6} {'FN':>6} {'TN':>6} {'Prec':>8} {'Recall':>8} {'F1':>8}")
    print("-" * 70)

    for cat in sorted(by_category.keys()):
        m = by_category[cat]
        cat_prec = m['tp'] / (m['tp'] + m['fp']) if (m['tp'] + m['fp']) > 0 else 0
        cat_recall = m['tp'] / (m['tp'] + m['fn']) if (m['tp'] + m['fn']) > 0 else 0
        cat_f1 = 2 * cat_prec * cat_recall / (cat_prec + cat_recall) if (cat_prec + cat_recall) > 0 else 0
        print(f"{cat:<15} {m['tp']:>6} {m['fp']:>6} {m['fn']:>6} {m['tn']:>6} {cat_prec:>8.4f} {cat_recall:>8.4f} {cat_f1:>8.4f}")

    # Save results
    output_dir = project_root / "results" / "baselines" / "heuristic"
    output_dir.mkdir(parents=True, exist_ok=True)

    with open(output_dir / "results.json", 'w') as f:
        json.dump({
            'metrics': {
                'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
                'precision': precision, 'recall': recall, 'f1': f1, 'accuracy': accuracy
            },
            'by_category': by_category,
            'details': results
        }, f, indent=2)

    print(f"\nResults saved to: {output_dir / 'results.json'}")

    print("\n" + "=" * 70)
    print("Heuristic-Only (paper Table II):")
    print("=" * 70)
    print(f"  TP={tp}, FP={fp}, FN={fn}")
    print(f"  Precision={precision:.4f}, Recall={recall:.4f}, F1={f1:.4f}")


if __name__ == '__main__':
    main()
