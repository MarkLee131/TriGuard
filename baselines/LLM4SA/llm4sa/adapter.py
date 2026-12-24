"""
Data adapter for converting SARIF reports to LLM4SA input format.

Loads CodeQL SARIF results and prepares them for LLM analysis.
"""

import json
import re
from pathlib import Path
from dataclasses import dataclass
from typing import List, Dict, Optional, Tuple, Set


@dataclass
class Alert:
    """A SAST alert from CodeQL."""
    test_name: str
    rule_id: str
    file_path: str
    line_number: int
    message: str
    category: str
    cwe: int
    dataflow: List[Dict]  # List of {file, line, message}


@dataclass
class GroundTruth:
    """Ground truth label for a test case."""
    test_name: str
    category: str
    is_vulnerable: bool  # True = real vulnerability, False = safe (FP for SAST)
    cwe: int


def load_rules_kb(kb_path: Optional[str] = None) -> Dict[str, List[int]]:
    """
    Load CodeQL rules knowledge base and extract rule -> CWEs mapping.

    Returns:
        Dict mapping rule_id to list of CWE IDs (as integers)
    """
    if kb_path is None:
        # Default path: TriGuard tools-data (LLM4SA/llm4sa/adapter.py -> TriGuard)
        kb_path = Path(__file__).resolve().parents[2] / "tools-data" / "codeql" / "codeql-java-rules-full.json"
    else:
        kb_path = Path(kb_path)

    if not kb_path.exists():
        return {}

    with open(kb_path, 'r', encoding='utf-8') as f:
        kb = json.load(f)

    rule_cwes = {}
    for rule_id, rule_info in kb.get('rules', {}).items():
        cwes = set()
        meta = rule_info.get('metadata', {})

        # From cwe_ids
        for cwe_id in meta.get('cwe_ids', []):
            m = re.search(r'(\d+)', str(cwe_id))
            if m:
                cwes.add(int(m.group(1)))

        # From tags
        for tag in meta.get('tags', []):
            if 'cwe' in tag.lower():
                m = re.search(r'cwe[/-]?(\d+)', tag, re.IGNORECASE)
                if m:
                    cwes.add(int(m.group(1)))

        rule_cwes[rule_id] = list(cwes)

    return rule_cwes


def load_sarif(sarif_path: str, ground_truth: Optional[Dict[str, 'GroundTruth']] = None,
               rules_kb_path: Optional[str] = None) -> List[Alert]:
    """
    Load alerts from CodeQL SARIF file with TriGuard-style filtering.

    Filtering logic (when ground_truth is provided):
    1. Only keep alerts where rule's CWE matches ground truth's CWE
    2. Deduplicate by (test_name, cwe) - one alert per test case

    Args:
        sarif_path: Path to SARIF file
        ground_truth: Optional dict of test_name -> GroundTruth for filtering
        rules_kb_path: Optional path to CodeQL rules knowledge base

    Returns:
        List of Alert objects (filtered if ground_truth provided)
    """
    with open(sarif_path, 'r', encoding='utf-8') as f:
        sarif = json.load(f)

    # Load rules KB for CWE matching
    rule_cwes = load_rules_kb(rules_kb_path) if ground_truth else {}

    alerts = []
    seen_test_cwe: Set[Tuple[str, int]] = set()

    for run in sarif.get('runs', []):
        for result in run.get('results', []):
            alert = _parse_sarif_result(result)
            if not alert:
                continue

            # If ground truth provided, apply filtering
            if ground_truth and alert.test_name:
                if alert.test_name not in ground_truth:
                    continue

                gt = ground_truth[alert.test_name]
                gt_cwe = gt.cwe

                # Check CWE match
                alert_cwes = rule_cwes.get(alert.rule_id, [])
                if gt_cwe not in alert_cwes:
                    continue

                # Deduplicate by (test_name, cwe)
                key = (alert.test_name, gt_cwe)
                if key in seen_test_cwe:
                    continue
                seen_test_cwe.add(key)

                # Set the matched CWE
                alert.cwe = gt_cwe

            alerts.append(alert)

    return alerts


def _parse_sarif_result(result: Dict) -> Optional[Alert]:
    """Parse a single SARIF result into an Alert."""
    rule_id = result.get('ruleId', '')
    message = result.get('message', {}).get('text', '')

    locations = result.get('locations', [])
    if not locations:
        return None

    location = locations[0].get('physicalLocation', {})
    artifact = location.get('artifactLocation', {})
    region = location.get('region', {})

    file_path = artifact.get('uri', '')
    line_number = region.get('startLine', 0)

    # Extract test name from file path
    test_name = _extract_test_name(file_path)
    if not test_name:
        return None

    # Determine category from rule_id
    category = _get_category(rule_id)

    # Parse dataflow if present
    dataflow = []
    for code_flow in result.get('codeFlows', []):
        for thread_flow in code_flow.get('threadFlows', []):
            for loc in thread_flow.get('locations', []):
                loc_data = loc.get('location', {})
                pl = loc_data.get('physicalLocation', {})
                dataflow.append({
                    'file': pl.get('artifactLocation', {}).get('uri', ''),
                    'line': pl.get('region', {}).get('startLine', 0),
                    'message': loc_data.get('message', {}).get('text', '')
                })

    return Alert(
        test_name=test_name,
        rule_id=rule_id,
        file_path=file_path,
        line_number=line_number,
        message=message,
        category=category,
        cwe=0,  # Will be set during filtering
        dataflow=dataflow
    )


def _extract_test_name(file_path: str) -> Optional[str]:
    """Extract BenchmarkTest name from file path."""
    match = re.search(r'(BenchmarkTest\d+)', file_path)
    return match.group(1) if match else None


def _get_category(rule_id: str) -> str:
    """Determine vulnerability category from rule ID."""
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


def load_ground_truth(gt_path: str) -> Dict[str, GroundTruth]:
    """
    Load ground truth from OWASP Benchmark CSV.

    CSV format: test_name,category,is_real_vuln,cwe

    Returns:
        Dict mapping test_name to GroundTruth
    """
    gt_dict = {}

    with open(gt_path, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            parts = line.split(',')
            if len(parts) < 4:
                continue

            test_name = parts[0].strip()
            category = parts[1].strip().lower()
            is_vulnerable = parts[2].strip().lower() == 'true'
            try:
                cwe = int(parts[3].strip())
            except ValueError:
                cwe = 0

            gt_dict[test_name] = GroundTruth(
                test_name=test_name,
                category=category,
                is_vulnerable=is_vulnerable,
                cwe=cwe
            )

    return gt_dict


def load_source_code(src_dir: str, test_name: str) -> Optional[str]:
    """
    Load Java source code for a test case.

    Args:
        src_dir: Directory containing Java source files
        test_name: Test case name (e.g., "BenchmarkTest00001")

    Returns:
        Source code string or None if not found
    """
    src_path = Path(src_dir) / f"{test_name}.java"
    if src_path.exists():
        return src_path.read_text(encoding='utf-8')
    return None


def format_bug_report(alert: Alert) -> str:
    """Format alert as JSON bug report for LLM."""
    report = {
        "rule_id": alert.rule_id,
        "category": alert.category,
        "file": alert.file_path,
        "line": alert.line_number,
        "message": alert.message,
    }

    if alert.dataflow:
        report["dataflow"] = [
            {"file": d['file'], "line": d['line'], "description": d['message']}
            for d in alert.dataflow[:5]
        ]

    return json.dumps(report, indent=2)


def extract_code_context(
    source_code: str,
    line_number: int,
    context_lines: int = 50,
    use_slicer: bool = True
) -> str:
    """
    Extract code context around the alert line.

    Uses backward slicing based on data dependencies (similar to original LLM4SA).
    Falls back to simple line-based extraction if slicing fails.

    Args:
        source_code: Full source code
        line_number: Alert line number (1-indexed)
        context_lines: Number of lines of context (for fallback)
        use_slicer: Whether to use backward slicing (default True)

    Returns:
        Code snippet with line numbers
    """
    if use_slicer:
        try:
            from .slicer import extract_code_context_with_slice
            return extract_code_context_with_slice(source_code, line_number, context_lines)
        except Exception:
            pass  # Fall through to simple extraction

    # Simple line-based extraction (fallback)
    lines = source_code.split('\n')
    total_lines = len(lines)

    # Calculate range
    start = max(0, line_number - context_lines - 1)
    end = min(total_lines, line_number + context_lines)

    # Format with line numbers
    snippet_lines = []
    for i in range(start, end):
        line_num = i + 1
        marker = " >> " if line_num == line_number else "    "
        snippet_lines.append(f"{line_num:4d}{marker}{lines[i]}")

    return '\n'.join(snippet_lines)


def prepare_analysis_input(
    alert: Alert,
    source_code: str,
    context_lines: int = 50
) -> Tuple[str, str]:
    """
    Prepare bug report and code snippet for LLM analysis.

    Returns:
        Tuple of (bug_report_json, code_snippet)
    """
    bug_report = format_bug_report(alert)
    code_snippet = extract_code_context(source_code, alert.line_number, context_lines)

    return bug_report, code_snippet
