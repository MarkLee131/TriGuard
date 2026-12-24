"""
Infer Adapter Implementation

Provides Infer-specific implementations for SAST report parsing and rule
knowledge base. Infer (fbinfer.com) is Meta's static analyzer for C/C++/Objective-C
(and Java). It emits a JSON report that is a flat array of issue objects, each
keyed by `bug_type`, `qualifier`, `severity`, `file`, `line`, `column`,
`procedure`, `bug_trace`, etc.

A combined multi-project report tags every issue with `project` and
`project_source_root` so multiple project reports can be parsed in one pass.
"""
import json
from pathlib import Path
from typing import List, Dict, Optional, Any

from .base import SASTAlert, GenericRuleKB


def _get_default_kb_path() -> str:
    """Get default Infer knowledge base path."""
    return str(Path(__file__).resolve().parents[2] / "tools-data" / "infer" / "infer-rules.json")


class InferAdapter:
    """Infer JSON report adapter.

    Parses an Infer `report.json` (a flat array of issue objects) into the
    unified SASTAlert representation. Also handles a combined multi-project
    report where each issue carries `project` / `project_source_root` tags.
    """

    def __init__(self):
        """Initialize Infer adapter."""
        pass

    @property
    def tool_name(self) -> str:
        return "infer"

    def parse(self, report_path: str) -> List[SASTAlert]:
        """Parse an Infer JSON report.

        Args:
            report_path: Path to the Infer report.json (array of issues).

        Returns:
            List of SASTAlert objects.
        """
        path = Path(report_path)
        if not path.exists():
            raise FileNotFoundError(f"Report file not found: {report_path}")

        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        # Infer's native report is a top-level array. Be tolerant of a wrapper
        # object that nests the array under a common key.
        if isinstance(data, dict):
            issues = data.get('issues') or data.get('results') or []
        else:
            issues = data

        alerts = []
        for idx, issue in enumerate(issues):
            alert = self._parse_issue(issue, idx)
            if alert:
                alerts.append(alert)
        return alerts

    def _parse_issue(self, issue: Dict[str, Any], idx: int) -> Optional[SASTAlert]:
        """Parse a single Infer issue object into a SASTAlert."""
        bug_type = issue.get('bug_type', '')
        if not bug_type:
            return None

        # rule_id = bug_type, message = qualifier, line/file from issue.
        rule_id = bug_type
        message = issue.get('qualifier', '')
        file_path = issue.get('file', '')
        line_number = issue.get('line', 0) or 0
        severity = issue.get('severity', 'warning')

        # Multi-project tags (present only in the combined report).
        project = issue.get('project')
        project_source_root = issue.get('project_source_root')

        # test_name analog: Infer alerts are not test cases, so we use the
        # enclosing procedure (function) as the "unit under test". Prefix with
        # the project when available so units stay distinct across projects.
        test_name = self.extract_test_name(file_path, issue)

        # Build dataflow from Infer's bug_trace steps.
        dataflow = []
        for step in issue.get('bug_trace', []) or []:
            dataflow.append({
                'file': step.get('filename', ''),
                'line': step.get('line_number', 0),
                'message': step.get('description', ''),
                'level': step.get('level', 0),
                'column': step.get('column_number', 0),
            })

        # Stable, unique alert_id. Infer's `hash`/`key` are procedure-scoped and
        # collide when one procedure raises several reports of the same bug_type
        # (e.g. multiple DEAD_STOREs at different lines), so we also fold in the
        # file:line:column and the report index to guarantee uniqueness.
        issue_hash = issue.get('hash', '')
        column = issue.get('column', 0)
        base = project + "_" if project else ""
        stem = Path(file_path).stem if file_path else "unknown"
        loc = f"{stem}:{line_number}:{column}"
        if issue_hash:
            alert_id = f"{base}{bug_type}_{issue_hash}_{loc}_{idx}"
        else:
            key = issue.get('key', '') or loc
            alert_id = f"{base}{bug_type}_{key}_{idx}"

        metadata = {
            'bug_type': bug_type,
            'bug_type_hum': issue.get('bug_type_hum', ''),
            'category': issue.get('category', ''),
            'procedure': issue.get('procedure', ''),
            'procedure_start_line': issue.get('procedure_start_line', 0),
            'column': issue.get('column', 0),
            'suggestion': issue.get('suggestion', ''),
            'hash': issue_hash,
            'key': issue.get('key', ''),
            'bug_trace_length': issue.get('bug_trace_length', 0),
            'bug_trace_max_depth': issue.get('bug_trace_max_depth', 0),
            'extras': issue.get('extras', {}),
        }
        if project:
            metadata['project'] = project
        if project_source_root:
            metadata['project_source_root'] = project_source_root

        return SASTAlert(
            alert_id=alert_id,
            rule_id=rule_id,
            file_path=file_path,
            line_number=line_number,
            message=message,
            severity=self._map_severity(severity),
            test_name=test_name,
            dataflow=dataflow,
            metadata=metadata,
        )

    def extract_test_name(self, file_path: str, issue: Optional[Dict[str, Any]] = None) -> Optional[str]:
        """Extract a "test case" analog from an Infer issue.

        Infer warnings are not Benchmark-style test cases, so the closest
        analog to a per-warning unit is the enclosing procedure (function),
        scoped by file. We return "<project>/<file_stem>::<procedure>" when a
        procedure is available, else the file stem.
        """
        if issue is None:
            issue = {}
        procedure = issue.get('procedure', '')
        project = issue.get('project', '')
        stem = Path(file_path).stem if file_path else ''
        unit = f"{stem}::{procedure}" if procedure else stem
        if project:
            return f"{project}/{unit}" if unit else project
        return unit or None

    def get_alerts_by_rule(self, alerts: List[SASTAlert], rule_id: str) -> List[SASTAlert]:
        """Get alerts by rule ID (bug_type)."""
        return [a for a in alerts if a.rule_id == rule_id]

    def get_alerts_by_project(self, alerts: List[SASTAlert], project: str) -> List[SASTAlert]:
        """Get alerts for a given project (combined report)."""
        return [a for a in alerts if a.metadata.get('project') == project]

    def _map_severity(self, severity: str) -> str:
        """Map Infer severity to the standard SASTAlert severity vocabulary."""
        mapping = {
            'ERROR': 'error',
            'WARNING': 'warning',
            'INFO': 'note',
            'ADVICE': 'note',
            'LIKE': 'note',
        }
        return mapping.get((severity or '').upper(), 'warning')


class InferKnowledgeBase(GenericRuleKB):
    """
    Infer rule knowledge base.

    Extends GenericRuleKB with an Infer-specific default path. The generic
    loader handles the standard JSON schema (same as CodeQL). Rules are
    keyed by Infer bug_type (e.g. NULLPTR_DEREFERENCE, DEAD_STORE).
    """

    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize Infer knowledge base.

        Args:
            rules_path: Path to the rules JSON file (uses default if not provided).
        """
        kb_path = rules_path or _get_default_kb_path()
        super().__init__(kb_path)
        self._tool_name = "infer"

    def has_rule(self, rule_id: str) -> bool:
        """Check if rule exists in knowledge base."""
        return rule_id in self._rules

    def get_checker(self, rule_id: str) -> str:
        """Get the Infer checker (analysis) that produces this bug_type."""
        rule = self._rules.get(rule_id, {})
        return rule.get('mechanism', {}).get('analysis_type', 'unknown')
