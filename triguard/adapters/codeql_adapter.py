"""
CodeQL Adapter Implementation

Provides CodeQL-specific implementations for SAST report parsing and rule knowledge base.
"""
import json
import re
from pathlib import Path
from typing import List, Dict, Optional, Any

from .base import SASTAlert, GenericRuleKB


def _get_default_kb_path() -> str:
    """Get default CodeQL knowledge base path"""
    return str(Path(__file__).resolve().parents[2] / "tools-data" / "codeql" / "codeql-java-rules-full.json")


class CodeQLAdapter:
    """CodeQL SARIF report adapter"""

    def __init__(self):
        """Initialize CodeQL adapter."""
        pass

    @property
    def tool_name(self) -> str:
        return "codeql"

    def parse(self, report_path: str) -> List[SASTAlert]:
        """Parse CodeQL SARIF report"""
        path = Path(report_path)
        if not path.exists():
            raise FileNotFoundError(f"SARIF file not found: {report_path}")

        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        alerts = []
        alert_idx = 0

        for run in data.get('runs', []):
            for result in run.get('results', []):
                alert = self._parse_result(result, alert_idx)
                if alert:
                    alerts.append(alert)
                    alert_idx += 1

        return alerts

    def _parse_result(self, result: Dict[str, Any], idx: int) -> Optional[SASTAlert]:
        """Parse a single SARIF result"""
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

        test_name = self.extract_test_name(file_path)

        # Parse dataflow: the FIRST code flow only (one source -> sink path). Concatenating
        # several flows would mislabel which step is the source and which the sink.
        dataflow = []
        for code_flow in result.get('codeFlows', [])[:1]:
            for thread_flow in code_flow.get('threadFlows', [])[:1]:
                for loc in thread_flow.get('locations', []):
                    loc_data = loc.get('location', {})
                    pl = loc_data.get('physicalLocation', {})
                    dataflow.append({
                        'file': pl.get('artifactLocation', {}).get('uri', ''),
                        'line': pl.get('region', {}).get('startLine', 0),
                        'message': loc_data.get('message', {}).get('text', '')
                    })

        alert_id = f"{test_name or 'unknown'}_{idx}"

        return SASTAlert(
            alert_id=alert_id,
            rule_id=rule_id,
            file_path=file_path,
            line_number=line_number,
            message=message,
            test_name=test_name,
            dataflow=dataflow,
        )

    def extract_test_name(self, file_path: str) -> Optional[str]:
        """Extract test case name from file path"""
        match = re.search(r'(BenchmarkTest\d+)', file_path)
        return match.group(1) if match else None

    def get_benchmark_alerts(self, alerts: List[SASTAlert]) -> List[SASTAlert]:
        """Keep only alerts that map to a test case"""
        return [a for a in alerts if a.test_name is not None]

    def get_alerts_by_rule(self, alerts: List[SASTAlert], rule_id: str) -> List[SASTAlert]:
        """Get alerts by rule ID"""
        return [a for a in alerts if rule_id in a.rule_id]


class CodeQLKnowledgeBase(GenericRuleKB):
    """
    CodeQL rule knowledge base.

    Extends GenericRuleKB with CodeQL-specific default path.
    The generic loader handles the standard JSON schema.
    """

    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize CodeQL knowledge base.

        Args:
            rules_path: Path to the rules JSON file (uses default if not provided)
        """
        kb_path = rules_path or _get_default_kb_path()
        super().__init__(kb_path)
        self._tool_name = "codeql"

    def has_rule(self, rule_id: str) -> bool:
        """Check if rule exists in knowledge base"""
        return rule_id in self._rules
