"""
Cppcheck Adapter Implementation

Provides Cppcheck-specific implementations for SAST report parsing and rule
knowledge base. Cppcheck is an open-source static analyzer for C/C++. With
`--xml --xml-version=2` it emits a `<results>` document whose `<errors>`
element holds one `<error>` per warning, keyed by `id`, `severity`, `msg`,
`verbose`, and optionally `cwe` / `inconclusive`. Each `<error>` carries zero
or more `<location>` children (the first is the primary location, the rest are
the supporting trace) and an optional `<symbol>`.
"""
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Dict, Optional

from .base import SASTAlert, GenericRuleKB


def _get_default_kb_path() -> str:
    """Get default Cppcheck knowledge base path."""
    return str(Path(__file__).resolve().parents[2] / "tools-data" / "cppcheck" / "cppcheck-rules.json")


def _to_int(value: Optional[str]) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class CppcheckAdapter:
    """Cppcheck XML (version 2) report adapter.

    Parses a Cppcheck XML report into the unified SASTAlert representation.
    Multi-project tags (`project`, `project_source_root`) are read from the
    `<error>` element when present and kept in metadata only when non-empty.
    """

    def __init__(self):
        """Initialize Cppcheck adapter."""
        pass

    @property
    def tool_name(self) -> str:
        return "cppcheck"

    def parse(self, report_path: str) -> List[SASTAlert]:
        """Parse a Cppcheck XML report.

        Args:
            report_path: Path to the Cppcheck XML (version 2) report.

        Returns:
            List of SASTAlert objects.
        """
        path = Path(report_path)
        if not path.exists():
            raise FileNotFoundError(f"Report file not found: {report_path}")

        root = ET.parse(path).getroot()
        alerts = []
        for idx, error in enumerate(root.iter('error')):
            alert = self._parse_error(error, idx)
            if alert:
                alerts.append(alert)
        return alerts

    def _parse_error(self, error: ET.Element, idx: int) -> Optional[SASTAlert]:
        """Parse a single <error> element into a SASTAlert."""
        rule_id = error.get('id', '')
        if not rule_id:
            return None

        msg = error.get('msg', '')
        verbose = error.get('verbose', '')
        message = f"{msg}\n\n{verbose}" if verbose and verbose != msg else msg

        locations = error.findall('location')
        dataflow = [
            {
                'file': loc.get('file', ''),
                'line': _to_int(loc.get('line')),
                'column': _to_int(loc.get('column')),
                'message': loc.get('info', ''),
            }
            for loc in locations
        ]
        if locations:
            file_path = locations[0].get('file', '')
            line_number = _to_int(locations[0].get('line'))
            column = _to_int(locations[0].get('column'))
        else:
            file_path, line_number, column = '', 0, 0

        project = error.get('project')
        project_source_root = error.get('project_source_root')

        symbol_el = error.find('symbol')
        symbol = (symbol_el.text or '') if symbol_el is not None else ''

        raw_severity = error.get('severity', '')
        stem = Path(file_path).stem if file_path else "unknown"
        base = project + "_" if project else ""
        alert_id = f"{base}{rule_id}_{stem}:{line_number}:{column}_{idx}"

        metadata = {
            'cppcheck_severity': raw_severity,
            'cwe': error.get('cwe', ''),
            'inconclusive': error.get('inconclusive', '').lower() == 'true',
            'symbol': symbol,
            'column': column,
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
            severity=self._map_severity(raw_severity),
            test_name=self.extract_test_name(file_path, project),
            dataflow=dataflow,
            metadata=metadata,
        )

    def extract_test_name(self, file_path: str, project: Optional[str] = None) -> Optional[str]:
        """Return the per-warning unit: "<project>/<file_stem>" or the file stem."""
        stem = Path(file_path).stem if file_path else ''
        if project:
            return f"{project}/{stem}" if stem else project
        return stem or None

    def get_alerts_by_rule(self, alerts: List[SASTAlert], rule_id: str) -> List[SASTAlert]:
        """Get alerts by rule ID (Cppcheck id)."""
        return [a for a in alerts if a.rule_id == rule_id]

    def _map_severity(self, severity: str) -> str:
        """Map Cppcheck severity to the standard SASTAlert severity vocabulary."""
        mapping: Dict[str, str] = {'error': 'error', 'warning': 'warning'}
        return mapping.get((severity or '').lower(), 'note')


class CppcheckKnowledgeBase(GenericRuleKB):
    """
    Cppcheck rule knowledge base.

    Extends GenericRuleKB with a Cppcheck-specific default path. Rules are
    keyed by Cppcheck error id (e.g. nullPointer, arrayIndexOutOfBounds).
    """

    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize Cppcheck knowledge base.

        Args:
            rules_path: Path to the rules JSON file (uses default if not provided).
        """
        kb_path = rules_path or _get_default_kb_path()
        super().__init__(kb_path)
        self._tool_name = "cppcheck"

    def has_rule(self, rule_id: str) -> bool:
        """Check if rule exists in knowledge base."""
        return rule_id in self._rules
