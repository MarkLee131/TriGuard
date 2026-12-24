"""
SAST Adapter Base Protocols

Defines the interface for SAST report adapters and rule knowledge bases.
"""
import json
from typing import Protocol, List, Dict, Optional, Any, runtime_checkable
from dataclasses import dataclass, field
from pathlib import Path

# Re-export Intent and Mechanism from rule_extractor
from triguard.input.rule_extractor import Intent, Mechanism


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class SASTAlert:
    """Unified SAST alert representation"""
    alert_id: str
    rule_id: str
    file_path: str
    line_number: int
    message: str
    severity: str = "warning"
    test_name: Optional[str] = None  # Test case name extracted from the file path
    dataflow: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GroundTruth:
    """Ground truth for a test case"""
    test_name: str
    category: str  # Vulnerability type (e.g., sqli, xss, cmdi)
    is_real_vuln: bool  # True = real vulnerability, False = not a vulnerability
    cwe: int = 0


# ============================================================================
# Generic Rule Knowledge Base Loader
# ============================================================================

class GenericRuleKB:
    """
    Generic Rule Knowledge Base loader.

    Supports a simplified JSON schema that works for any SAST tool:

    {
      "tool": {"name": "tool_name"},
      "cwe_index": {
        "CWE-89": {"cwe_id": "CWE-89", "name": "...", "description": "...", ...}
      },
      "rules": {
        "rule/id": {
          "rule_id": "rule/id",
          "name": "Rule name",
          "description": "Rule description",
          "query_path": "path/to/rule/implementation",
          "metadata": {
            "cwe_ids": ["CWE-89"],
            "severity": "error",
            "precision": "high"
          },
          "intention": {
            "vulnerability_type": "SQL Injection",
            "cwe_details": [{"cwe_id": "CWE-89", "name": "...", ...}],
            "doc_recommendation": "..."
          },
          "mechanism": {
            "analysis_type": "taint",
            "query_code": "...",
            "taint_config": {
              "isSource": "...",
              "isSink": "...",
              "isBarrier": "..."
            }
          }
        }
      }
    }
    """

    def __init__(self, kb_path: str):
        """
        Initialize the rule knowledge base.

        Args:
            kb_path: Path to the JSON knowledge base file
        """
        self._tool_name = "unknown"
        self._rules: Dict[str, Dict] = {}
        self._cwe_index: Dict[str, Dict] = {}

        path = Path(kb_path)
        if path.exists():
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            self._tool_name = data.get('tool', {}).get('name', 'unknown')
            self._rules = data.get('rules', {})
            self._cwe_index = data.get('cwe_index', {})

    @property
    def tool_name(self) -> str:
        return self._tool_name

    def get_intent(self, rule_id: str) -> Intent:
        """Extract Intent from rule data"""
        rule = self._rules.get(rule_id)
        if not rule:
            return Intent(rule_id=rule_id, description="", vulnerability_type="Unknown")

        metadata = rule.get('metadata', {})
        intention = rule.get('intention', {})
        cwe_details = intention.get('cwe_details', [])

        # Get primary CWE info
        cwe_name = ""
        cwe_description = ""
        cwe_mitigations = ""
        cwe_consequences = ""

        if cwe_details:
            primary = cwe_details[0]
            cwe_name = primary.get('name', '')
            cwe_description = primary.get('description', '')
            cwe_mitigations = primary.get('potential_mitigations', '')
            cwe_consequences = primary.get('common_consequences', '')

        return Intent(
            rule_id=rule_id,
            description=rule.get('description', ''),
            vulnerability_type=intention.get('vulnerability_type', 'Unknown'),
            cwe_ids=metadata.get('cwe_ids', []),
            cwe_name=cwe_name,
            cwe_description=cwe_description,
            cwe_mitigations=cwe_mitigations,
            cwe_consequences=cwe_consequences,
            doc_recommendation=intention.get('doc_recommendation', '')
        )

    def get_mechanism(self, rule_id: str) -> Mechanism:
        """Extract Mechanism from rule data"""
        rule = self._rules.get(rule_id)
        if not rule:
            return Mechanism(rule_id=rule_id)

        metadata = rule.get('metadata', {})
        mechanism = rule.get('mechanism', {})
        intention = rule.get('intention', {})

        # Get taint tracking config
        taint_config = mechanism.get('taint_config', {})
        source_predicate = taint_config.get('isSource', '')
        sink_predicate = taint_config.get('isSink', '')
        barrier_predicate = taint_config.get('isBarrier', '') or taint_config.get('isSanitizer', '')
        additional_flow_step = taint_config.get('isAdditionalFlowStep', '')

        return Mechanism(
            rule_id=rule_id,
            query_code=mechanism.get('query_code', ''),
            analysis_type=mechanism.get('analysis_type', 'taint'),
            vulnerability_type=intention.get('vulnerability_type', ''),
            precision=metadata.get('precision', ''),
            severity=metadata.get('severity', ''),
            source_predicate=source_predicate,
            sink_predicate=sink_predicate,
            barrier_predicate=barrier_predicate,
            additional_flow_step=additional_flow_step,
        )

    def get_rule_ids(self) -> List[str]:
        """Get all available rule IDs"""
        return list(self._rules.keys())

    def get_cwe_info(self, cwe_id: str) -> Optional[Dict]:
        """Get CWE information from index"""
        return self._cwe_index.get(cwe_id)


# ============================================================================
# Protocols
# ============================================================================

@runtime_checkable
class SASTReportAdapter(Protocol):
    """Protocol for SAST report parsers"""

    @property
    def tool_name(self) -> str:
        """Return the SAST tool name"""
        ...

    def parse(self, report_path: str) -> List[SASTAlert]:
        """
        Parse SAST report file and return unified alerts.

        Args:
            report_path: Path to the report file

        Returns:
            List of SASTAlert objects
        """
        ...

    def extract_test_name(self, file_path: str) -> Optional[str]:
        """
        Extract test case name from file path.

        Args:
            file_path: Path to the source file

        Returns:
            Test case name or None
        """
        ...


@runtime_checkable
class RuleKnowledgeBase(Protocol):
    """Protocol for rule knowledge base"""

    @property
    def tool_name(self) -> str:
        """Return the SAST tool name"""
        ...

    def get_intent(self, rule_id: str) -> Intent:
        """
        Get detection intent for a rule.

        Args:
            rule_id: Rule identifier

        Returns:
            Intent object
        """
        ...

    def get_mechanism(self, rule_id: str) -> Mechanism:
        """
        Get detection mechanism for a rule.

        Args:
            rule_id: Rule identifier

        Returns:
            Mechanism object
        """
        ...

    def get_rule_ids(self) -> List[str]:
        """
        Get all available rule IDs.

        Returns:
            List of rule IDs
        """
        ...
