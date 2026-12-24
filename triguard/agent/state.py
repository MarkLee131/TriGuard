"""
TriGuard Agent State

Data classes for alert context and analysis results.
Note: LangGraph AgentState is defined in executor.py for workflow clarity.
"""
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class AlertContext:
    """Alert context information"""
    alert_id: str = ""
    rule_id: str = ""
    file_path: str = ""
    line_number: int = 0
    message: str = ""
    severity: str = "warning"

    # Dataflow information
    source_location: Optional[Dict] = None
    sink_location: Optional[Dict] = None
    dataflow_path: List[Dict] = field(default_factory=list)

    # Rule metadata
    rule_metadata: Optional[Dict] = None

    # Raw SARIF data (optional)
    raw_data: Optional[Dict] = None


@dataclass
class ConsistencyResult:
    """Consistency check result"""
    edge: str  # "I-M", "M-O", "I-O"
    consistent: bool = True
    analysis: str = ""
    issues: List[Dict] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'edge': self.edge,
            'consistent': self.consistent,
            'analysis': self.analysis,
            'issues': self.issues,
            'evidence': self.evidence
        }


@dataclass
class FinalVerdict:
    """Final verdict result"""
    verdict: str = "UNKNOWN"  # "TP", "FP", "UNKNOWN", "RULE_ISSUE"
    explanation: str = ""

    # Consistency check results
    im_result: Optional[ConsistencyResult] = None
    mo_result: Optional[ConsistencyResult] = None
    io_result: Optional[ConsistencyResult] = None

    # Failure type (if FP)
    failure_type: Optional[str] = None  # "I-M", "M-O", "I-O"
    failure_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            'verdict': self.verdict,
            'explanation': self.explanation,
            'im_result': self.im_result.to_dict() if self.im_result else None,
            'mo_result': self.mo_result.to_dict() if self.mo_result else None,
            'io_result': self.io_result.to_dict() if self.io_result else None,
            'failure_type': self.failure_type,
            'failure_reason': self.failure_reason
        }
