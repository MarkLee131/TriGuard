"""
Rule Extractor - Extract Intent and Mechanism from CodeQL rules

Supports configurable rules path via:
1. Constructor parameter (rules_path)
2. Global config (triguard.config)
3. Default path (tools-data/codeql/codeql-java-rules-full.json)
"""
import json
import re
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from pathlib import Path

from triguard.config import get_config


# ============================================================================
# Template Loading and Rendering
# ============================================================================

_TEMPLATE_DIR = Path(__file__).parent.parent / "agent" / "prompts"
_TEMPLATE_CACHE: Dict[str, str] = {}


def _load_template(name: str) -> str:
    """Load a template file from the prompts directory"""
    if name not in _TEMPLATE_CACHE:
        template_path = _TEMPLATE_DIR / name
        if template_path.exists():
            _TEMPLATE_CACHE[name] = template_path.read_text(encoding='utf-8')
        else:
            _TEMPLATE_CACHE[name] = ""
    return _TEMPLATE_CACHE[name]


def _render_template(template: str, context: Dict[str, str]) -> str:
    """
    Render a simple mustache-style template.

    Supports:
    - {{VAR}} - simple substitution
    - {{#VAR}}...{{/VAR}} - conditional block (rendered if VAR is truthy)
    """
    result = template

    # Handle conditional blocks iteratively (to support nested blocks)
    # Process innermost blocks first by running multiple passes
    max_iterations = 10
    for _ in range(max_iterations):
        def replace_block(match):
            var_name = match.group(1)
            content = match.group(2)
            if context.get(var_name):
                return content
            return ""

        # Pattern for conditional blocks (non-greedy, matches innermost first)
        pattern = r'\{\{#(\w+)\}\}((?:(?!\{\{#)(?!\{\{/).)*)?\{\{/\1\}\}'
        new_result = re.sub(pattern, replace_block, result, flags=re.DOTALL)
        if new_result == result:
            break
        result = new_result

    # Then handle simple substitutions
    for key, value in context.items():
        result = result.replace(f"{{{{{key}}}}}", str(value) if value else "")

    # Clean up any remaining empty lines from conditional blocks
    lines = result.split('\n')
    cleaned_lines = []
    prev_empty = False
    for line in lines:
        is_empty = not line.strip()
        if is_empty and prev_empty:
            continue
        cleaned_lines.append(line)
        prev_empty = is_empty

    return '\n'.join(cleaned_lines).strip()


@dataclass
class Intent:
    """
    Detection Intent (I)
    Represents what vulnerability the rule wants to detect.
    The cwe_* fields come from the rule's intention.cwe_details.
    """
    rule_id: str
    description: str
    vulnerability_type: str
    cwe_ids: List[str] = field(default_factory=list)

    # CWE details
    cwe_name: str = ""
    cwe_description: str = ""
    cwe_mitigations: str = ""
    cwe_consequences: str = ""
    doc_recommendation: str = ""

    # Sentinel: True when the rule is unknown to the KB. The prompt should
    # treat such alerts as FP (we cannot validate a rule we know nothing about).
    is_unknown_rule: bool = False

    def to_prompt_context(self) -> str:
        """Convert to prompt context using template"""
        template = _load_template("intent_context.txt")
        if not template:
            # Fallback if template not found
            return f"## Detection Intent\n- Rule ID: {self.rule_id}\n- Vulnerability Type: {self.vulnerability_type}"

        context = {
            "RULE_ID": self.rule_id,
            "VULNERABILITY_TYPE": self.vulnerability_type,
            "DESCRIPTION": self.description,
            "DOC_RECOMMENDATION": self.doc_recommendation,
            "IS_UNKNOWN_RULE": "1" if self.is_unknown_rule else "",
            "CWE_IDS": ', '.join(self.cwe_ids),
            "CWE_NAME": self.cwe_name,
            "CWE_DESCRIPTION": self.cwe_description,
            "CWE_CONSEQUENCES": self.cwe_consequences,
        }
        return _render_template(template, context)


@dataclass
class Mechanism:
    """
    Detection Mechanism (M)
    Represents how the rule implements detection
    """
    rule_id: str
    query_code: str = ""
    analysis_type: str = "taint"
    vulnerability_type: str = ""
    precision: str = ""
    severity: str = ""

    # Taint tracking configuration
    source_predicate: str = ""  # isSource predicate body
    sink_predicate: str = ""    # isSink predicate body
    barrier_predicate: str = "" # isBarrier/isSanitizer predicate body
    additional_flow_step: str = ""  # isAdditionalFlowStep predicate body

    def to_prompt_context(self) -> str:
        """Convert to prompt context using template"""
        template = _load_template("mechanism_context.txt")
        if not template:
            # Fallback if template not found
            return f"## Detection Mechanism\n- Rule ID: {self.rule_id}\n- Analysis Type: {self.analysis_type}"

        has_taint_config = bool(self.source_predicate or self.sink_predicate or self.barrier_predicate)

        context = {
            "RULE_ID": self.rule_id,
            "ANALYSIS_TYPE": self.analysis_type,
            "PRECISION": self.precision,
            "SEVERITY": self.severity,
            "HAS_TAINT_CONFIG": "1" if has_taint_config else "",
            "SOURCE_PREDICATE": self.source_predicate,
            "SINK_PREDICATE": self.sink_predicate,
            "BARRIER_PREDICATE": self.barrier_predicate,
            "ADDITIONAL_FLOW_STEP": self.additional_flow_step,
            "QUERY_CODE": self.query_code,
        }
        return _render_template(template, context)


class RuleExtractor:
    """
    Rule extractor - loads SAST rules knowledge base.

    Path resolution priority:
    1. Explicit rules_path parameter
    2. Global config (triguard.config.get_config().rules.codeql_rules_path)
    3. Default path (tools-data/codeql/codeql-java-rules-full.json)
    """

    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize rule extractor

        Args:
            rules_path: Path to rules JSON file (optional)
        """
        self.rules: Dict[str, Dict] = {}
        self.cwe_index: Dict[str, Dict] = {}
        self.rules_path = rules_path
        self._load_knowledge_base()

    def _load_knowledge_base(self):
        """Load rules knowledge base."""
        # Priority: explicit path > config > default
        if self.rules_path:
            kb_path = Path(self.rules_path)
        else:
            config = get_config()
            kb_path = Path(config.rules.codeql_rules_path)

        if kb_path.exists():
            with open(kb_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            self.rules = data.get('rules', {})
            self.cwe_index = data.get('cwe_index', {})

    def extract_intent(self, rule_id: str) -> Intent:
        """
        Extract detection intent.

        For unknown rules, returns Intent(is_unknown_rule=True) with explicit description.
        The prompt template uses this signal to short-circuit to FP; we cannot validate
        a rule whose semantics we don't know.

        Args:
            rule_id: Rule ID (e.g., 'java/sql-injection')

        Returns:
            Intent object
        """
        rule = self.rules.get(rule_id)

        if not rule:
            return Intent(
                rule_id=rule_id,
                description=(
                    f"UNKNOWN_RULE: '{rule_id}' is not documented in the TriGuard "
                    f"knowledge base. We have no Intent or Mechanism information for "
                    f"this detector, so this warning cannot be validated. Default to FP."
                ),
                vulnerability_type="UnknownRule",
                is_unknown_rule=True,
            )

        metadata = rule.get('metadata', {})
        intention = rule.get('intention', {})

        # Primary CWE
        cwe_details = intention.get('cwe_details', [])
        cwe_name = cwe_description = cwe_mitigations = cwe_consequences = ""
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
            doc_recommendation=intention.get('doc_recommendation', ''),
            is_unknown_rule=False,
        )

    def extract_mechanism(self, rule_id: str) -> Mechanism:
        """
        Extract detection mechanism

        Args:
            rule_id: Rule ID (e.g., 'java/sql-injection')

        Returns:
            Mechanism object
        """
        rule = self.rules.get(rule_id)

        if not rule:
            return Mechanism(rule_id=rule_id)

        metadata = rule.get('metadata', {})
        mechanism = rule.get('mechanism', {})
        intention = rule.get('intention', {})

        # Get taint tracking config from mechanism.taint_config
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
