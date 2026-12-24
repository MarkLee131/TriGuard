"""
XML Response Parser - Parse LLM analysis results
"""

import re
import xml.etree.ElementTree as ET
from typing import Dict, Any, Optional

from langchain_core.messages import AIMessage

from triguard.agent.state import ConsistencyResult, FinalVerdict


def _regex_salvage(content: str) -> Optional[Dict[str, Any]]:
    """Recover the verdict via regex when strict XML parsing fails.

    The model sometimes emits a valid <verdict>…</verdict> while the surrounding
    <explanation> contains unescaped Java code (`<`, `&`) that breaks ET parsing.
    The verdict is taken verbatim; salvaged results are flagged `_salvaged: True`.
    """
    def grab(tag, default=""):
        m = re.search(rf'<{tag}>(.*?)</{tag}>', content, re.DOTALL)
        return m.group(1).strip() if m else default

    verdict = grab('verdict')
    if not verdict:
        m = (re.search(r'(?:final[\s_-]*)?verdict["\s:*\->]+\s*\b(true[\s_-]?positive|false[\s_-]?positive|TP|FP)\b', content, re.IGNORECASE)
             or re.search(r'"verdict"\s*:\s*"\s*(TP|FP|true[\s_-]?positive|false[\s_-]?positive)\s*"', content, re.IGNORECASE))
        verdict = m.group(1) if m else ""
    if not verdict:
        return None
    _v = re.sub(r'[\s_-]+', ' ', verdict).strip().lower()
    if _v in ('true positive', 'tp'):
        verdict = 'TP'
    elif _v in ('false positive', 'fp'):
        verdict = 'FP'
    else:
        verdict = verdict.strip().upper()
    ft = grab('failure_type')
    return {
        'verdict': verdict,
        'explanation': grab('explanation'),
        'im_analysis': {'consistent': True, 'issues': [], 'evidence': []},
        'mo_analysis': {'consistent': True, 'issues': [], 'evidence': []},
        'io_analysis': {'consistent': True, 'issues': [], 'evidence': []},
        'failure_type': None if ft in ('null', 'None', '') else ft,
        'failure_reason': grab('failure_reason'),
        '_salvaged': True,
    }


def parse_xml_response(content: str) -> Optional[Dict[str, Any]]:
    """Parse XML format analysis result"""
    match = re.search(r'<analysis_result>(.*?)</analysis_result>', content, re.DOTALL)
    if not match:
        return _regex_salvage(content)

    xml_content = f"<analysis_result>{match.group(1)}</analysis_result>"

    try:
        root = ET.fromstring(xml_content)

        def get_text(elem, tag, default=""):
            child = elem.find(tag)
            return child.text.strip() if child is not None and child.text else default

        def get_bool(elem, tag, default=True):
            text = get_text(elem, tag, str(default)).lower()
            return text == 'true'

        def get_list(elem, tag, item_tag='item'):
            parent = elem.find(tag)
            if parent is None:
                return []
            return [item.text.strip() for item in parent.findall(item_tag) if item.text]

        def parse_analysis(elem, tag):
            analysis = elem.find(tag)
            if analysis is None:
                return {'consistent': True, 'issues': [], 'evidence': []}
            return {
                'consistent': get_bool(analysis, 'consistent', True),
                'issues': get_list(analysis, 'issues', 'issue'),
                'evidence': get_list(analysis, 'evidence', 'item'),
            }

        result = {
            'verdict': get_text(root, 'verdict', 'UNKNOWN'),
            'explanation': get_text(root, 'explanation', ''),
            'im_analysis': parse_analysis(root, 'im_analysis'),
            'mo_analysis': parse_analysis(root, 'mo_analysis'),
            'io_analysis': parse_analysis(root, 'io_analysis'),
            'failure_type': get_text(root, 'failure_type', ''),
            'failure_reason': get_text(root, 'failure_reason', ''),
        }

        if result['failure_type'] in ('null', 'None', ''):
            result['failure_type'] = None

        return result

    except ET.ParseError:
        # Java code in <explanation> often contains unescaped `<`/`&`. Fall back
        # to regex extraction so a real verdict isn't lost to a parse error.
        return _regex_salvage(content)


def build_verdict_dict(result: Dict[str, Any]) -> Dict[str, Any]:
    """Build structured verdict from parsed result"""
    im_result = ConsistencyResult(
        edge="I-M",
        consistent=result.get("im_analysis", {}).get("consistent", True),
        issues=result.get("im_analysis", {}).get("issues", []),
        evidence=result.get("im_analysis", {}).get("evidence", [])
    )
    mo_result = ConsistencyResult(
        edge="M-O",
        consistent=result.get("mo_analysis", {}).get("consistent", True),
        issues=result.get("mo_analysis", {}).get("issues", []),
        evidence=result.get("mo_analysis", {}).get("evidence", [])
    )
    io_result = ConsistencyResult(
        edge="I-O",
        consistent=result.get("io_analysis", {}).get("consistent", True),
        issues=result.get("io_analysis", {}).get("issues", []),
        evidence=result.get("io_analysis", {}).get("evidence", [])
    )

    verdict = FinalVerdict(
        verdict=result.get("verdict", "UNKNOWN"),
        explanation=result.get("explanation", ""),
        im_result=im_result,
        mo_result=mo_result,
        io_result=io_result,
        failure_type=result.get("failure_type"),
        failure_reason=result.get("failure_reason", "")
    )

    return {
        "verdict": verdict.to_dict(),
        "im_result": im_result.to_dict(),
        "mo_result": mo_result.to_dict(),
        "io_result": io_result.to_dict(),
    }


def extract_verdict_from_state(state: Dict, AIMessage_class=AIMessage) -> Optional[Dict[str, Any]]:
    """Extract verdict from messages if present"""
    for msg in reversed(state["messages"]):
        if isinstance(msg, AIMessage_class) and isinstance(msg.content, str) and msg.content.strip():
            # Try every assistant message (not only those with <analysis_result>);
            # parse_xml_response falls back to regex salvage for plain/markdown/JSON verdicts.
            result = parse_xml_response(msg.content)
            if result and result.get('verdict') and result['verdict'] != 'UNKNOWN':
                return build_verdict_dict(result)
    return None
