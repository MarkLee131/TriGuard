"""Aggregate the rule-defect set G, TriGuard's rule-level output.

G = { r : I-M(r) inconsistent }  U  { r : M-O fails systematically across r's warnings }.

I-M is rule-level and code-independent, so an I-M inconsistency makes the rule a
defect regardless of any individual warning's verdict (an over-broad rule can still
coincidentally flag a real true positive). I-O failures are inherent (scenario
mismatch), not rule-fixable, so they never enter G.
"""
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set


def compute_rule_defects(
    results: Iterable[Dict[str, Any]],
    mo_threshold: int = 2,
    im_inconsistent_rules: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Build G from per-warning result dicts.

    Each result is expected to carry ``rule_id``, ``im_consistent`` (bool/None),
    ``failure_type`` ('M-O'|'I-O'|'I-M'|None) and ``failure_reason`` (str).

    ``im_inconsistent_rules`` seeds the I-M half of G from the (authoritative,
    once-per-rule) I-M cache, so a rule is still flagged even when its warnings all
    early-terminated before the I-M phase ran.

    Returns a deterministically sorted list of
    ``{rule_id, defect_type, n_warnings, reason}`` entries; a rule may appear under
    both 'I-M' and 'M-O'.
    """
    im_seed: Set[str] = set(im_inconsistent_rules or ())
    by_rule: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        rid = r.get("rule_id")
        if rid:
            by_rule[rid].append(r)

    defects: List[Dict[str, Any]] = []
    im_flagged: Set[str] = set()
    for rid, rows in by_rule.items():
        im_rows = [r for r in rows if r.get("im_consistent") is False]
        if im_rows or rid in im_seed:
            defects.append({
                "rule_id": rid,
                "defect_type": "I-M",
                "n_warnings": len(rows),
                "reason": _top_reason(im_rows),
            })
            im_flagged.add(rid)
        mo_rows = [r for r in rows if r.get("failure_type") == "M-O"]
        if len(mo_rows) >= mo_threshold:
            defects.append({
                "rule_id": rid,
                "defect_type": "M-O",
                "n_warnings": len(mo_rows),
                "reason": _top_reason(mo_rows),
            })

    # Seed rules with no warnings in `results` (defensive: the cache is authoritative).
    for rid in im_seed - im_flagged:
        defects.append({"rule_id": rid, "defect_type": "I-M", "n_warnings": 0, "reason": ""})

    defects.sort(key=lambda d: (d["rule_id"], d["defect_type"]))
    return defects


def rule_defects_from_results(
    results: Iterable[Any],
    im_inconsistent_rules: Optional[Iterable[str]] = None,
    mo_threshold: int = 2,
) -> List[Dict[str, Any]]:
    """Build G from result objects (e.g. ``TriGuardResult``) exposing ``rule_id``,
    ``verdict``, ``failure_type``, ``im_consistent`` and ``failure_reason`` attrs."""
    records = [
        {
            "rule_id": getattr(r, "rule_id", None),
            "verdict": getattr(r, "verdict", None),
            "failure_type": getattr(r, "failure_type", None),
            "im_consistent": getattr(r, "im_consistent", None),
            "failure_reason": getattr(r, "failure_reason", ""),
        }
        for r in results
    ]
    return compute_rule_defects(
        records, mo_threshold=mo_threshold, im_inconsistent_rules=im_inconsistent_rules
    )


def _top_reason(rows: List[Dict[str, Any]]) -> str:
    reasons = [str(r.get("failure_reason") or "").strip() for r in rows]
    reasons = [r for r in reasons if r]
    return Counter(reasons).most_common(1)[0][0] if reasons else ""
