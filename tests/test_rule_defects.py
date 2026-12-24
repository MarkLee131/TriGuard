"""Tests for the rule-defect set G aggregation."""
from triguard.analysis.rule_defects import compute_rule_defects


def _r(rule_id, verdict="FP", failure_type=None, im_consistent=True, failure_reason=""):
    return {
        "rule_id": rule_id,
        "verdict": verdict,
        "failure_type": failure_type,
        "im_consistent": im_consistent,
        "failure_reason": failure_reason,
    }


def test_im_inconsistent_rule_becomes_im_defect():
    defects = compute_rule_defects([_r("java/weak-crypto", failure_type="I-M", im_consistent=False)])
    assert any(d["rule_id"] == "java/weak-crypto" and d["defect_type"] == "I-M" for d in defects)


def test_systematic_mo_failures_become_mo_defect():
    results = [_r("java/sensitive-log", failure_type="M-O") for _ in range(3)]
    defects = compute_rule_defects(results, mo_threshold=2)
    mo = [d for d in defects if d["defect_type"] == "M-O" and d["rule_id"] == "java/sensitive-log"]
    assert len(mo) == 1 and mo[0]["n_warnings"] == 3


def test_single_mo_failure_is_not_systematic():
    defects = compute_rule_defects([_r("java/x", failure_type="M-O")], mo_threshold=2)
    assert not any(d["defect_type"] == "M-O" for d in defects)


def test_io_failures_do_not_create_defects():
    # I-O is inherent (scenario mismatch), not a rule-fixable defect -> never in G.
    results = [_r("java/regex-injection", failure_type="I-O") for _ in range(5)]
    assert compute_rule_defects(results) == []


def test_clean_rule_has_no_defect():
    results = [_r("java/ok", verdict="TP", failure_type=None, im_consistent=True) for _ in range(3)]
    assert compute_rule_defects(results) == []


def test_im_defect_holds_even_when_warning_is_a_true_positive():
    # Over-broad rule (I-M inconsistent) can still coincidentally flag a real bug (TP).
    # The rule is still an I-M defect; the verdict is independent .
    defects = compute_rule_defects([_r("java/weak-crypto", verdict="TP", im_consistent=False)])
    assert any(d["defect_type"] == "I-M" for d in defects)


def test_rule_can_be_both_im_and_mo_defect():
    results = [
        _r("java/dual", failure_type="I-M", im_consistent=False),
        _r("java/dual", failure_type="M-O"),
        _r("java/dual", failure_type="M-O"),
    ]
    defects = compute_rule_defects(results, mo_threshold=2)
    types = {d["defect_type"] for d in defects if d["rule_id"] == "java/dual"}
    assert types == {"I-M", "M-O"}


def test_im_seed_from_cache_flags_rule_even_without_per_warning_signal():
    # All warnings early-terminated on M-O (below threshold), so no result carries
    # im_consistent=False, yet the I-M cache knows the rule is inconsistent.
    results = [_r("java/weak-crypto", failure_type="M-O")]
    defects = compute_rule_defects(
        results, mo_threshold=2, im_inconsistent_rules={"java/weak-crypto"}
    )
    assert any(d["rule_id"] == "java/weak-crypto" and d["defect_type"] == "I-M" for d in defects)


def test_im_seed_does_not_double_count():
    results = [_r("java/dup", im_consistent=False)]
    defects = compute_rule_defects(results, im_inconsistent_rules={"java/dup"})
    im = [d for d in defects if d["rule_id"] == "java/dup" and d["defect_type"] == "I-M"]
    assert len(im) == 1


def test_rule_defects_from_results_maps_object_attrs():
    from collections import namedtuple
    from triguard.analysis.rule_defects import rule_defects_from_results

    R = namedtuple("R", "rule_id verdict failure_type im_consistent failure_reason")
    results = [
        R("java/wc", "TP", None, False, ""),            # I-M defect (over-broad rule, still TP)
        R("java/log", "FP", "M-O", True, "regex"),       # systematic M-O (x2)
        R("java/log", "FP", "M-O", True, "regex"),
    ]
    defects = rule_defects_from_results(results, mo_threshold=2)
    kinds = {(d["rule_id"], d["defect_type"]) for d in defects}
    assert ("java/wc", "I-M") in kinds
    assert ("java/log", "M-O") in kinds
