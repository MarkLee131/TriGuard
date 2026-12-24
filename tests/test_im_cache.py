"""Tests for IMCache accessors used to seed the rule-defect set G."""
from triguard.agent.im_cache import IMCache


def test_get_inconsistent_rules_returns_only_im_inconsistent():
    c = IMCache()
    c.put("java/good", {}, {}, im_consistent=True, im_issues=[], im_evidence=[])
    c.put("java/bad", {}, {}, im_consistent=False, im_issues=["x"], im_evidence=[])
    c.put("java/also-bad", {}, {}, im_consistent=False, im_issues=[], im_evidence=[])
    assert c.get_inconsistent_rules() == ["java/also-bad", "java/bad"]


def test_get_inconsistent_rules_empty_when_all_consistent():
    c = IMCache()
    c.put("java/a", {}, {}, im_consistent=True, im_issues=[], im_evidence=[])
    assert c.get_inconsistent_rules() == []
