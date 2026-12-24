"""Tests for the deployment hint and the survivor rule of the executor."""
from langchain_core.messages import AIMessage, ToolMessage

from triguard.agent.executor import (
    _apply_survivor_rule,
    _extract_phase_consistency,
    _last_survivor_count,
    _location_context,
)


# ---- deployment hint (I-O Principle 5) -------------------------------------------------


def test_owasp_testcode_package_is_production():
    h = _location_context("src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java")
    assert h.startswith("Production source root")


def test_test_roots_and_modules_flagged():
    assert _location_context("module/src/test/java/com/example/FooTest.java").startswith("TEST source root")
    assert "testsuite/" in _location_context("testsuite/integration/servers/Foo.java")
    assert "samples/" in _location_context("distribution/src/main/release/samples/login/App.java")


def test_segment_match_not_substring():
    # 'latest', 'contest', 'attestation' must not match 'test'
    assert _location_context("core/src/main/java/org/x/attestation/LatestContest.java").startswith("Production")


def test_package_segments_below_source_root_ignored():
    # package names below src/main/java must not be read as module markers
    assert _location_context("app/src/main/java/org/acme/examples/tests/Foo.java").startswith("Production")


# ---- deterministic survivor rule --------------------------------------------------------


def _tm(content):
    return ToolMessage(content=content, name="test_sanitizer", tool_call_id="1")


def test_last_survivor_count_uses_last_call_only():
    msgs = [_tm("... [[TG_SURVIVORS=3]]"), AIMessage(content="x"), _tm("... [[TG_SURVIVORS=0]]")]
    assert _last_survivor_count(msgs) == 0              # a later step neutralized everything
    assert _last_survivor_count(msgs[:2]) == 3
    assert _last_survivor_count([AIMessage(content="no tools")]) is None
    assert _last_survivor_count([_tm("## Payload execution failed\nno method")]) is None


def test_survivor_rule_overrides_inconsistent_only():
    fp = "<mo_result><consistent>false</consistent><reason>guard blocks it</reason></mo_result>"
    out, hit = _apply_survivor_rule(fp, "mo_result", 2)
    assert hit and _extract_phase_consistency(out, "mo_result") is True
    tp = "<io_result><consistent>true</consistent></io_result>"
    assert _apply_survivor_rule(tp, "io_result", 5) == (tp, False)          # already consistent
    assert _apply_survivor_rule(fp, "mo_result", 0) == (fp, False)          # nothing survived
    assert _apply_survivor_rule(fp, "mo_result", None) == (fp, False)       # no guard executed
