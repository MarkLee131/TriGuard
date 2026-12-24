"""Tests for the per-tool report hygiene in scripts/run_realworld.py."""
import importlib.util
from pathlib import Path

import pytest

from triguard.adapters.base import SASTAlert

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_realworld.py"
_spec = importlib.util.spec_from_file_location("run_realworld", _SCRIPT)
run_realworld = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_realworld)

cppcheck_hygiene = run_realworld.cppcheck_hygiene
infer_hygiene = run_realworld.infer_hygiene


def mk(rule_id, file_path, sev="error", line=1):
    return SASTAlert(alert_id=f"{rule_id}:{file_path}:{line}", rule_id=rule_id,
                     file_path=file_path, line_number=line, message="m",
                     metadata={"cppcheck_severity": sev})


def test_cppcheck_hygiene_drops_style_ids_and_vendored():
    alerts = [mk("nullPointer", "src/a.c", sev="error"),
              mk("unusedVariable", "src/a.c", sev="style"),
              mk("checkersReport", "", sev="information"),
              mk("nullPointer", "src/third_party/x.c", sev="error")]
    out = cppcheck_hygiene(alerts, ("third_party/",))
    assert [a.file_path for a in out] == ["src/a.c"]


def test_cppcheck_hygiene_keeps_all_without_vendored_list():
    assert len(cppcheck_hygiene([mk("nullPointer", "v/a.c", sev="error")], ())) == 1


def test_cppcheck_hygiene_keeps_warning_drops_tool_ids():
    alerts = [mk("uninitvar", "a.c", sev="warning"),
              mk("syntaxError", "a.c", sev="error"),
              mk("missingInclude", "a.c", sev="information"),
              mk("performance", "a.c", sev="performance")]
    assert [a.rule_id for a in cppcheck_hygiene(alerts, ())] == ["uninitvar"]


def test_cppcheck_constants():
    assert run_realworld.CPPCHECK_KEEP_SEVERITIES == {"error", "warning"}
    assert run_realworld.CPPCHECK_DROP_IDS == {
        "missingInclude", "missingIncludeSystem", "syntaxError", "internalError",
        "unmatchedSuppression", "checkersReport", "toomanyconfigs",
        "noValidConfiguration", "preprocessorErrorDirective", "internalAstError",
        "unknownMacro"}


def test_cppcheck_hygiene_drops_analysis_diagnostics():
    alerts = [mk("internalAstError", "a.c", sev="error"),
              mk("unknownMacro", "a.c", sev="error"),
              mk("nullPointer", "a.c", sev="error")]
    assert [a.rule_id for a in cppcheck_hygiene(alerts, ())] == ["nullPointer"]


def test_infer_hygiene_drops_movable_and_optional_copies():
    keep = mk("USE_AFTER_DELETE", "a.cc")
    alerts = [mk("PULSE_UNNECESSARY_COPY_MOVABLE", "a.cc"),
              mk("PULSE_UNNECESSARY_COPY_OPTIONAL", "a.cc"), keep]
    assert infer_hygiene(alerts, ()) == [keep]


def test_infer_hygiene_default_matches_published():
    c = mk("NULLPTR_DEREFERENCE", "c.c")
    alerts = [mk("DEAD_STORE", "a.c"), mk("NULLPTR_DEREFERENCE", "gnulib/b.c"), c]
    assert infer_hygiene(alerts, ("gnulib/", "xmpsdk/")) == [c]


def test_infer_hygiene_empty_vendored_keeps_paths():
    alerts = [mk("NULLPTR_DEREFERENCE", "gnulib/b.c"), mk("DEAD_STORE", "a.c")]
    assert [a.file_path for a in infer_hygiene(alerts, ())] == ["gnulib/b.c"]


def test_default_vendored_paths_per_tool():
    assert run_realworld.default_vendored_paths("infer") == ("gnulib/", "xmpsdk/")
    assert run_realworld.default_vendored_paths("cppcheck") == ()
    assert run_realworld.default_vendored_paths("codeql") == ()


def test_agent_message_marks_inconclusive():
    a = mk("arrayIndexOutOfBounds", "src/util.c")
    a.metadata["inconclusive"] = True
    assert run_realworld.agent_message(a) == "m (Cppcheck: inconclusive)"


def test_agent_message_unchanged_when_conclusive():
    a = mk("nullPointer", "src/a.c")
    assert run_realworld.agent_message(a) == "m"
    a.metadata["inconclusive"] = False
    assert run_realworld.agent_message(a) == "m"


def test_language_guard_for_cpp_tools():
    for tool in ("infer", "cppcheck"):
        assert run_realworld.tool_language_error(tool, "java") is not None
        assert run_realworld.tool_language_error(tool, "cpp") is None
        assert run_realworld.tool_language_error(tool, "c") is None
    assert run_realworld.tool_language_error("codeql", "java") is None


def test_cppcheck_with_java_language_exits(tmp_path):
    import subprocess
    import sys
    r = subprocess.run([sys.executable, str(_SCRIPT), "--tool", "cppcheck",
                        "--sarif", str(Path(__file__).parent / "fixtures" / "cppcheck_sample.xml"),
                        "--project-root", str(tmp_path), "--name", "g",
                        "--out", str(tmp_path / "o.json"), "--sample", "0"],
                       capture_output=True, text=True)
    assert r.returncode != 0
    assert "--language" in r.stderr
    assert not (tmp_path / "o.json").exists()


def test_cppcheck_hygiene_drops_code_quality_ids():
    alerts = [mk("noCopyConstructor", "a.cpp", sev="warning"),
              mk("uninitMemberVar", "a.cpp", sev="warning"),
              mk("dangerousTypeCast", "a.cpp", sev="warning")]
    assert cppcheck_hygiene(alerts, ()) == []


def test_cppcheck_hygiene_keeps_memory_safety_class_checks():
    alerts = [mk("thisUseAfterFree", "a.cpp", sev="warning"),
              mk("uninitvar", "a.cpp", sev="error")]
    assert [a.rule_id for a in cppcheck_hygiene(alerts, ())] == ["thisUseAfterFree", "uninitvar"]


@pytest.mark.parametrize("path,dropped", [
    ("src/test/x.c", True), ("Tests/foo.cxx", True), ("fuzzing/a.c", True),
    ("a/Examples/b.c", True), ("lib/benchmarks/x.c", True), ("docs/a.c", True),
    ("unittest/x.c", True), ("src/demo/x.c", True), ("samples/x.c", True),
    ("src/latest.c", False), ("contest/x.c", False), ("docstring.c", False),
    ("src/testing_util.c", True), ("src/core/x.c", False),
    ("test.c", True), ("Source/kwsys/testSystemTools.cxx", True), ("test_foo.c", True),
    ("latest.c", False), ("cf-testd/cf-testd.c", False), ("contest.c", False),
])
def test_non_shipped_segments(path, dropped):
    infer = [SASTAlert(alert_id="i", rule_id="NULL_DEREFERENCE", file_path=path,
                       line_number=1, message="m")]
    cpp = [mk("nullPointer", path, sev="error")]
    assert (infer_hygiene(infer, ()) == []) is dropped
    assert (cppcheck_hygiene(cpp, ()) == []) is dropped


@pytest.mark.parametrize("rid,dropped", [
    ("nullPointerOutOfMemory", True), ("nullPointerArithmeticOutOfMemory", True),
    ("nullPointerOutOfResources", True), ("ctunullpointerOutOfMemory", True),
    ("nullPointer", False), ("memleakOnRealloc", False),
])
def test_cppcheck_oom_only_ids(rid, dropped):
    assert (cppcheck_hygiene([mk(rid, "src/a.c")], ()) == []) is dropped


def test_absolute_paths_match_relative_to_src_root():
    root = "/data/test/proj"  # a test-looking directory above the project must not count
    inside = SASTAlert(alert_id="i", rule_id="NULL_DEREFERENCE", file_path=f"{root}/src/a.c",
                       line_number=1, message="m")
    tests_dir = SASTAlert(alert_id="i", rule_id="NULL_DEREFERENCE", file_path=f"{root}/tests/a.c",
                          line_number=1, message="m")
    assert infer_hygiene([inside], (), root) == [inside]
    assert infer_hygiene([tests_dir], (), root) == []
    # without a src_root the absolute path is matched as-is
    assert infer_hygiene([inside], ()) == []
    # outside src_root: matched as-is
    outside = SASTAlert(alert_id="i", rule_id="NULL_DEREFERENCE", file_path="/usr/include/x.h",
                        line_number=1, message="m")
    assert infer_hygiene([outside], (), root) == [outside]
