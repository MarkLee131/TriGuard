"""Tests for the Cppcheck XML adapter."""
from pathlib import Path

from triguard.adapters.cppcheck_adapter import CppcheckAdapter

FIXTURE = str(Path(__file__).parent / "fixtures" / "cppcheck_sample.xml")


def test_parse_counts_and_fields():
    alerts = CppcheckAdapter().parse(FIXTURE)
    assert len(alerts) == 4
    np = next(a for a in alerts if a.rule_id == "nullPointer")
    assert np.line_number == 42 and len(np.dataflow) == 2 and np.metadata["cwe"] == "476"


def test_inconclusive_flag_and_no_location():
    alerts = CppcheckAdapter().parse(FIXTURE)
    assert any(a.metadata["inconclusive"] for a in alerts)
    rep = next(a for a in alerts if a.rule_id == "checkersReport")
    assert rep.file_path == "" and rep.line_number == 0


def test_empty_report(tmp_path):
    p = tmp_path / "e.xml"
    p.write_text('<?xml version="1.0"?><results version="2"><cppcheck version="2.21.1"/><errors/></results>')
    assert CppcheckAdapter().parse(str(p)) == []


def test_same_line_different_ids_are_distinct():
    ids = {a.alert_id for a in CppcheckAdapter().parse(FIXTURE)}
    assert len(ids) == 4


def test_registry():
    from triguard.adapters import get_sast_adapter
    assert get_sast_adapter("cppcheck").tool_name == "cppcheck"


def test_severity_and_metadata():
    alerts = {a.rule_id: a for a in CppcheckAdapter().parse(FIXTURE)}
    assert alerts["nullPointer"].severity == "error"
    assert alerts["unusedVariable"].severity == "note"
    assert alerts["unusedVariable"].metadata["cppcheck_severity"] == "style"
    assert alerts["nullPointer"].metadata["symbol"] == "p"
    assert alerts["nullPointer"].metadata["column"] == 10
    assert "project" not in alerts["nullPointer"].metadata


def test_message_appends_verbose_only_when_different():
    alerts = {a.rule_id: a for a in CppcheckAdapter().parse(FIXTURE)}
    assert alerts["nullPointer"].message == "Null pointer dereference: p"
    assert alerts["arrayIndexOutOfBounds"].message.endswith("\n\nArray 'buf[8]' accessed at index 8, which is out of bounds. The index may be wrong.")


def test_knowledge_base_registered():
    from triguard.adapters import RULE_KNOWLEDGE_BASES
    assert "cppcheck" in RULE_KNOWLEDGE_BASES
