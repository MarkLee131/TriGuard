"""Edge-consistency extraction from a phase's raw LLM output."""
from triguard.agent.executor import _extract_phase_consistency

# A phase answered in the final-verdict format: one sub-block per edge.
FINAL_FORMAT = """<analysis_result>
  <verdict>FP</verdict>
  <im_analysis><consistent>true</consistent></im_analysis>
  <mo_analysis><consistent>false</consistent></mo_analysis>
  <io_analysis><consistent>true</consistent></io_analysis>
  <failure_type>M-O</failure_type>
</analysis_result>"""


def test_reads_own_edge_sub_block_not_last_value():
    assert _extract_phase_consistency(FINAL_FORMAT, 'mo_result') is False


def test_reads_io_sub_block_for_io_phase():
    text = FINAL_FORMAT.replace(
        '<io_analysis><consistent>true', '<io_analysis><consistent>false').replace(
        '<mo_analysis><consistent>false', '<mo_analysis><consistent>true')
    assert _extract_phase_consistency(text, 'io_result') is False


def test_ignores_other_edges_when_own_edge_missing():
    text = """<analysis_result>
  <consistent>false</consistent>
  <im_analysis><consistent>true</consistent></im_analysis>
</analysis_result>"""
    assert _extract_phase_consistency(text, 'mo_result') is False


def test_prefers_phase_tag_block():
    text = """```xml
<mo_result>
  <consistent>false</consistent>
  <reason>guard found</reason>
</mo_result>
<analysis_result><io_analysis><consistent>true</consistent></io_analysis></analysis_result>
```"""
    assert _extract_phase_consistency(text, 'mo_result') is False


def test_standard_phase_result_takes_last_value():
    text = """Hypothesis: <consistent>true</consistent> ... on reflection
<analysis_result>
  <consistent>true</consistent>
  <consistent>false</consistent>
</analysis_result>"""
    assert _extract_phase_consistency(text, 'mo_result') is False


def test_edge_prefixed_tag():
    text = "<analysis_result><mo_consistent>false</mo_consistent></analysis_result>"
    assert _extract_phase_consistency(text, 'mo_result') is False


def test_unparseable_returns_none():
    assert _extract_phase_consistency("no verdict here", 'mo_result') is None
