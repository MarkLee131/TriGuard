"""Verdict parsing of the LLift port."""

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "baselines" / "LLift"))
analyzer_mod = importlib.import_module("llift.analyzer")
prompts = importlib.import_module("llift.prompts")


@pytest.fixture
def llift():
    return analyzer_mod.LLiftAnalyzer(api_key="test")


def _examples(prompt, marker):
    """Split a JSON prompt into its example answers."""
    return ["{" + part.split("\n{", 1)[1] for part in prompt.split(marker)[1:]]


def test_prompt_example_verdicts(llift):
    examples = _examples(prompts.AnalyzePrompt.json_gen, "\nFor ")
    assert [llift._parse_json(e)["verdict"] for e in examples] == ["FP", "TP", "UNKNOWN"]


def test_nested_sanitizers(llift):
    text = '{"sanitizers": [{"function": "trim()"}, {"function": "encode()"}], "effective": true}'
    parsed = llift._parse_json(text)
    assert parsed["effective"] is True
    assert len(parsed["sanitizers"]) == 2


def test_fenced_answer_after_code(llift):
    text = 'if (x) { y(); }\n```json\n{"verdict": "TP", "response": {"reason": "a {b} c"}}\n```\nDone.'
    assert llift._parse_json(text)["verdict"] == "TP"


@pytest.mark.parametrize("text", ["", "no json", "{}", '{"verdict": "FP", "response": {"reason": "cut'])
def test_no_answer(llift, text):
    assert llift._parse_json(text) is None
