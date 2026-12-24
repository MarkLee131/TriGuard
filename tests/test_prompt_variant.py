"""Tests for tool-specific prompt variants."""
import re

import pytest

import triguard.agent.prompts as prompts
from triguard.agent.prompts import get_prompts_for_language, load_prompt

NAMES = ("system", "im_check", "mo_check", "io_check", "final_verdict")


@pytest.fixture
def tmp_prompts_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(prompts, "PROMPTS_DIR", tmp_path)
    return tmp_path


def test_variant_beats_language(tmp_prompts_dir):
    (tmp_prompts_dir / "system_cppcheck.txt").write_text("CPPCHECK")
    (tmp_prompts_dir / "system_cpp.txt").write_text("CPP")
    (tmp_prompts_dir / "system.txt").write_text("DEFAULT")
    assert load_prompt("system", "cpp", "cppcheck") == "CPPCHECK"
    assert load_prompt("system", "cpp") == "CPP"
    assert load_prompt("system") == "DEFAULT"
    assert load_prompt("system", None, "cppcheck") == "CPPCHECK"


def test_variant_falls_back_to_language():
    assert load_prompt("mo_check", "cpp", "nosuchvariant") == load_prompt("mo_check", "cpp")


def test_get_prompts_for_language_uses_variant():
    ps = get_prompts_for_language("cpp", "cppcheck")
    for name in NAMES:
        assert ps[name] == load_prompt(name, "cpp", "cppcheck")
        assert ps[name] != load_prompt(name, "cpp")


def _placeholders(text):
    return set(re.findall(r"\{([a-z_]+)\}", text))


def _tags(text):
    return set(re.findall(r"</?([a-z_]+)>", text))


@pytest.mark.parametrize("name", NAMES)
def test_cppcheck_prompt_keeps_placeholders_and_tags(name):
    cppcheck = (prompts.PROMPTS_DIR / f"{name}_cppcheck.txt").read_text()
    cpp = (prompts.PROMPTS_DIR / f"{name}_cpp.txt").read_text()
    assert _placeholders(cppcheck) == _placeholders(cpp)
    assert _tags(cppcheck) == _tags(cpp)


@pytest.mark.parametrize("name", NAMES)
def test_cppcheck_prompt_has_no_infer_or_project_terms(name):
    text = (prompts.PROMPTS_DIR / f"{name}_cppcheck.txt").read_text()
    for term in ("Infer", "Inferbo", "Pulse", "L1", "L3", "S2",
                 "liblouis", "exiv2", "tpm2"):
        assert term not in text, term


def test_io_check_cpp_names_no_projects():
    text = (prompts.PROMPTS_DIR / "io_check_cpp.txt").read_text()
    for term in ("liblouis", "exiv2", "tpm2"):
        assert term not in text
    assert "projects that parse external files or device data" in text


def test_agent_accepts_prompt_variant():
    import inspect
    from triguard.agent.executor import TriGuardAgent
    assert "prompt_variant" in inspect.signature(TriGuardAgent.__init__).parameters


@pytest.mark.parametrize("name", ("system", "im_check"))
def test_cppcheck_ctu_depth_wording(name):
    text = (prompts.PROMPTS_DIR / f"{name}_cppcheck.txt").read_text()
    assert "a limited call depth (configurable, `--max-ctu-depth`)" in text
    assert "single call boundary" not in text and "one call boundary" not in text
