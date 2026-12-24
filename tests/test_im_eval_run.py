import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import im_eval_run as im  # noqa: E402

BAD = "<consistent>false</consistent><approximation_type>wrong_threat</approximation_type><reason>conflated</reason>"
GOOD = "<consistent>true</consistent><approximation_type>none</approximation_type><reason>fine</reason>"


def _case(rid, expected, kind):
    return {"rule_id": rid, "expected": expected, "kind": kind,
            "intent": "i", "mechanism": "m", "provenance": {}}


def test_parse_im_result_missing_block_is_none():
    assert im.parse_im_result("no tags here") is None


def test_parse_im_result_reads_fields():
    r = im.parse_im_result(BAD)
    assert r["consistent"] == "false" and r["approximation_type"] == "wrong_threat"


def test_run_cases_marks_error_when_unparsable():
    res = im.run_cases([_case("a", "inconsistent", "defect")], lambda *a: "garbage")
    assert res[0]["consistent"] == "error" and res[0]["correct"] is False


def test_run_cases_scores_defect_and_control():
    cases = [_case("d", "inconsistent", "defect"), _case("c", "consistent", "control"),
             _case("c2", "consistent", "control")]
    outs = {"d": BAD, "c": GOOD, "c2": BAD}
    res = im.run_cases(cases, lambda rid, i, m: outs[rid])
    assert [r["correct"] for r in res] == [True, True, False]
    assert res[2]["consistent"] == "false"


def test_cli_writes_json_and_md(tmp_path, monkeypatch):
    cf = tmp_path / "cases.json"
    cf.write_text(json.dumps({"tool": "t", "cases": [
        _case("d", "inconsistent", "defect"), _case("c", "consistent", "control")]}))
    monkeypatch.setattr(im, "make_run_one", lambda model, prompt=None: (lambda rid, i, m: BAD if rid == "d" else GOOD))
    out = tmp_path / "out"
    im.main(["--cases", str(cf), "--out-dir", str(out)])
    data = json.loads((out / "im_eval_results.json").read_text())
    assert data["tool"] == "t" and data["flagged"] == 1 and data["defects"] == 1
    assert data["false_flags"] == 0 and data["controls"] == 1
    md = (out / "im_eval_results.md").read_text()
    assert "1/1" in md and "| d |" in md


# ---------------------------------------------------------------- im_result block

def test_parse_prefers_im_result_block_over_stray_tags():
    text = ("Thinking: the template says <consistent>true</consistent> by default.\n"
            "<im_result><consistent>false</consistent><approximation_type>over"
            "</approximation_type><reason>conflated</reason></im_result>")
    r = im.parse_im_result(text)
    assert r["consistent"] == "false" and r["reason"] == "conflated"


def test_parse_uses_last_im_result_block():
    text = ("<im_result><consistent>true or false</consistent></im_result> then "
            "<im_result><consistent>true</consistent><reason>ok</reason></im_result>")
    assert im.parse_im_result(text)["consistent"] == "true"


def test_parse_block_without_consistent_is_none_even_if_bare_tag_outside():
    text = "<consistent>false</consistent><im_result><reason>x</reason></im_result>"
    assert im.parse_im_result(text) is None


def test_parse_falls_back_to_bare_tags_without_block():
    assert im.parse_im_result(BAD)["consistent"] == "false"


# ---------------------------------------------------------------- repeats

def _seq_run_one(outputs):
    """run_one returning, per rule id, the next output from a list (exceptions raised)."""
    it = {k: iter(v) for k, v in outputs.items()}

    def run_one(rid, i, m):
        o = next(it[rid])
        if isinstance(o, Exception):
            raise o
        return o
    return run_one


def test_repeats_keep_every_run_and_majority():
    cases = [_case("d", "inconsistent", "defect"), _case("c", "consistent", "control")]
    run_one = _seq_run_one({"d": [BAD, GOOD, BAD], "c": [BAD, GOOD, GOOD]})
    res = im.run_cases(cases, run_one, repeats=3)
    d, c = res
    assert [r["consistent"] for r in d["runs"]] == ["false", "true", "false"]
    assert d["majority"] == "false" and d["consistent"] == "false" and d["correct"] is True
    assert c["majority"] == "true" and c["correct"] is True
    assert len(c["runs"]) == 3


def test_majority_without_strict_majority_is_error():
    cases = [_case("d", "inconsistent", "defect")]
    res = im.run_cases(cases, _seq_run_one({"d": [BAD, GOOD, "garbage"]}), repeats=3)
    assert res[0]["majority"] == "error" and res[0]["correct"] is False


def test_repeats_default_is_one_run():
    res = im.run_cases([_case("d", "inconsistent", "defect")], lambda *a: BAD)
    assert len(res[0]["runs"]) == 1 and res[0]["majority"] == "false"


def test_summary_per_run_and_majority_totals_and_errors():
    cases = [_case("d1", "inconsistent", "defect"), _case("d2", "inconsistent", "defect"),
             _case("c1", "consistent", "control")]
    run_one = _seq_run_one({
        "d1": [BAD, BAD, GOOD],
        "d2": [RuntimeError("api down"), GOOD, "garbage"],
        "c1": [GOOD, BAD, GOOD],
    })
    s = im.summarize("t", im.run_cases(cases, run_one, repeats=3))
    assert s["repeats"] == 3
    assert s["runs"] == [
        {"flagged": 1, "defects": 2, "false_flags": 0, "controls": 1, "errors": 1},
        {"flagged": 1, "defects": 2, "false_flags": 1, "controls": 1, "errors": 0},
        {"flagged": 0, "defects": 2, "false_flags": 0, "controls": 1, "errors": 1},
    ]
    assert s["majority"] == {"flagged": 1, "defects": 2, "false_flags": 0, "controls": 1,
                             "errors": 1}
    # top-level keys stay the majority numbers
    assert (s["flagged"], s["defects"], s["false_flags"], s["controls"], s["errors"]) == (1, 2, 0, 1, 1)


def test_error_is_neither_flagged_nor_passed():
    cases = [_case("c", "consistent", "control")]
    s = im.summarize("t", im.run_cases(cases, lambda *a: "garbage"))
    assert s["false_flags"] == 0 and s["errors"] == 1
    assert s["results"][0]["correct"] is False


def test_cli_repeats_and_paths_relative_to_repo_root(tmp_path, monkeypatch):
    cf = tmp_path / "cases.json"
    cf.write_text(json.dumps({"tool": "t", "cases": [_case("d", "inconsistent", "defect")]}))
    monkeypatch.setattr(im, "ROOT", tmp_path)
    monkeypatch.chdir("/")
    calls = []
    monkeypatch.setattr(im, "make_run_one",
                        lambda model, prompt=None: (lambda rid, i, m: calls.append(rid) or BAD))
    im.main(["--cases", "cases.json", "--out-dir", "out", "--repeats", "3"])
    data = json.loads((tmp_path / "out" / "im_eval_results.json").read_text())
    assert len(calls) == 3 and data["repeats"] == 3 and data["majority"]["flagged"] == 1
    md = (tmp_path / "out" / "im_eval_results.md").read_text()
    assert "run 1" in md and "majority" in md


def test_full_reason_kept_in_json_truncated_in_md(tmp_path, monkeypatch):
    long = "x" * 500
    out_text = f"<im_result><consistent>false</consistent><reason>{long}</reason></im_result>"
    cf = tmp_path / "cases.json"
    cf.write_text(json.dumps({"tool": "t", "cases": [_case("d", "inconsistent", "defect")]}))
    monkeypatch.setattr(im, "make_run_one", lambda model, prompt=None: (lambda rid, i, m: out_text))
    im.main(["--cases", str(cf), "--out-dir", str(tmp_path / "o")])
    data = json.loads((tmp_path / "o" / "im_eval_results.json").read_text())
    assert data["results"][0]["reason"] == long and data["results"][0]["runs"][0]["reason"] == long
    md = (tmp_path / "o" / "im_eval_results.md").read_text()
    assert long not in md and long[:200] + "…" in md


def test_unparsable_verdict_reason_names_the_value():
    out = "<im_result><consistent>maybe</consistent><reason>hmm</reason></im_result>"
    r = im.run_cases([_case("d", "inconsistent", "defect")], lambda *a: out)[0]
    assert r["majority"] == "error" and r["runs"][0]["reason"] == "unparsable verdict: maybe"
    r2 = im.run_cases([_case("d", "inconsistent", "defect")], lambda *a: "no tags")[0]
    assert r2["runs"][0]["reason"] == "unparsable model output"


def test_cli_prompt_is_passed_and_recorded(tmp_path, monkeypatch):
    cf = tmp_path / "cases.json"
    cf.write_text(json.dumps({"tool": "t", "cases": [_case("d", "inconsistent", "defect")]}))
    seen = []
    monkeypatch.setattr(im, "make_run_one",
                        lambda model, prompt=None: seen.append(prompt) or (lambda rid, i, m: BAD))
    p = tmp_path / "p.txt"
    p.write_text("x")
    data = im.main(["--cases", str(cf), "--out-dir", str(tmp_path / "o"), "--prompt", str(p)])
    assert seen == [p]
    assert data["prompt"] == str(p)


def test_default_prompt_is_im_check(tmp_path, monkeypatch):
    cf = tmp_path / "cases.json"
    cf.write_text(json.dumps({"tool": "t", "cases": [_case("d", "inconsistent", "defect")]}))
    seen = []
    monkeypatch.setattr(im, "make_run_one",
                        lambda model, prompt=None: seen.append(prompt) or (lambda rid, i, m: BAD))
    data = im.main(["--cases", str(cf), "--out-dir", str(tmp_path / "o")])
    assert seen == [im.PROMPT_PATH]
    assert data["prompt"] == "triguard/agent/prompts/im_check.txt"
