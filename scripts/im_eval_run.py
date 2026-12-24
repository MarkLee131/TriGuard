"""Rule-level I-M check over a JSON case file.

Each case carries a rule's stated intent and its detection mechanism. The I-M
prompt (triguard/agent/prompts/im_check.txt) is run without tools and the
verdict is scored against the case's expected label.

Case file: {"tool": str, "cases": [{"rule_id", "expected": "inconsistent" |
"consistent", "kind": "defect" | "control", "intent", "mechanism", "provenance":
{"commit", "parent", "doc_path", "impl_path", "fix_url"}}]}

Each case is run --repeats N times (default 1). A result keeps every run's
verdict and a `majority` verdict: the verdict ("true", "false" or "error") returned
by more than half of all N runs, else "error". Error runs (an exception, or no
parsable verdict) count in the denominator, so a tie or an error majority is
reported as "error"; an error is neither a flag nor a pass. The summary's top-level
flagged/false_flags/errors are the majority numbers; `runs` holds the same totals
per run. Reasons are kept whole in im_eval_results.json and cut to MD_REASON_CHARS
in the Markdown table.

Parsing: the verdict is read inside the last <im_result>...</im_result> block of
the model text. Only when the text has no such block are bare <consistent>/<reason>
tags read anywhere in it.

Relative --cases and --out-dir paths resolve against the repository root, not the
cwd.

--prompt selects another I-M prompt template with the same slots.

Usage: python scripts/im_eval_run.py --cases PATH --out-dir DIR [--model MODEL]
       [--repeats N] [--prompt PATH]
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parents[1]
PROMPT_PATH = ROOT / "triguard" / "agent" / "prompts" / "im_check.txt"


def _grab(tag: str, text: str) -> Optional[str]:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.S)
    return m.group(1).strip() if m else None


def parse_im_result(text: str) -> Optional[dict]:
    """Extract the verdict from raw model text; None if absent. Reads the last
    <im_result> block when there is one, else bare tags anywhere (see module doc)."""
    blocks = re.findall(r"<im_result>(.*?)</im_result>", text, re.S)
    if blocks:
        text = blocks[-1]
    consistent = _grab("consistent", text)
    if consistent is None:
        return None
    return {
        "consistent": consistent.lower(),
        "approximation_type": _grab("approximation_type", text) or "?",
        "reason": _grab("reason", text) or "",
    }


def _one_verdict(c: dict, run_one: Callable[[str, str, str], str]) -> dict:
    try:
        parsed = parse_im_result(run_one(c["rule_id"], c["intent"], c["mechanism"]))
    except Exception as e:  # network/API failure counts as an unscored run
        return {"consistent": "error", "approximation_type": "?", "reason": f"exception: {e}"}
    if parsed is None:
        return {"consistent": "error", "approximation_type": "?",
                "reason": "unparsable model output"}
    if parsed["consistent"] not in ("true", "false"):
        return {"consistent": "error", "approximation_type": "?",
                "reason": f"unparsable verdict: {parsed['consistent']}"}
    return parsed


def majority_of(verdicts: list) -> str:
    """The verdict held by more than half of the runs, else "error"."""
    v, n = Counter(verdicts).most_common(1)[0]
    return v if n * 2 > len(verdicts) else "error"


def run_cases(cases: list, run_one: Callable[[str, str, str], str], repeats: int = 1) -> list:
    results = []
    for c in cases:
        runs = [_one_verdict(c, run_one) for _ in range(repeats)]
        maj = majority_of([r["consistent"] for r in runs])
        rep = next((r for r in runs if r["consistent"] == maj), runs[0])
        want = "false" if c["expected"] == "inconsistent" else "true"
        results.append({
            "rule_id": c["rule_id"],
            "kind": c["kind"],
            "expected": c["expected"],
            "commit": (c.get("provenance") or {}).get("commit", ""),
            "consistent": maj,
            "approximation_type": rep["approximation_type"] if maj != "error" else "?",
            "reason": rep["reason"],
            "correct": maj == want,
            "majority": maj,
            "runs": runs,
        })
    return results


def make_run_one(model: str, prompt: Optional[Path] = None) -> Callable[[str, str, str], str]:
    sys.path.insert(0, str(ROOT))
    from triguard.config import init_config
    init_config(project_root=str(ROOT))
    from triguard.agent.executor import TriGuardAgent
    template = (prompt or PROMPT_PATH).read_text()
    agent = TriGuardAgent(llm_provider="openai", model=model, project_root=str(ROOT),
                          verbose=False, enable_logging=False)

    def run_one(rule_id: str, intent: str, mechanism: str) -> str:
        prompt = template.format(rule_id=rule_id, file_path="(rule-level)", line_number=0,
                                 message="", intent=intent, mechanism=mechanism)
        return agent._run_phase(prompt, use_tools=False)

    return run_one


def _totals(results: list, verdict_of: Callable[[dict], str]) -> dict:
    defects = [r for r in results if r["kind"] == "defect"]
    controls = [r for r in results if r["kind"] == "control"]
    return {
        "flagged": sum(verdict_of(r) == "false" for r in defects),
        "defects": len(defects),
        "false_flags": sum(verdict_of(r) == "false" for r in controls),
        "controls": len(controls),
        "errors": sum(verdict_of(r) == "error" for r in results),
    }


def summarize(tool: str, results: list) -> dict:
    repeats = len(results[0]["runs"]) if results else 0
    maj = _totals(results, lambda r: r["majority"])
    return {
        "tool": tool,
        **maj,
        "repeats": repeats,
        "runs": [_totals(results, lambda r, i=i: r["runs"][i]["consistent"]) for i in range(repeats)],
        "majority": maj,
        "results": results,
    }


MD_REASON_CHARS = 200


def _md_reason(text: str) -> str:
    """The reason for the Markdown table: one line, pipes escaped, at most
    MD_REASON_CHARS characters (the JSON keeps it whole)."""
    one = " ".join(text.split()).replace("|", "\\|")
    return one if len(one) <= MD_REASON_CHARS else one[:MD_REASON_CHARS] + "…"


_GOT = {"false": "inconsistent", "true": "consistent"}


def render_md(summary: dict) -> str:
    n = summary["repeats"]
    runs_h = " | ".join(f"run {i + 1}" for i in range(n))
    lines = [
        f"# I-M rule-level check: {summary['tool']}",
        "",
        f"| rule | kind | expected | {runs_h} | majority | correct | reason |",
        "|---|---|---|" + "---|" * n + "---|---|---|",
    ]
    for r in summary["results"]:
        runs = " | ".join(_GOT.get(x["consistent"], x["consistent"]) for x in r["runs"])
        lines.append(f"| {r['rule_id']} | {r['kind']} | {r['expected']} | {runs} | "
                     f"{_GOT.get(r['majority'], r['majority'])} | {'yes' if r['correct'] else 'no'} | "
                     f"{_md_reason(r['reason'])} |")
    lines.append("")
    for i, t in enumerate(summary["runs"]):
        lines.append(f"- run {i + 1}: flagged/defects = {t['flagged']}/{t['defects']}; "
                     f"false_flags/controls = {t['false_flags']}/{t['controls']}; errors = {t['errors']}")
    m = summary["majority"]
    lines += ["", f"majority: flagged/defects = {m['flagged']}/{m['defects']}; "
                  f"false_flags/controls = {m['false_flags']}/{m['controls']}; errors = {m['errors']}", ""]
    return "\n".join(lines)


def _from_root(p: str) -> Path:
    path = Path(p)
    return path if path.is_absolute() else ROOT / path


def main(argv=None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--model", default="gpt-5.4-mini")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--prompt", help="I-M prompt template (default: triguard/agent/prompts/"
                                     "im_check.txt, the prompt TriGuard runs)")
    args = ap.parse_args(argv)
    if args.repeats < 1:
        ap.error("--repeats must be >= 1")
    spec = json.loads(_from_root(args.cases).read_text())
    prompt = _from_root(args.prompt) if args.prompt else PROMPT_PATH
    results = run_cases(spec["cases"], make_run_one(args.model, prompt), repeats=args.repeats)
    summary = summarize(spec["tool"], results)
    summary["model"] = args.model
    summary["prompt"] = (str(prompt.relative_to(ROOT)) if prompt.is_relative_to(ROOT)
                         else str(prompt))
    out = _from_root(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "im_eval_results.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
    (out / "im_eval_results.md").write_text(render_md(summary))
    print(render_md(summary))
    return summary


if __name__ == "__main__":
    main()
