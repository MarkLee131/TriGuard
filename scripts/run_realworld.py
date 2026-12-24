#!/usr/bin/env python3
"""
Run TriGuard on a real-world project's SAST report (no ground truth).

Supports CodeQL SARIF (RQ5, Java), Infer report.json (RQ4, C/C++), and
Cppcheck XML version 2 (C/C++).

Unlike scripts/evaluate_benchmark.py, this does NOT require a ground-truth CSV.
It parses the SARIF, runs the TriGuard agent on every alert, and records each
verdict (TP / FP / UNKNOWN). The "manual effort" after filtering is the number
of alerts TriGuard keeps as TP (i.e. worth a human review); the alerts marked FP
are the ones the tool filters away.

With --trace-dir, per-warning agent traces are saved and each record carries
its cost (LLM calls, tool calls, tokens, USD, latency).
"""

import argparse
import json
import re
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from triguard.adapters.codeql_adapter import CodeQLAdapter
from triguard.adapters.cppcheck_adapter import CppcheckAdapter
from triguard.adapters.infer_adapter import InferAdapter
from triguard.agent.executor import TriGuardAgent, get_api_key
from triguard.agent.state import AlertContext
from triguard.config import DEFAULT_MODEL, init_config


def dedup_alerts(alerts):
    """Deduplicate by (rule_id, file_path, line) -- one alert per location."""
    seen = set()
    out = []
    for a in alerts:
        key = (a.rule_id, a.file_path, a.line_number)
        if key in seen:
            continue
        seen.add(key)
        out.append(a)
    return out


# Config-level hygiene for Infer: removable with Infer options
# alone (skip-analysis-in-path / --disable-issue-type), so these warnings never
# reach TriGuard. The default vendored paths are those of liblouis and exiv2.
INFER_THIRD_PARTY_PATHS = ("gnulib/", "xmpsdk/")
INFER_CODE_QUALITY_TYPES = frozenset({
    "DEAD_STORE",
    "PULSE_UNNECESSARY_COPY",
    "PULSE_UNNECESSARY_COPY_INTERMEDIATE",
    "PULSE_UNNECESSARY_COPY_ASSIGNMENT",
    "PULSE_CONST_REFABLE",
    "PULSE_UNNECESSARY_COPY_MOVABLE",
    "PULSE_UNNECESSARY_COPY_OPTIONAL",
})


# Config-level hygiene for Cppcheck: keep the error/warning severities (the
# bug-finding checkers) and drop the configuration/diagnostic ids that report on
# the analysis itself rather than on the code.
CPPCHECK_KEEP_SEVERITIES = {"error", "warning"}
CPPCHECK_DROP_IDS = {
    "missingInclude",
    "missingIncludeSystem",
    "syntaxError",
    "internalError",
    "unmatchedSuppression",
    "checkersReport",
    "toomanyconfigs",
    "noValidConfiguration",
    "preprocessorErrorDirective",
    "internalAstError",
    "unknownMacro",
}


# Code that is not shipped: tests, examples, fuzzers, benchmarks, demos, docs. Matched on a whole
# path segment (src/test/x.c), never a substring (latest.c, docstring.c).
NON_SHIPPED_SEGMENT_RE = re.compile(
    r"^(test|tests|testing|unittests?|examples?|samples?|fuzz\w*|bench\w*|benchmarks?|demos?|docs?)$",
    re.IGNORECASE)


# Test-named source files outside a test directory (test.c, testSystemTools.cxx, test_foo.c).
NON_SHIPPED_FILE_RE = re.compile(r"^test[_-]?\w*\.(c|cc|cpp|cxx|h|hpp)$", re.IGNORECASE)


def project_relative(file_path, src_root=None):
    """file_path without the src_root prefix when it is absolute and under src_root."""
    if src_root and file_path.startswith(str(src_root).rstrip("/") + "/"):
        return file_path[len(str(src_root).rstrip("/")) + 1:]
    return file_path


def _in_non_shipped(alert, src_root=None):
    rel = project_relative(alert.file_path, src_root)
    parts = re.split(r"[\\/]", rel)
    return (any(NON_SHIPPED_SEGMENT_RE.match(seg) for seg in parts)
            or bool(NON_SHIPPED_FILE_RE.match(parts[-1])))


def is_out_of_memory_only(rule_id):
    """Cppcheck builds these ids as base id + suffix; they are reachable only when allocation fails."""
    return rule_id.endswith(("OutOfMemory", "OutOfResources"))


def _in_vendored(alert, vendored_paths):
    return any(p in alert.file_path for p in vendored_paths)


def infer_hygiene(alerts, vendored_paths, src_root=None):
    """Drop vendored-code (substring match), non-shipped-code (segment match) and code-quality Infer warnings."""
    return [a for a in alerts
            if not _in_vendored(a, vendored_paths) and not _in_non_shipped(a, src_root)
            and a.rule_id not in INFER_CODE_QUALITY_TYPES]


# Class-design and cast-style checks (mostly lib/checkclass.cpp) that report code quality, not memory safety;
# the memory-safety checks from that file (thisUseAfterFree, mallocOnClass*, memsetClass*, selfInitialization,
# pureVirtualCall, virtualCallInConstructor, copyCtorPointerCopying, thisSubtraction) stay.
CPPCHECK_CODE_QUALITY_IDS = frozenset({
    "copyCtorAndEqOperator",
    "copyCtorNoAllocation",
    "duplInheritedMember",
    "functionConst",
    "functionStatic",
    "initializerList",
    "missingMemberCopy",
    "missingOverride",
    "noConstructor",
    "noCopyConstructor",
    "noDestructor",
    "noExplicitConstructor",
    "noOperatorEq",
    "operatorEqMissingReturnStatement",
    "operatorEqRetRefThis",
    "operatorEqShouldBeLeftUnimplemented",
    "operatorEqToSelf",
    "operatorEqVarError",
    "returnByReference",
    "unusedPrivateFunction",
    "useInitializationList",
    "uselessOverride",
    "virtualDestructor",
    "unsafeClassRefMember",
    "uninitMemberVar",
    "uninitMemberVarPrivate",
    "uninitDerivedMemberVar",
    "uninitDerivedMemberVarPrivate",
    "dangerousTypeCast",
})


# Rules whose own documentation (cppcheck --errorlist) describes redundant or ineffective
# code rather than a runtime failure.
CPPCHECK_REDUNDANT_CODE_IDS = frozenset({
    "identicalConditionAfterEarlyExit",
    "identicalInnerCondition",
    "oppositeInnerCondition",
    "constStatement",
    "uselessAssignmentPtrArg",
    "invalidScanfFormatWidth_smaller",
})
_FORMAT_ARG_RULE_RE = re.compile(r"^invalid(Printf|Scanf)ArgType_")
_FORMAT_TYPES_RE = re.compile(r"requires '([^']+)' but the argument type is '([^']+)'")


def is_signedness_only(rule_id, message):
    """A printf/scanf argument that differs from its conversion only in signedness, at the
    same width (e.g. %u with int): C allows it when the value fits both types."""
    if not _FORMAT_ARG_RULE_RE.match(rule_id):
        return False
    m = _FORMAT_TYPES_RE.search(message or "")
    if not m:
        return False
    want, got = m.groups()
    base = [re.sub(r"\b(un)?signed\s+", "", t).strip() for t in (want, got)]
    return want != got and base[0] == base[1]


def cppcheck_hygiene(alerts, vendored_paths, src_root=None):
    """Keep error/warning Cppcheck findings outside vendored paths, minus diagnostic ids."""
    return [a for a in alerts
            if a.metadata.get("cppcheck_severity") in CPPCHECK_KEEP_SEVERITIES
            and a.rule_id not in CPPCHECK_DROP_IDS | CPPCHECK_CODE_QUALITY_IDS | CPPCHECK_REDUNDANT_CODE_IDS
            and not is_out_of_memory_only(a.rule_id)
            and not is_signedness_only(a.rule_id, a.message)
            and not _in_vendored(a, vendored_paths) and not _in_non_shipped(a, src_root)]


def apply_hygiene(tool, alerts, vendored_paths, src_root=None):
    """The per-tool hygiene followed by de-duplication, as a run applies it."""
    hygiene = infer_hygiene if tool == "infer" else cppcheck_hygiene
    return dedup_alerts(hygiene(alerts, vendored_paths, src_root))


CPP_TOOLS = {"infer", "cppcheck"}
CPP_LANGUAGES = {"cpp", "c"}


def tool_language_error(tool, language):
    """Error message when a C/C++ tool is run with a non-C/C++ --language, else None."""
    if tool in CPP_TOOLS and (language or "").lower() not in CPP_LANGUAGES:
        return (f"--tool {tool} analyses C/C++: pass --language cpp or --language c "
                f"(got --language {language})")
    return None


def agent_message(alert):
    """Alert message shown to the agent; marks Cppcheck's inconclusive warnings."""
    if alert.metadata.get("inconclusive"):
        return f"{alert.message} (Cppcheck: inconclusive)"
    return alert.message


def default_vendored_paths(tool):
    """Vendored-path list used when --vendored-path is not given."""
    return INFER_THIRD_PARTY_PATHS if tool == "infer" else ()


def load_hygiene_entry(path, project):
    """Entry for `project` in a cpp_projects.json file; KeyError if absent."""
    return json.loads(Path(path).read_text())[project]


def _pct(values, q):
    v = sorted(values)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))] if v else None


def cost_summary(records):
    """Median / P95 / max / mean / total of the per-warning cost fields."""
    out = {}
    for key in ("duration_sec", "llm_calls", "tool_calls", "tokens", "cost_usd"):
        vals = [r[key] for r in records if r and r.get(key) is not None]
        if not vals:
            continue
        out[key] = {
            "n": len(vals),
            "median": _pct(vals, 0.5),
            "p95": _pct(vals, 0.95),
            "max": max(vals),
            "mean": round(sum(vals) / len(vals), 4),
            "total": round(sum(vals), 4),
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sarif", required=True,
                    help="SAST report: CodeQL SARIF, Infer report.json with --tool infer, "
                         "or Cppcheck XML (version 2) with --tool cppcheck")
    ap.add_argument("--tool", choices=["codeql", "infer", "cppcheck"], default="codeql")
    ap.add_argument("--no-hygiene", action="store_true",
                    help="Infer/Cppcheck: skip report hygiene and keep every warning")
    ap.add_argument("--vendored-path", action="append", default=None, metavar="P",
                    help="drop warnings whose path contains P (repeatable; Infer/Cppcheck "
                         "hygiene). Default: gnulib/ and xmpsdk/ for infer, none otherwise")
    ap.add_argument("--hygiene-json", default=None, metavar="PATH",
                    help="read vendored paths for --name from this file (an explicit --vendored-path wins)")
    ap.add_argument("--prompt-variant", default=None, metavar="NAME",
                    help="tool-specific prompt set ({name}_NAME.txt). "
                         "Default: cppcheck with --tool cppcheck, none otherwise")
    ap.add_argument("--trace-dir", default=None,
                    help="save per-warning traces here and record cost per warning")
    ap.add_argument("--temperature", type=float, default=None,
                    help="sampling temperature (default: not sent, provider default)")
    ap.add_argument("--max-tokens", type=int, default=None,
                    help="output-token cap (default: not sent, provider default)")
    ap.add_argument("--full-trace", action="store_true",
                    help="with --trace-dir: keep prompts, responses and tool outputs untruncated")
    ap.add_argument("--project-root", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--provider", default="openai")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--max-iterations", type=int, default=31,
                    help="per-phase step limit; 31 allows 50 tool calls (default)")
    ap.add_argument("--sample", type=int, default=None)
    ap.add_argument("--rule-substr", default=None)
    ap.add_argument("--alert-ids", default=None, metavar="ID,ID",
                    help="analyze only these alert ids (<name>_<idx>, idx counted after "
                         "hygiene and dedup, as in a full run's records)")
    ap.add_argument("--rules-kb", default=None)
    ap.add_argument("--language", default="java")
    ap.add_argument("--no-dedup", action="store_true")
    args = ap.parse_args()
    lang_error = tool_language_error(args.tool, args.language)
    if lang_error:
        ap.error(lang_error)
    if args.tool == "infer" and not args.rules_kb:
        args.rules_kb = str(REPO_ROOT / "tools-data" / "infer" / "infer-rules.json")
    if args.tool == "cppcheck" and not args.rules_kb:
        args.rules_kb = str(REPO_ROOT / "tools-data" / "cppcheck" / "cppcheck-rules.json")
    if args.vendored_path is None and args.hygiene_json:
        try:
            args.vendored_path = load_hygiene_entry(args.hygiene_json, args.name)["vendored_paths"]
        except (KeyError, OSError, ValueError) as e:
            ap.error(f"--hygiene-json: no usable entry for --name {args.name}: {e}")
    vendored_paths = (tuple(args.vendored_path) if args.vendored_path is not None
                      else default_vendored_paths(args.tool))
    if args.prompt_variant is None and args.tool == "cppcheck":
        args.prompt_variant = "cppcheck"

    project_root = str(Path(args.project_root).resolve())
    out_path = Path(args.out)
    if out_path.exists():
        sys.exit(f"refusing to overwrite existing {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Configure TriGuard globally (project root + optional rules KB) before
    # spawning workers so all agents share a consistent tool context.
    init_config(project_root=project_root, codeql_rules_path=args.rules_kb)

    adapter = {"infer": InferAdapter, "cppcheck": CppcheckAdapter}.get(args.tool, CodeQLAdapter)()
    alerts = adapter.parse(args.sarif)
    raw_count = len(alerts)
    if not args.no_hygiene:
        if args.tool == "infer":
            alerts = infer_hygiene(alerts, vendored_paths, project_root)
        elif args.tool == "cppcheck":
            alerts = cppcheck_hygiene(alerts, vendored_paths, project_root)
    hygiene_count = len(alerts)
    if not args.no_dedup:
        alerts = dedup_alerts(alerts)
    dedup_count = len(alerts)

    indexed = list(enumerate(alerts))
    if args.alert_ids:
        wanted = set(args.alert_ids.split(","))
        indexed = [(i, a) for i, a in indexed if f"{args.name}_{i}" in wanted]
        missing = wanted - {f"{args.name}_{i}" for i, _ in indexed}
        if missing:
            ap.error(f"--alert-ids not found after hygiene/dedup: {sorted(missing)}")
    if args.rule_substr:
        indexed = [(i, a) for i, a in indexed if args.rule_substr in a.rule_id]
    if args.sample is not None:
        indexed = indexed[: args.sample]

    n = len(indexed)
    print(f"[{args.name}] raw={raw_count}  after-hygiene={hygiene_count}  "
          f"deduped={dedup_count}  to-analyze={n}")
    print(f"[{args.name}] project_root={project_root}")
    print(f"[{args.name}] provider={args.provider} model={args.model} workers={args.workers}")
    print(f"[{args.name}] language={args.language} prompt_variant={args.prompt_variant} "
          f"vendored_paths={list(vendored_paths)} rules_kb={args.rules_kb}")

    rules_kb = args.rules_kb  # captured for closure

    import inspect
    _agent_params = inspect.signature(TriGuardAgent.__init__).parameters
    _supports_language = "language" in _agent_params
    _supports_full_trace = "full_trace" in _agent_params
    _supports_prompt_variant = "prompt_variant" in _agent_params

    def make_agent():
        kwargs = dict(
            llm_provider=args.provider,
            model=args.model,
            project_root=project_root,
            codeql_rules_path=rules_kb,
            verbose=False,
            enable_logging=bool(args.trace_dir),
        )
        if _supports_language:
            kwargs["language"] = args.language
        if _supports_full_trace:
            kwargs["full_trace"] = args.full_trace
        if _supports_prompt_variant:
            kwargs["prompt_variant"] = args.prompt_variant
        if args.temperature is not None:
            kwargs["temperature"] = args.temperature
        if args.max_tokens is not None:
            kwargs["max_tokens"] = args.max_tokens
        return TriGuardAgent(**kwargs)

    progress_lock = threading.Lock()
    done = [0]
    api_key_ok = n == 0 or get_api_key(args.provider) is not None
    if not api_key_ok:
        print(f"WARNING: no API key found for provider '{args.provider}'", file=sys.stderr)

    def analyze_one(idx, alert):
        agent = make_agent()
        # Index-based id: CodeQL SARIF ids can collide ("unknown_0"), and the
        # id names the trace file.
        ctx = AlertContext(
            alert_id=f"{args.name}_{idx}",
            rule_id=alert.rule_id,
            file_path=alert.file_path,
            line_number=alert.line_number,
            message=agent_message(alert),
            severity=getattr(alert, "severity", "warning"),
        )
        rec = {
            "idx": idx,
            "alert_id": ctx.alert_id,
            "rule_id": ctx.rule_id,
            "file_path": ctx.file_path,
            "line": ctx.line_number,
            "message": ctx.message,
            "inconclusive": bool(alert.metadata.get("inconclusive")),
        }
        try:
            res = agent.analyze(ctx, max_iterations=args.max_iterations,
                                output_dir=args.trace_dir)
            rec["verdict"] = res.get("verdict", "UNKNOWN")
            rec["failure_type"] = res.get("failure_type")
            rec["failure_reason"] = res.get("failure_reason", "")
            rec["explanation"] = res.get("explanation", "")
            rec["tool_calls"] = res.get("tool_call_count", 0)
            if args.trace_dir:
                ts = res.get("trace_summary") or {}
                rec["llm_calls"] = ts.get("llm_calls")
                rec["tokens"] = ts.get("total_tokens")
                rec["cached_tokens"] = ts.get("cached_tokens")
                rec["cost_usd"] = ts.get("cost_usd")
                rec["duration_sec"] = ts.get("duration_seconds")
        except Exception as e:  # noqa: BLE001
            rec["verdict"] = "UNKNOWN"
            rec["explanation"] = f"Error: {e}"
        with progress_lock:
            done[0] += 1
            print(f"[{args.name}] [{done[0]}/{n}] {ctx.rule_id} "
                  f"{Path(ctx.file_path).name}:{ctx.line_number} -> {rec['verdict']}")
        return rec

    t0 = time.time()
    records: list = [None] * n
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(analyze_one, i, a): (pos, i, a) for pos, (i, a) in enumerate(indexed)}
        for f in as_completed(futs):
            pos, i, a = futs[f]
            try:
                records[pos] = f.result()
            except Exception as e:  # noqa: BLE001
                records[pos] = {"idx": i, "rule_id": a.rule_id, "file_path": a.file_path,
                              "line": a.line_number, "message": agent_message(a),
                              "inconclusive": bool(a.metadata.get("inconclusive")),
                              "verdict": "UNKNOWN", "explanation": f"worker error: {e}"}
    elapsed = time.time() - t0

    verdicts: dict = dict(Counter(r["verdict"] for r in records if r))
    summary = {
        "project": args.name,
        "tool": args.tool,
        "raw_sarif_results": raw_count,
        "after_hygiene": hygiene_count,
        "deduped_alerts": dedup_count,
        "analyzed": n,
        "verdicts": verdicts,
        "tp_kept_for_review": verdicts.get("TP", 0),
        "fp_filtered": verdicts.get("FP", 0),
        "unknown": verdicts.get("UNKNOWN", 0),
        "elapsed_sec": round(elapsed, 1),
        "provider": args.provider,
        "model": args.model,
        "temperature": args.temperature,
        "max_tokens": args.max_tokens,
        "workers": args.workers,
        "max_iterations": args.max_iterations,
        "language": args.language,
        "prompt_variant": args.prompt_variant,
        "rules_kb": args.rules_kb,
        "vendored_paths": list(vendored_paths),
    }
    if args.trace_dir:
        summary["cost"] = cost_summary(records)
    out = {"summary": summary, "records": records}
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False))
    print(f"\n[{args.name}] DONE in {elapsed:.0f}s -> {out_path}")
    print(f"[{args.name}] verdicts: {dict(verdicts)}")
    print(f"[{args.name}] raw={raw_count} deduped={dedup_count} "
          f"kept(TP)={summary['tp_kept_for_review']} filtered(FP)={summary['fp_filtered']} "
          f"unknown={summary['unknown']}")


if __name__ == "__main__":
    main()
