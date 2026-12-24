#!/usr/bin/env python3
"""
Per-warning cost of TriGuard runs, computed from agent trace files.

Each positional argument is LABEL=TRACE_DIR (a directory of *_trace.json);
several arguments may share a label and are pooled under it. Reports, per
label: warnings, per-warning latency, LLM time, tool time, LLM calls, tool
calls, tokens and USD cost (median / P95 / max / mean), plus totals.

Latency is split because tool time is local CPU work: under many parallel
workers in one Python process, tools such as search_codebase contend for the
GIL and inflate wall-clock latency without adding any LLM cost.

Usage:
  python scripts/analyze_cost.py \\
      "C/C++=results/RQ4_generalizability/infer/liblouis/traces" \\
      "C/C++=results/RQ4_generalizability/infer/exiv2/traces" \\
      "OWASP=results/RQ1_effectiveness/owasp_full/traces" --json out.json
"""

import argparse
import json
from collections import OrderedDict
from pathlib import Path

FIELDS = OrderedDict([
    ("latency_s", "Latency (s)"),
    ("llm_time_s", "LLM time (s)"),
    ("tool_time_s", "Tool time (s)"),
    ("llm_calls", "LLM calls"),
    ("tool_calls", "Tool calls"),
    ("tokens", "Tokens"),
    ("cost_usd", "Cost (USD)"),
])


def load_warning(path):
    """One trace file -> the per-warning cost fields."""
    t = json.loads(path.read_text(encoding="utf-8"))
    m = t["metrics"]
    llm_ms = tool_ms = 0.0
    for s in t.get("steps") or []:
        ms = float(s.get("duration_ms") or 0)
        if s.get("type") == "llm_call":
            llm_ms += ms
        elif s.get("type") == "tool_call":
            tool_ms += ms
    return {
        "latency_s": t["metadata"].get("duration_seconds"),
        "llm_time_s": llm_ms / 1000,
        "tool_time_s": tool_ms / 1000,
        "llm_calls": m["llm_calls"],
        "tool_calls": m["tool_calls"],
        "tokens": m["tokens"]["total"],
        "cost_usd": m["cost"]["total_cost_usd"],
    }


def pct(values, q):
    v = sorted(values)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))]


def stats(values):
    return {
        "median": pct(values, 0.5),
        "p95": pct(values, 0.95),
        "max": max(values),
        "mean": sum(values) / len(values),
        "total": sum(values),
    }


def summarize(warnings):
    out: dict = {"warnings": len(warnings)}
    for key in FIELDS:
        vals = [w[key] for w in warnings if w[key] is not None]
        if vals:
            out[key] = stats(vals)
    return out


def fmt(key, x):
    if key == "cost_usd":
        return f"${x:.4f}"
    if key == "tokens":
        return f"{x / 1000:.1f}K"
    if key.endswith("_s"):
        return f"{x:.0f}"
    return f"{x:.1f}" if x != int(x) else f"{int(x)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sets", nargs="+", help="LABEL=TRACE_DIR")
    ap.add_argument("--json", default=None, help="also write the summary as JSON")
    args = ap.parse_args()

    groups = OrderedDict()
    for spec in args.sets:
        label, _, d = spec.partition("=")
        files = sorted(Path(d).glob("*_trace.json"))
        if not files:
            raise SystemExit(f"no *_trace.json in {d}")
        groups.setdefault(label, []).extend(load_warning(f) for f in files)

    result = OrderedDict((label, summarize(ws)) for label, ws in groups.items())

    for label, s in result.items():
        print(f"\n## {label}  (n={s['warnings']})")
        print("| Metric | Median | P95 | Max | Mean | Total |")
        print("|---|---|---|---|---|---|")
        for key, name in FIELDS.items():
            if key not in s:
                continue
            st = s[key]
            total = fmt(key, st["total"]) if key in ("cost_usd", "tokens") else "-"
            if key == "latency_s":
                total = f"{st['total'] / 3600:.1f} h (serial)"
            print(f"| {name} | {fmt(key, st['median'])} | {fmt(key, st['p95'])} | "
                  f"{fmt(key, st['max'])} | {fmt(key, st['mean'])} | {total} |")

    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
