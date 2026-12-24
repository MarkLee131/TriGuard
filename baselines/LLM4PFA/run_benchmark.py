#!/usr/bin/env python3
"""
LLM4PFA (re-implementation from arXiv:2506.10322) on OWASP Benchmark CodeQL warnings.

detect_result True = a feasible source-to-sink path remains (warning kept),
False = some function in the trace is INFEASIBLE (Z3 UNSAT, filtered as false positive).
The alert set is the same 1,946 warnings as the other baselines (CWE matching + dedup).

Usage:
    python run_benchmark.py --limit 20 --workers 8
    python run_benchmark.py --workers 8
"""

import argparse
import json
import logging
import os
import random
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "BugLens"))
sys.path.insert(0, str(HERE))
from buglens.adapter import load_ground_truth, load_sarif  # noqa: E402  (same alert set)
from buglens.java_code import JavaProject  # noqa: E402
from llm4pfa.llm import LLMClient  # noqa: E402
from llm4pfa.pipeline import LLM4PFA  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


def load_done(path: Path) -> dict:
    done = {}
    if path.exists():
        with open(path) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not r.get("error"):
                    done[r["test_name"]] = r
    return done


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def summarize(model: str, details: List[dict]) -> dict:
    def conf(ds):
        c = dict(total=len(ds), true_positives=0, false_positives=0, false_negatives=0, true_negatives=0)
        for d in ds:
            gt_fp, pred_fp = d["ground_truth"] == "FP", d["prediction"] == "FP"
            c[("true_positives" if pred_fp else "false_negatives") if gt_fp else
              ("false_positives" if pred_fp else "true_negatives")] += 1
        return c
    c = conf(details)
    p, r, f1 = prf(c["true_positives"], c["false_positives"], c["false_negatives"])
    vp, vr, vf1 = prf(c["true_negatives"], c["false_negatives"], c["false_positives"])
    by_cat = defaultdict(list)
    for d in details:
        by_cat[d["category"]].append(d)
    n = len(details) or 1
    exprs = [e for d in details for f in d["functions"] for e in f["expressions"]]
    return {
        "method": "LLM4PFA", "model": model, "timestamp": datetime.now().isoformat(),
        "metrics": {**c, "precision": p, "recall": r, "f1": f1},
        "vuln_detection_metrics": {"tp_real_kept": c["true_negatives"], "fp_kept": c["false_negatives"],
                                   "fn_real_filtered": c["false_positives"],
                                   "precision": vp, "recall": vr, "f1": vf1},
        "analysis_stats": {
            "warnings_without_conditions": sum(1 for d in details
                                               if not any(f["expressions"] for f in d["functions"])),
            "expressions": len(exprs),
            "expr_sat": sum(1 for e in exprs if e["sat"] is True),
            "expr_unsat": sum(1 for e in exprs if e["sat"] is False),
            "expr_solve_failed": sum(1 for e in exprs if e["sat"] is None),
            "fix_rounds": sum(e["fix_rounds"] for e in exprs),
        },
        "token_stats": {"total_prompt_tokens": sum(d["prompt_tokens"] for d in details),
                        "total_completion_tokens": sum(d["completion_tokens"] for d in details),
                        "total_tokens": sum(d["tokens"] for d in details),
                        "avg_tokens_per_warning": round(sum(d["tokens"] for d in details) / n, 2),
                        "avg_llm_calls_per_warning": round(sum(d["llm_calls"] for d in details) / n, 2)},
        "avg_seconds_per_warning": round(sum(d["seconds"] for d in details) / n, 2),
        "by_category": {k: {**(cc := conf(v)), **dict(zip(("precision", "recall", "f1"),
                        prf(cc["true_positives"], cc["false_positives"], cc["false_negatives"])))}
                        for k, v in sorted(by_cat.items())},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sarif", default="../../evaluation/BenchmarkJava/results/Benchmark_1.2-codeql_java-security-extended.sarif")
    ap.add_argument("--gt", default="../../evaluation/BenchmarkJava/expectedresults-1.2.csv")
    ap.add_argument("--proj", default="../../evaluation/BenchmarkJava")
    ap.add_argument("--model", default="gpt-5.4-mini")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--output", default="./results/gpt-5.4-mini")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    gt = load_ground_truth(str(HERE / args.gt))
    alerts = load_sarif(str(HERE / args.sarif), gt)
    if args.limit and args.limit < len(alerts):
        random.seed(42)
        alerts = random.sample(alerts, args.limit)
    llm = LLMClient(model=args.model)
    proj = JavaProject(str((HERE / args.proj).resolve()))
    pfa = LLM4PFA(llm, proj)

    out = Path(args.output) if Path(args.output).is_absolute() else HERE / args.output
    out.mkdir(parents=True, exist_ok=True)
    jsonl = out / "results.jsonl"
    done = load_done(jsonl)
    todo = [a for a in alerts if a.test_name not in done]
    logger.info(f"{len(todo)} to analyze ({len(done)} already done)")
    details = [done[a.test_name] for a in alerts if a.test_name in done]
    lock = threading.Lock()

    def work(a):
        t0 = time.time()
        base = {"test_name": a.test_name, "category": a.category, "rule_id": a.rule_id,
                "has_dataflow": a.has_dataflow,
                "ground_truth": "TP" if gt[a.test_name].is_vulnerable else "FP"}
        try:
            res = pfa.analyze(a)
        except Exception as e:
            logger.warning(f"{a.test_name} failed: {e}")
            return {**base, "error": str(e), "seconds": round(time.time() - t0, 2)}
        return {**base, **res, "prediction": "FP" if res["detect_result"] is False else "TP", "error": None,
                "tokens": res["prompt_tokens"] + res["completion_tokens"],
                "seconds": round(time.time() - t0, 2)}

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(work, a): a.test_name for a in todo}
        for fut in as_completed(futs):
            d = fut.result()
            with lock:
                with open(jsonl, "a") as f:
                    f.write(json.dumps(d) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                if not d["error"]:
                    details.append(d)
                if len(details) % 50 == 0:
                    logger.info(f"{len(details)}/{len(alerts)}")

    s = summarize(llm.model, details)
    (out / "summary.json").write_text(json.dumps(s, indent=2))
    v, st = s["vuln_detection_metrics"], s["analysis_stats"]
    print(f"n={s['metrics']['total']} errors={len(alerts) - len(details)} | vuln-framing "
          f"P={v['precision'] * 100:.2f}% R={v['recall'] * 100:.2f}% F1={v['f1'] * 100:.2f}% | "
          f"FP-filter P={s['metrics']['precision'] * 100:.2f}% R={s['metrics']['recall'] * 100:.2f}% | "
          f"exprs={st['expressions']} unsat={st['expr_unsat']} failed={st['expr_solve_failed']} | "
          f"avg tok={s['token_stats']['avg_tokens_per_warning']}")


if __name__ == "__main__":
    main()
