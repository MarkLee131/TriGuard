#!/usr/bin/env python3
"""
BugLens Benchmark Evaluation Script

Runs the BugLens pipeline (infer_variable_name -> SecIA -> ConA) on the OWASP
Benchmark Java CodeQL warnings, same alert set as the LLM4SA/LLift baselines.

Usage:
    python run_benchmark.py --limit 10 --verbose     # smoke test
    python run_benchmark.py --model <model>          # full evaluation
"""

import argparse
import csv
import json
import logging
import os
import random
import sys
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).parent))

from buglens.adapter import build_bug_group, load_ground_truth, load_sarif
from buglens.java_code import JavaProject
from buglens.llm import LLMClient
from buglens.pipeline import analyze

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

METHOD = "BugLens"


def load_checkpoint(output_dir: Path) -> Dict[str, dict]:
    """Finished warnings from results.jsonl (or detailed_results.json).

    Records whose LLM calls failed are dropped so a resumed run retries them.
    """
    done: Dict[str, dict] = {}
    legacy = output_dir / "detailed_results.json"
    if legacy.exists():
        try:
            for r in json.loads(legacy.read_text()).get("results", []):
                done[r["test_name"]] = r
        except Exception as e:
            logger.warning(f"Failed to load {legacy}: {e}")
    jsonl = output_dir / "results.jsonl"
    if jsonl.exists():
        with open(jsonl) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                done[r["test_name"]] = r
    retry = [t for t, r in done.items() if r.get("errors")]
    for t in retry:
        del done[t]
    if retry:
        logger.info(f"Retrying {len(retry)} warnings that previously hit errors")
    return done


def append_record(output_dir: Path, record: dict):
    with open(output_dir / "results.jsonl", "a") as f:
        f.write(json.dumps(record) + "\n")
        f.flush()
        os.fsync(f.fileno())


def save_details(output_dir: Path, details: List[dict], model: str):
    tmp = output_dir / "detailed_results.json.tmp"
    tmp.write_text(json.dumps({
        "method": METHOD, "model": model, "timestamp": datetime.now().isoformat(),
        "total_warnings": len(details), "results": details,
    }, indent=2))
    tmp.replace(output_dir / "detailed_results.json")


def confusion(details: List[dict]) -> Dict[str, int]:
    """FP-detection framing (same as LLM4SA/LLift summaries): positive = warning is a false positive."""
    c = dict(total=0, true_positives=0, false_positives=0, false_negatives=0, true_negatives=0)
    for d in details:
        gt_fp, pred_fp = d["ground_truth"] == "FP", d["prediction"] == "FP"
        c["total"] += 1
        key = ("true_positives" if pred_fp else "false_negatives") if gt_fp else \
              ("false_positives" if pred_fp else "true_negatives")
        c[key] += 1
    return c


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def summarize(details: List[dict], model: str, runtime: float) -> dict:
    c = confusion(details)
    p, r, f1 = prf(c["true_positives"], c["false_positives"], c["false_negatives"])
    # vulnerability-detection framing (paper Table III): kept real vulns vs kept FPs
    vtp, vfp, vfn = c["true_negatives"], c["false_negatives"], c["false_positives"]
    vp, vr, vf1 = prf(vtp, vfp, vfn)
    by_cat = defaultdict(list)
    for d in details:
        by_cat[d["category"]].append(d)
    toks = [d["tokens"] for d in details]
    secs = [d["seconds"] for d in details]
    return {
        "method": METHOD, "model": model, "timestamp": datetime.now().isoformat(),
        "metrics": {**c, "precision": p, "recall": r, "f1": f1,
                    "accuracy": (c["true_positives"] + c["true_negatives"]) / c["total"] if c["total"] else 0.0},
        "vuln_detection_metrics": {"tp_real_kept": vtp, "fp_kept": vfp, "fn_real_filtered": vfn,
                                   "precision": vp, "recall": vr, "f1": vf1},
        "errors": sum(1 for d in details if d["errors"]),
        "final_label_counts": dict(sorted(
            defaultdict(int, {k: sum(1 for d in details if str(d["sanitize_result"]) == k)
                              for k in {str(d["sanitize_result"]) for d in details}}).items())),
        "token_stats": {
            "total_tokens": sum(toks),
            "prompt_tokens": sum(d["prompt_tokens"] for d in details),
            "completion_tokens": sum(d["completion_tokens"] for d in details),
            "avg_tokens_per_warning": round(sum(toks) / len(toks), 2) if toks else 0,
            "avg_llm_calls_per_warning": round(sum(d["llm_calls"] for d in details) / len(details), 2) if details else 0,
            "avg_callbacks_per_warning": round(sum(d["callbacks"] for d in details) / len(details), 2) if details else 0,
        },
        "time_stats": {"avg_seconds_per_warning": round(sum(secs) / len(secs), 2) if secs else 0,
                       "wall_clock_seconds_this_run": round(runtime, 1)},
        "by_category": {cat: {**(cc := confusion(ds)),
                              **dict(zip(("precision", "recall", "f1"),
                                         prf(cc["true_positives"], cc["false_positives"], cc["false_negatives"])))}
                        for cat, ds in sorted(by_cat.items())},
    }


def print_summary(s: dict):
    m, v = s["metrics"], s["vuln_detection_metrics"]
    print("\n" + "=" * 70)
    print(f"{METHOD} EVALUATION RESULTS ({s['model']})")
    print("=" * 70)
    print(f"Total: {m['total']}   errors: {s['errors']}   final labels: {s['final_label_counts']}")
    print(f"Tokens: {s['token_stats']}")
    print(f"Time:   {s['time_stats']}")
    print("\nFP-detection framing (positive = false alarm):")
    print(f"  TP={m['true_positives']} FP={m['false_positives']} FN={m['false_negatives']} TN={m['true_negatives']}")
    print(f"  P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} Acc={m['accuracy']:.4f}")
    print("\nVuln-detection framing (paper Table III):")
    print(f"  real kept={v['tp_real_kept']} FP kept={v['fp_kept']} real filtered={v['fn_real_filtered']}")
    print(f"  Precision={v['precision'] * 100:.2f}% Recall={v['recall'] * 100:.2f}% F1={v['f1'] * 100:.2f}%")
    print("\n" + f"{'Category':<15} {'Total':>6} {'TP':>5} {'FP':>5} {'FN':>5} {'TN':>5} {'Prec':>7} {'Rec':>7} {'F1':>7}")
    for cat, cm in s["by_category"].items():
        print(f"{cat:<15} {cm['total']:>6} {cm['true_positives']:>5} {cm['false_positives']:>5} "
              f"{cm['false_negatives']:>5} {cm['true_negatives']:>5} {cm['precision']:>7.3f} {cm['recall']:>7.3f} {cm['f1']:>7.3f}")
    print("=" * 70)


def main():
    ap = argparse.ArgumentParser(description="BugLens evaluation on OWASP Benchmark")
    ap.add_argument("--sarif", default="../../evaluation/BenchmarkJava/results/Benchmark_1.2-codeql_java-security-extended.sarif")
    ap.add_argument("--gt", default="../../evaluation/BenchmarkJava/expectedresults-1.2.csv")
    ap.add_argument("--proj", default="../../evaluation/BenchmarkJava", help="project root the SARIF URIs are relative to")
    ap.add_argument("--model", "-m", default="gpt-5.4-mini")
    ap.add_argument("--max-iters", type=int, default=1, help="majority-voting iterations (BugLens default: 1)")
    ap.add_argument("--limit", "-l", type=int, default=None, help="random sample size (seed 42)")
    ap.add_argument("--tests", nargs="*", default=None, help="only these BenchmarkTest names")
    ap.add_argument("--output", "-o", default="./results")
    ap.add_argument("--workers", "-w", type=int, default=8)
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    here = Path(__file__).parent
    sarif, gt_path, proj_dir = [(here / p).resolve() for p in (args.sarif, args.gt, args.proj)]
    out = (here / args.output).resolve() if not Path(args.output).is_absolute() else Path(args.output)
    if args.verbose:
        logging.getLogger("buglens").setLevel(logging.DEBUG)

    gt = load_ground_truth(str(gt_path))
    alerts = load_sarif(str(sarif), gt)
    logger.info(f"Loaded {len(alerts)} alerts after CWE matching and deduplication")
    if args.tests:
        alerts = [a for a in alerts if a.test_name in set(args.tests)]
    elif args.limit and args.limit < len(alerts):
        random.seed(42)
        alerts = random.sample(alerts, args.limit)

    out.mkdir(parents=True, exist_ok=True)
    done = load_checkpoint(out)
    todo = [a for a in alerts if a.test_name not in done]
    logger.info(f"{len(todo)} to analyze ({len(done)} already in checkpoint)")

    proj = JavaProject(str(proj_dir))
    llm = LLMClient(model=args.model)
    details = [d for d in done.values() if d["test_name"] in {a.test_name for a in alerts}]
    lock = threading.Lock()
    start = datetime.now()

    def work(alert):
        group = build_bug_group(alert, proj)
        res = analyze(group, proj, llm, max_iters=args.max_iters)
        return {
            "test_name": alert.test_name, "category": alert.category, "rule_id": alert.rule_id,
            "file_path": alert.file_path, "line_number": alert.line_number,
            "has_dataflow": alert.has_dataflow, "call_chain": group.call_chain(),
            "ground_truth": "TP" if gt[alert.test_name].is_vulnerable else "FP",
            **res,
        }

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(work, a): a.test_name for a in todo}
        for fut in as_completed(futs):
            try:
                d = fut.result()
            except Exception as e:
                logger.exception(f"{futs[fut]} crashed: {e}")
                continue
            with lock:
                details.append(d)
                logger.info(f"[{len(details)}/{len(alerts)}] {d['test_name']} ({d['category']}): GT={d['ground_truth']} "
                            f"Pred={d['prediction']} final={d['sanitize_result']} calls={d['llm_calls']} "
                            f"cb={d['callbacks']} tok={d['tokens']}{' ERR' if d['errors'] else ''}")
                append_record(out, d)

    save_details(out, details, args.model)
    s = summarize(details, args.model, (datetime.now() - start).total_seconds())
    (out / "summary.json").write_text(json.dumps(s, indent=2))
    with open(out / "token_stats.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["test_name", "category", "ground_truth", "prediction", "sanitize_result",
                    "tokens", "llm_calls", "callbacks", "seconds"])
        for d in details:
            w.writerow([d["test_name"], d["category"], d["ground_truth"], d["prediction"], d["sanitize_result"],
                        d["tokens"], d["llm_calls"], d["callbacks"], d["seconds"]])
    print_summary(s)


if __name__ == "__main__":
    main()
