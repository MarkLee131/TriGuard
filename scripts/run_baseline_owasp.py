#!/usr/bin/env python3
"""Run the RuleCtx LLM baseline (BaselineAgent) on the OWASP benchmark, with ground truth.

Mirrors evaluate_benchmark.py but injects BaselineAgent (two checks -> programmatic verdict,
no triangle decomposition). Reports precision/recall/F1 vs ground truth for the RuleCtx baseline.
"""
import argparse, os, sys
from pathlib import Path
REPO = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(REPO))
from triguard.config import load_config
from triguard.evaluation import EvaluationRunner
from triguard.agent.baseline import BaselineAgent

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/benchmark_java_codeql_full.yaml")
    ap.add_argument("--sample", type=int, default=None)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--single-check", action="store_true", help="check1 only")
    args = ap.parse_args()

    config = load_config(args.config)
    if args.sample is not None:
        config.sampling.size = args.sample
    if not os.environ.get(config.llm.api_key_env):
        print(f"Error: {config.llm.api_key_env} not set"); sys.exit(1)

    runner = EvaluationRunner(config)
    # inject the baseline agent (single_check via partial)
    if args.single_check:
        runner._agent_class = lambda **kw: BaselineAgent(single_check_only=True, **kw)
    else:
        runner._agent_class = BaselineAgent

    print(f"[baseline] config={args.config} sample={args.sample} model={config.llm.provider}/{config.llm.model}")
    alerts, gt_loader = runner.load_data()
    cases = runner.prepare_cases(alerts)
    print(f"[baseline] {len(cases)} cases (FP={sum(1 for c in cases if c.is_fp_by_ground_truth is True)}, "
          f"TP={sum(1 for c in cases if c.is_fp_by_ground_truth is False)})")

    _, ev = runner.run_parallel(cases, max_workers=args.workers)
    # Runner uses FP-detection framing; convert to traditional VULN-detection framing (matches Table II).
    #   vuln_TP = real vuln kept (fp_TN); vuln_FP = FP kept (fp_FN); vuln_FN = real vuln filtered (fp_FP)
    vTP, vFP, vFN = ev.true_negatives, ev.false_negatives, ev.false_positives
    prec = vTP / (vTP + vFP) if (vTP + vFP) else 0.0
    rec = vTP / (vTP + vFN) if (vTP + vFN) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    print("\n=== BASELINE (RuleCtx) on OWASP --- vuln-detection framing ===")
    print(f"TP(real kept)={vTP}  FP(FP kept)={vFP}  FN(real filtered)={vFN}")
    print(f"Precision={prec*100:.2f}%  Recall={rec*100:.2f}%  F1={f1*100:.2f}%")
    print(f"[FP-detection framing] TP={ev.true_positives} FP={ev.false_positives} FN={ev.false_negatives} TN={ev.true_negatives}")

if __name__ == "__main__":
    main()
