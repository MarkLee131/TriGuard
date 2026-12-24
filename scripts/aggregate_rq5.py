#!/usr/bin/env python3
"""Aggregate RQ5 real-world Java results into a summary table + defect analysis.

Reads the <project>.json files that run_realworld.py writes.

The scans use CodeQL 2.23.7, which predates the upstream fixes of the rules in DEFECT_RULES.
"""
import argparse
import collections
import json
from pathlib import Path

# CodeQL rules whose over-flagging was a reported / later-fixed SAST defect.
DEFECT_RULES = {
    "java/log-injection": "over-flagging; sanitiser recognition fixed in CodeQL 2.24.2",
    "java/tainted-arithmetic": "bounds-check FP; fixed in CodeQL 2.25.2",
}


def load_result(path):
    d = json.loads(path.read_text())
    # Skip JSON files that are not run_realworld.py results.
    return d if isinstance(d, dict) and "summary" in d else None


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir", type=Path, help="directory of run_realworld.py outputs")
    results = {p.stem: load_result(p) for p in sorted(ap.parse_args().results_dir.glob("*.json"))}
    results = {p: d for p, d in results.items() if d}
    if not results:
        ap.error("no run_realworld.py results in the directory")

    print("\n## RQ5: TriGuard on real-world Java projects (CodeQL 2.23.7)\n")
    print("| Project | CodeQL warnings | TriGuard kept (review) | Filtered FP | Unknown | "
          "Warning reduction |")
    print("|" + "---|" * 6)
    T = collections.Counter()
    for proj, d in results.items():
        s = d["summary"]
        n = s["analyzed"]
        kept, fp, unk = s["tp_kept_for_review"], s["fp_filtered"], s["unknown"]
        # manual effort = what a human still reviews = kept + unknown (conservative)
        review = kept + unk
        red = f"{100*fp/n:.0f}%" if n else "-"
        T["raw"] += n; T["kept"] += kept; T["fp"] += fp; T["unk"] += unk; T["review"] += review
        print(f"| {proj} | {n} | {kept} | {fp} | {unk} | {red} |")
    red_all = f"{100*T['fp']/T['raw']:.0f}%" if T['raw'] else "-"
    print(f"| **Total** | **{T['raw']}** | **{T['kept']}** | **{T['fp']}** | **{T['unk']}** | "
          f"**{red_all}** |")
    print(f"\nManual review effort: **{T['review']}** alerts (kept+unknown) vs **{T['raw']}** raw "
          f"= **{100*(T['raw']-T['review'])/T['raw']:.0f}%** reduction in review burden.")

    # ---- Defect-induced FP analysis ----
    print("\n## Defect-induced false positives filtered by TriGuard\n")
    print("| Project | Rule | FP filtered | (kept) | Defect |")
    print("|" + "---|" * 5)
    defect_tot = collections.Counter()
    for proj, d in results.items():
        per = collections.defaultdict(lambda: collections.Counter())
        for r in d["records"]:
            if r["rule_id"] in DEFECT_RULES:
                per[r["rule_id"]][r["verdict"]] += 1
        for rule, c in sorted(per.items()):
            print(f"| {proj} | {rule} | {c.get('FP',0)} | {c.get('TP',0)} | {DEFECT_RULES[rule]} |")
            defect_tot[rule] += c.get('FP', 0)
    print(f"\nTotal defect-induced FPs filtered: "
          + ", ".join(f"{r}={n}" for r, n in defect_tot.items())
          + f"  (sum={sum(defect_tot.values())})")

    # ---- failure-type distribution among filtered FPs ----
    print("\n## TriGuard failure-type attribution (filtered FPs)\n")
    ft = collections.Counter()
    for proj, d in results.items():
        for r in d["records"]:
            if r["verdict"] == "FP":
                ft[r.get("failure_type") or "unspecified"] += 1
    for k, n in ft.most_common():
        print(f"  - {k}: {n}")

    # ---- Kept alerts per rule ----
    print("\n## Kept alerts per rule\n")
    for proj, d in results.items():
        kept = [r for r in d["records"] if r["verdict"] == "TP"]
        byrule = collections.Counter(r["rule_id"] for r in kept)
        print(f"### {proj} ({len(kept)} kept): " + ", ".join(f"{k}×{n}" for k, n in byrule.most_common()))


if __name__ == "__main__":
    main()
