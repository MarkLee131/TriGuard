#!/usr/bin/env python3
"""Compute per-category metrics for RQ2 (Table III, vuln-detection framing)."""
import argparse
import json
from collections import defaultdict

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("results", help="evaluation_results JSON written by scripts/evaluate_benchmark.py")
DATA = ap.parse_args().results

LABEL_MAP = {
    "sqli":       "SQL Injection     (CWE-89) ",
    "xss":        "XSS               (CWE-79) ",
    "cmdi":       "Command Injection (CWE-78) ",
    "pathtraver": "Path Traversal    (CWE-22) ",
    "ldapi":      "LDAP Injection    (CWE-90) ",
    "hash":       "Weak Hashing      (CWE-328)",
    "weakrand":   "Weak Randomness   (CWE-330)",
    "trustbound": "Trust Boundary    (CWE-501)",
    "xpathi":     "XPath Injection   (CWE-643)",
    "securecookie":"Cookie Security  (CWE-614)",
    "crypto":     "Crypto            (CWE-327)",
}

# Display order (matches paper table)
ORDER = ["sqli","xss","cmdi","pathtraver","ldapi","hash","weakrand",
         "trustbound","xpathi","securecookie","crypto"]

with open(DATA) as f:
    data = json.load(f)

counts = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0})
for d in data["details"]:
    if d["triguard_verdict"] == "UNKNOWN":
        continue
    cat = d["category"].lower()
    gt, v = d["ground_truth"], d["triguard_verdict"]
    if gt == "TP" and v == "TP":
        counts[cat]["TP"] += 1
    elif gt == "FP" and v == "TP":
        counts[cat]["FP"] += 1
    elif gt == "TP" and v == "FP":
        counts[cat]["FN"] += 1

def fmt(tp, fp, fn):
    p = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
    return p, r, f1

hdr = f"{'data category':<12} {'paper label':<30} {'TP':>5} {'FP':>5} {'FN':>5}  {'P%':>7} {'R%':>7} {'F1%':>7}"
print(hdr)
print("-" * len(hdr))

total = {"TP": 0, "FP": 0, "FN": 0}
for cat in ORDER:
    c = counts[cat]
    tp, fp, fn = c["TP"], c["FP"], c["FN"]
    p, r, f1 = fmt(tp, fp, fn)
    label = LABEL_MAP.get(cat, cat)
    print(f"{cat:<12} {label:<30} {tp:>5} {fp:>5} {fn:>5}  {p:>7.2f} {r:>7.2f} {f1:>7.2f}")
    for k in total:
        total[k] += c[k]

print("-" * len(hdr))
tp, fp, fn = total["TP"], total["FP"], total["FN"]
p, r, f1 = fmt(tp, fp, fn)
print(f"{'Total':<12} {'':30} {tp:>5} {fp:>5} {fn:>5}  {p:>7.2f} {r:>7.2f} {f1:>7.2f}")
