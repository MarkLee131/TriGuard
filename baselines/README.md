# Baselines

Code of the baselines that the paper compares with TriGuard on the OWASP Benchmark v1.2, and a
summary of their results.

All methods run on the **same 1,946 CodeQL warnings** (CodeQL 2.23.7, `java-security-extended`;
CWE-matched, one warning per test case and CWE, as in the paper).
The LLM-based methods use **gpt-5-mini**. Metrics are in the vulnerability-detection framing of the
paper: a warning the method keeps counts as a positive, so precision = real vulnerabilities /
kept warnings and recall = kept real vulnerabilities / all real vulnerabilities (1,415 real,
531 false positives).

## Results

| Method | Venue | Kept real | Kept FP | Filtered real | Precision | Recall | F1 | Note |
|---|---|---:|---:|---:|---:|---:|---:|---|
| CodeQL (no filter) | – | 1,415 | 531 | 0 | 72.71 | 100.00 | 84.20 | |
| **TriGuard** | this paper | 1,398 | 0 | 17 | **100.00** | 98.80 | **99.40** | |
| BugLens | ASE'25 | 1,300 | 31 | 115 | 97.67 | 91.87 | 94.68 | |
| LLM4PFA (re-impl.) | arXiv 2506.10322 | 1,413 | 531 | 2 | 72.69 | 99.86 | 84.13 | |
| LLM4SA | TKDD'24 | 1,398 | 417 | 17 | 77.02 | 98.80 | 86.56 | 4 `unknown` verdicts counted as kept |
| RuleCtx | AILA'24 | 1,108 | 9 | 307 | 99.19 | 78.30 | 87.52 | 1 warning without a verdict counted as missed |
| LLift | OOPSLA'24 | 1,373 | 291 | 42 | 82.51 | 97.03 | 89.18 | 2 `unknown` verdicts counted as kept |
| Heuristic-Only | – | 1,240 | 390 | 175 | 76.07 | 87.63 | 81.44 | rule-based, no LLM |

## Methods

All LLM-based baselines run at the default temperature, since `gpt-5-mini` does not support
temperature 0.

### BugLens

> Li et al. "Towards More Accurate Static Analysis for Taint-Style Bug Detection in Linux Kernel".
> ASE 2025. [Original code](https://github.com/seclab-ucr/BugLens) · [Our port](BugLens/)

A port to CodeQL and Java that keeps the original pipeline and its default of one vote per stage.
The C code index is replaced by a tree-sitter Java index, and the kernel-specific parts of the prompts by
the OWASP warning classes and a remote HTTP attacker. Warnings without a CodeQL flow get a
one-step flow at the alert location.

### LLM4PFA (re-implementation)

> Du et al. "Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility
> Analysis". arXiv:2506.10322, 2025.
> [Original code](https://github.com/LLM4PFA/LLM-Enhanced-Path-Feasibility-Analysis) · [Our re-implementation](LLM4PFA/)

> [!NOTE]
> We ran our experiments in September 2026, before the authors released the full tool (October 2026),
> so we re-implemented it from the paper.

Re-implemented from the paper, with its prompts (Appendix C, "C/C++" changed to "Java"),
formulas and iteration limits. A warning is filtered when Z3 proves one function on its path
infeasible (UNSAT), and kept otherwise, including when solving fails. We collect path conditions on
the tree-sitter AST instead of a CFG and, since the paper defines only the null-pointer case, start
taint warnings with "the target variable holds arbitrary external input". Few-shot examples are not
used, because the paper does not give them.

### LLM4SA

> Wen et al. "Automatically Inspecting Thousands of Static Bug Warnings with Large Language Model:
> How Far Are We?". ACM TKDD 18(7), 2024. [Our port](LLM4SA/)

Ported from the public implementation. One prompt per warning, with the bug report and a backward
code slice; majority vote over 7 samples. The original few-shot examples cover only C/C++ bug types
and are not used.

### LLift

> Li et al. "Enhancing Static Analysis for Practical Bug Detection: An LLM-Integrated Approach".
> OOPSLA 2024. [Our port](LLift/)

Ported from the public implementation and adapted from use-before-initialization bugs in the Linux
kernel to taint-style Java warnings: it first identifies the sanitizers on the path, then decides
whether the data reaching the sink is always sanitized (filtered) or not (kept). The original's
function lookup is not available in the port.

### RuleCtx

> Li et al. "Automatic Inspection of Static Application Security Testing (SAST) Reports via Large
> Language Model Reasoning". AILA 2024, CCIS vol. 2248, Springer, 2025,
> pp. 128–142.
> [Paper](https://doi.org/10.1007/978-981-96-0354-1_11) · [Our code](../scripts/run_baseline_owasp.py)

Our prior approach, given the same LLM, tools, and rule documentation as TriGuard but without the
triangle's edge decomposition.

### Heuristic-Only

Deterministic pattern-matching rules without an LLM
([`scripts/run_heuristic_baseline.py`](../scripts/run_heuristic_baseline.py)).

## Reproducing

At the repository root: install the dependencies (`pip install -r requirements.txt`), put the
OpenAI key in `.api_key.env` (`OPENAI_API_KEY=...`), and place the OWASP Benchmark v1.2 under
`evaluation/BenchmarkJava/`, with its ground truth `expectedresults-1.2.csv` and the CodeQL
SARIF `results/Benchmark_1.2-codeql_java-security-extended.sarif`.

```bash
# BugLens, LLM4PFA, LLM4SA and LLift: run from the method's directory
cd baselines/BugLens            # or baselines/LLM4PFA, baselines/LLM4SA, baselines/LLift
pip install -r requirements.txt
python run_benchmark.py --workers 8 --model <model> --output ./results/<model>

# RuleCtx: run from the repository root; prints the counts and metrics at the end
python scripts/run_baseline_owasp.py --workers 8 > run.log
```

`--limit N` runs a sample for a smoke test. Runs are resumable: re-running with the same
`--output` skips finished warnings. LLM outputs vary between runs, so the numbers of a new run can
differ from the table.
