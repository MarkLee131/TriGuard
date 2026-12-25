<p align="center">
  <img src="assets/TriGuard.png" alt="TriGuard Logo" width="180"/>
</p>

<h1 align="center">Triangulating SAST False Positives and Rule Defects through Semantic Consistency Checking</h1>

<p align="center">
  <a href="#-citation"><img alt="ICSE 2027" src="https://img.shields.io/badge/ICSE%202027-Accepted-1f6feb?style=flat-square"/></a>
  <a href="https://arxiv.org/abs/2612.40696"><img alt="arXiv: 2612.40696" src="https://img.shields.io/badge/arXiv-2612.40696-B31B1B?style=flat-square&amp;logo=arxiv&amp;logoColor=white"/></a>
  <a href="https://marklee131.github.io/TriGuard/"><img alt="Project Website" src="https://img.shields.io/badge/Project-Website-0969DA?style=flat-square"/></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue.svg?style=flat-square"/></a>
  <a href="https://www.python.org/"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10+-3776AB.svg?style=flat-square&logo=python&logoColor=white"/></a>
</p>

> [!NOTE]
> **Ongoing work.** This branch develops improvements beyond the version evaluated in the paper.
> To reproduce the paper's results, use the [`main`](https://github.com/MarkLee131/TriGuard/tree/main)
> branch. See [Ongoing Work in This Branch](#-ongoing-work-in-this-branch).

## 💡 Overview

TriGuard is an LLM agent that filters false positives from SAST warnings and explains why they
occur. It recovers a detection rule's **Intent** (what it means to detect) and **Mechanism** (how it
detects), and checks both against the **Observed code**:

<p align="center">
  <img src="assets/overview.png" alt="Overview of TriGuard"/>
</p>

| Edge | An inconsistency indicates |
|------|------------------------|
| **I–M** | Rule design issue (rule over-approximation) |
| **M–O** | Tool abstraction error |
| **I–O** | Scenario mismatch |

A warning is a **true positive** only when **M–O and I–O both hold**; otherwise the violated edge
gives the root cause. The **I–M** edge does not affect the verdict: it reports defects in the rule itself.

## 🚀 Quickstart

### 1. Install

```bash
pip install -r requirements.txt
```

### 2. Configure API keys

```bash
cp .api_key.env_example .api_key.env   # then fill in the keys of the providers you use
```

The default configuration only needs `OPENAI_API_KEY`.

### 3. Run on the OWASP Benchmark

Place the [OWASP Benchmark v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) under
`evaluation/BenchmarkJava/`, with its ground truth `expectedresults-1.2.csv` and the CodeQL
report `results/Benchmark_1.2-codeql_java-security-extended.sarif` (CodeQL 2.23.7,
`java-security-extended`).

```bash
# Statistics only, no API calls
python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml --dry-run

# Quick smoke test
python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml \
    --sample 50 --balanced

# All 1,946 warnings
python scripts/evaluate_benchmark.py --config configs/benchmark_java_codeql_full.yaml --parallel

# Ablation: the full triangle and the leave-one-out variants
python scripts/run_ablation_experiments.py --mode loo --parallel
```

### 4. Run on your own project

`scripts/run_realworld.py` needs no ground truth. It takes a CodeQL SARIF, Infer `report.json`
or Cppcheck XML report and records a verdict and its root cause for every warning.

```bash
# Java, CodeQL
python scripts/run_realworld.py --tool codeql --sarif report.sarif \
    --project-root /path/to/project --name myproject --out results/myproject.json

# C/C++, Infer
python scripts/run_realworld.py --tool infer --language cpp --sarif infer-out/report.json \
    --rules-kb tools-data/infer/infer-rules.json \
    --project-root /path/to/project --name myproject --out results/myproject.json

# C/C++, Cppcheck (cppcheck --xml --xml-version=2)
python scripts/run_realworld.py --tool cppcheck --language cpp --sarif cppcheck.xml \
    --rules-kb tools-data/cppcheck/cppcheck-rules.json --prompt-variant cppcheck \
    --project-root /path/to/project --name myproject --out results/myproject.json
```

### 5. Use programmatically

```python
from triguard import TriGuard

triguard = TriGuard(project_root="/path/to/project",
                    config_path="configs/benchmark_java_codeql_full.yaml")
result = triguard.validate_alert(
    rule_id="java/sql-injection",
    file_path="src/App.java",
    line_number=42,
)
print(f"Verdict: {result.verdict}")            # TP or FP
print(f"Violated edge: {result.failure_type}") # M-O / I-O for an FP
```

## 🚧 Ongoing Work in This Branch

This branch holds ongoing improvements to TriGuard's checks. It is under active development, so
interfaces and prompts may change.

- **`test_sanitizer`** runs a project's own sanitizer or validator on a fixed set of path-traversal
  and XSS payloads and tells the agent which payloads survive. If payloads survive the last executed
  guard, the warning cannot be dismissed on the checked edge.
- The **I–O check** also asks whether the code is deployed, who controls the tainted value, and what
  concrete harm occurs at the sink.
- The agent sees the **source-to-sink path** that the analyzer reported.

`test_sanitizer` supports Java and needs a JDK between 12 and 23 (`JAVA_HOME` or
`TRIGUARD_JAVA_HOME`). Payload calls run under a SecurityManager without file, network or process
access, but class initializers and constructors run before it is installed. Use it only on code you
trust, preferably in a container.

## 📊 Results

**OWASP Benchmark** (Java, CodeQL, 1,946 warnings; paper Table II). A real
vulnerability counts as a positive.

| Method | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| CodeQL (no filter) | 1,415 | 531 | 0 | 72.71% | 100.00% | 84.20% |
| LLM4SA | 1,398 | 417 | 17 | 77.02% | 98.80% | 86.56% |
| RuleCtx | 1,108 | 9 | 307 | 99.19% | 78.30% | 87.52% |
| LLift | 1,373 | 291 | 42 | 82.51% | 97.03% | 89.18% |
| Heuristic-Only | 1,240 | 390 | 175 | 76.07% | 87.63% | 81.44% |
| BugLens | 1,300 | 31 | 115 | 97.67% | 91.87% | 94.68% |
| LLM4PFA | 1,413 | 531 | 2 | 72.69% | 99.86% | 84.13% |
| **TriGuard** | 1,398 | 0 | 17 | **100.00%** | 98.80% | **99.40%** |

TriGuard's results use `gpt-5-mini`, which OpenAI has since retired, so new runs with
the current default model may differ from the paper.

Baseline code and settings are in [`baselines/`](baselines/).

**Real-world projects** (paper Tables V and VI)

| Projects | Tool | Warnings | Retained | TP | FP | FN |
|---|---|---:|---:|---:|---:|---:|
| 11 C/C++ | Infer | 1,211 | 92 | 55 | 37 | 3 |
| 11 C/C++ | Cppcheck | 259 | 50 | 19 | 31 | 0 |
| 10 Java | CodeQL | 646 | 381 | 342 | 39 | 6 |

Project versions are in [`misc/project_selection/`](misc/project_selection/).

**Findings.** TriGuard found **13 SAST rule defects** in four tools (9 merged upstream) and
**13 reported vulnerabilities** (9 acknowledged, 7 fixed, 3 CVEs). See the [full list](misc/findings.md).

**I–M check** (paper Table IV). On rule fixes from the tools' own history, it flags **8 of 10** rule
design defects and **2 of 31** negative controls. See [`misc/im_validation/`](misc/im_validation/).

**Other models** on the OWASP Benchmark, using `configs/benchmark_java_codeql_full_{gemini,deepseek,glm}.yaml`:

| Model              | Precision | Recall  | F1      | Residual FP | 
|--------------------|----------:|--------:|--------:|------------:|
| gpt-5-mini (paper) | 100.00%   | 98.80%  | 99.40%  | 0  | 
| gemini-3.1-pro     | 99.79%    | 100.00% | 99.89%  | 3  | 
| deepseek-v4-flash  | 99.08%    | 98.45%  | 98.77%  | 13 |
| glm-5.3            | 99.65%    | 99.86%  | 99.75%  | 5  |

## 🧩 Adding a New SAST Tool

Add an adapter that inherits from `BaseSASTAdapter` in `triguard/adapters/` and register it in
`__init__.py`, provide a rule knowledge base ([format](tools-data/RULE_KB_SCHEMA.md)), and add a
config in `configs/`.

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).

## 📖 Citation

If you use TriGuard in your research, please cite our ICSE 2027 paper:

```bibtex
@inproceedings{li2027triguard,
  title     = {Triangulating {SAST} False Positives and Rule Defects through Semantic Consistency Checking},
  author    = {Li, Kaixuan and Chen, Yixiang},
  booktitle = {Proceedings of the 49th IEEE/ACM International Conference on Software Engineering (ICSE)},
  year      = {2027},
  note      = {To appear}
}
```
