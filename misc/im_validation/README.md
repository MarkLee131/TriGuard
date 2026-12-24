# I–M validation

Data of the rule-level I–M check (paper Table IV): rule-design defects that the maintainers of
CodeQL, Cppcheck, Semgrep and Infer later fixed, and negative controls, i.e. security rules
that no false-positive fix touched.

| Tool | Fixes labelled | I–M | Defect cases | Controls |
|---|---:|---:|---:|---:|
| CodeQL (Java) | 26 | 5 | 5 | 9 |
| Cppcheck | 427 | 3 | 3 | 9 |
| Semgrep | 110 | 2 | 2 | 9 |
| Infer | 21 | 0 | – | 4 |

`<tool>/im_cases.json` holds the cases: the rule's stated intent, its mechanism (for a defect,
from the pre-fix side of the fix) and the expected verdict. For Cppcheck, Semgrep and Infer,
`<tool>/rule_fix_labels.csv` lists every labelled rule change with its commit, label (`I-M`,
`M-O` or `other`) and the reason. Run a tool's cases with

```bash
python scripts/im_eval_run.py --cases misc/im_validation/<tool>/im_cases.json \
    --out-dir results/im_validation/<tool> --repeats 5
```

## CodeQL (Java): cases and verdicts

### I–M design defects

The check should flag each as *inconsistent*.

| Pre-fix rule | Intent vs. mechanism defect | CodeQL fix | I–M verdict |
|---|---|:---:|:---:|
| `java/weak-cryptographic-algorithm` | MD5/SHA1 *hashes* (CWE-328) flagged by a broken-*encryption* rule (CWE-327) — a hash is not an encryption algorithm (threat conflation) | PR 17869 | inconsistent ✓ |
| `java/potentially-weak-cryptographic-algorithm` | Secure-hash allowlist omits SHA-384/SHA3, so strong hashes are flagged as weak | PR 18084 | inconsistent ✓ |
| `java/weak-cryptographic-algorithm` | Matches the substring `ECB` inside `RSA/ECB/...`, but ECB mode is a no-op for RSA (syntactic over-match) | PR 16482 | inconsistent ✓ |
| `java/tainted-permissions-check` | Source set admits *local* inputs (files, args, env) while the intent is a *remote* attacker | PR 16772 | inconsistent ✓ |
| `java/stack-trace-exposure` | One query conflates stack-trace exposure (CWE-209) with `Throwable.getMessage()` exposure (distinct threats) | PR 17075 | inconsistent ✓ |

### Negative controls

The check should judge each *consistent*.

`java/sql-injection`, `java/command-line-injection`, `java/ssrf`, `java/unsafe-deserialization`, `java/concatenated-sql-query`, `java/spring-disabled-csrf-protection`, `java/insecure-trustmanager`, `java/improper-validation-of-array-index`, `java/regex-injection` — all judged **consistent** (no false flags).

## Cppcheck, Semgrep, Infer: cases and verdicts

### I–M design defects

Outside CodeQL, only 5 of the 558 labeled rule changes repair an I–M defect; the others are M–O fixes of the analysis engine, library models, or code idioms.

| Tool | Pre-fix rule | Intent vs. mechanism defect | Fix | I–M verdict |
|---|---|---|:---:|:---:|
| Cppcheck | `shiftTooManyBits` | Sign-bit shift merged into the width check | 6bc0df2 | inconsistent ✓ |
| Cppcheck | `shiftTooManyBits` | Operand width ignores integer promotion | b7b376d | consistent ✗ |
| Cppcheck | `shiftTooManyBitsSigned` | Operand width ignores integer promotion | b7b376d | inconsistent ✓ |
| Semgrep | `tainted-url-host` | Open-redirect sink in an SSRF rule | c4611ad | inconsistent ✓ |
| Semgrep | `third-party-action-not-pinned-to-commit-sha` | GitHub-owned allowlist misses `github/` | 6f9c68d | consistent ✗ |

Infer has no rule fix in our window that repairs an I–M defect, so it contributes only negative controls.

The check also reported a further Cppcheck defect that the maintainers independently fixed in November 2026 (PR 8899).

### Negative controls

- **Cppcheck** (0/9 flagged): `arrayIndexOutOfBoundsCond`, `assignBoolToPointer`, `bufferAccessOutOfBounds`, `eraseIteratorOutOfBounds`, `mallocOnClassError`, `negativeArraySize`, `raceAfterInterlockedDecrement`, `rethrowNoCurrentException`, `selfInitialization`.
- **Semgrep** (2/9 flagged): `tainted-sql-string` (Java, AWS Lambda), `md5-used-as-password`, `documentbuilderfactory-disallow-doctype-decl-missing`, `dangerous-asyncio-create-exec`, `hardcoded-token`, `function-use-after-free`, `insecure-use-gets-fn`; flagged: `subprocess-injection` (Python, Django) and `insecure-use-printf-fn`.
- **Infer** (0/4 flagged): `BUFFER_OVERRUN_L1`, `STATIC_INITIALIZATION_ORDER_FIASCO`, `INFERBO_ALLOC_IS_BIG`, `INTEGER_OVERFLOW_L1`.

## CodeQL: selection from the changelog

Every candidate is a fix recorded in the `codeql/java-queries` changelog
(`codeql_java_queries_CHANGELOG.md`, a snapshot of
[`java/ql/src/CHANGELOG.md`](https://github.com/github/codeql/blob/main/java/ql/src/CHANGELOG.md),
packs 0.0.4 to 1.11.11).

| Stage | Criterion | Count |
|---|---|---:|
| 1 | Changelog bullets across 122 pack versions | 184 |
| 2 | Bullets that name a query | 159 |
| 3 | Fixes that narrow what a security query reports | 26 |
| 4 | Fixes where the rule's mechanism mismatches its stated intent (I–M) | **5** |

Stage 3 excludes metadata, severity and tag edits, new queries, changes that add results, and
non-security queries. Two bullets that describe one fix (SHA-384 and SHA3, same PR) count once.

Stage 4 labels each of the 26 fixes with the categorical criteria that define an I–M mismatch
in `triguard/agent/prompts/im_check.txt`: a wrong or conflated threat, a wrong attacker model,
an incomplete or inverted fixed enumeration, a sink of the wrong kind, and, for property and
pattern rules, a wrong trigger condition.

- **I–M (5):** the ground truth used in Table IV.
- **M–O (18):** the fix changes a sink, a sanitizer or a library model rather than the rule's
  design (e.g., `java/zipslip` read-only sinks, `java/ssrf` sanitizers, `java/sensitive-log`
  source-name filters).
- **Other (3):** `java/xss` (non-exploitable content types),
  `java/android/missing-certificate-pinning` (local-filesystem requests) and
  `java/sensitive-log` (usernames as a source). Each narrows the query by a condition on the
  flagged code (a response content type, a request target, a variable name), which none of the
  criteria covers, so none meets the inclusion criteria.

For each I–M fix, the check receives the rule's mechanism from the pre-fix side of the fixing
pull request.

### Files

- `codeql_java_queries_CHANGELOG.md`: changelog snapshot.
- `im_changelog_funnel.json`: stage counts, plus the changelog text and label of each of the
  26 fixes.
- `im_groundtruth.json`: the five I–M fixes, the three other excluded fixes and example M–O
  exclusions.

Reproduce the counts with `python3 scripts/im_changelog_funnel.py`. Every label is matched
against the changelog text, so a label that does not match exactly one bullet raises an error.
