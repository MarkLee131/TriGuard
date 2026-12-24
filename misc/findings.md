# Real-world findings

SAST rule defects and vulnerabilities that TriGuard found in real-world projects.

**Status:** ✅ fixed · ⏳ pending · 🔵 won't fix · 🟣 independently found (also found and fixed upstream by others)

## SAST rule defects — 13 found across four SAST tools (9 merged upstream)

| Tool | Rule defect | Edge | Lang | Status |
|---|---|:---:|:---:|:---:|
| CodeQL | Inverted-whitelist incomplete enumeration for EC algorithms (strong EC flagged weak) | I–M | Java | ✅ PR 21594 |
| CodeQL | Format-specifier parsing misinterpretation | I–M | C/C++ | ✅ PR 21493 |
| Cppcheck | `containerOutOfBounds` mapped to the wrong CWE | I–M | C/C++ | ⏳ ticket 15223 |
| Semgrep | `insecure-use-strtok-fn` over-match | I–M | C/C++ | ⏳ issue 3772 |
| CodeQL | Generic taint propagation (over-broad taint flow) | M–O | Java | ✅ #21066 |
| CodeQL | `java/tainted-arithmetic`: bounds-check arithmetic wrongly in sink | M–O | Java | ✅ PR 21608 |
| CodeQL | `java/zipslip` vs `java/path-injection`: read-only sub-kind separation | M–O | Java | ✅ PR 21741 |
| CodeQL | `java/sensitive-log`: overly-broad name regex | M–O | Java | ✅ PR 21650 |
| CodeQL | `java/path-injection`: recognize `Path.toRealPath()` as sanitizer | M–O | Java | ✅ PR 21652 |
| CodeQL | `java/sensitive-log`: treat hash/encrypt/digest as sanitizers | M–O | Java | ✅ PR 21654 |
| CodeQL | `java/trust-boundary-violation`: missing regex/`@Pattern` validators | M–O | Java | ✅ PR 21656 |
| Semgrep | `double-free` / `use-after-free` over-flag | M–O | C/C++ | ⏳ issue 3770 |
| Infer (Pulse) | `DataBuf::data()` modeled as unconditionally nullable (exiv2) | M–O | C/C++ | ⏳ pending |

## Reported vulnerabilities — 13 (10 Java + 3 C/C++; 9 acknowledged, 7 fixed, 3 CVEs)

| Project | Finding | Status |
|---|---|:---:|
| `PerfreeBlog` | CVE-2025-60319 | ✅ fixed |
| `apache/pdfbox` | CVE-2026-33929 (bypass of CVE-2026-23907) | ✅ fixed |
| `JeecgBoot` | CWE-20 | ✅ fixed |
| `JeecgBoot` | CWE-862 | ✅ fixed |
| `apache/seata` | CWE-502 | ⏳ pending |
| `apache/dubbo` | CWE-294 | ⏳ pending |
| `apache/dubbo` | CWE-400 | 🔵 won't fix |
| `apache/dubbo` | CWE-400 | 🔵 won't fix |
| `apache/dubbo` | CWE-502 | ⏳ pending |
| `opensagres/xdocreport` | XXE (CWE-611), bypass of CVE-2025-65482 | ✅ fixed |
| `tpm2-tss` (C/C++, Infer) | heap out-of-bounds read, CVE-2026-73980 (GHSA-q759-vqg7-8rc5) | ✅ fixed |
| `redis` (C/C++, Infer) | uninitialized read (CWE-457), [#16269](https://github.com/redis/redis/issues/16269) | ⏳ pending |
| `ntopng` (C/C++, Infer) | uninitialized read (CWE-457), [#11270](https://github.com/ntop/ntopng/issues/11270) | ✅ fixed |

Also found: `cfengine` (C/C++, Cppcheck), a stack buffer overflow in `ExpandLinks` (CWE-121), which had already been fixed upstream by others in [17d6795](https://github.com/cfengine/core/commit/17d6795198) (🟣 independently found; not counted in the 13).
