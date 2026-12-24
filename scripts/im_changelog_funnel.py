#!/usr/bin/env python3
"""Derive the I-M ground truth from CodeQL's Java query-pack CHANGELOG.

Stage 1: every changelog bullet (all versions of codeql/java-queries).
Stage 2: bullets that name a query id.
Stage 3: fixes that NARROW what a security query reports (FP-reducing behaviour change);
         excludes metadata/severity/tag edits, new queries, result-broadening changes,
         and non-security (quality/reliability) queries.
Stage 4: each Stage-3 fix labelled IM when it meets one of the categorical criteria in
         triguard/agent/prompts/im_check.txt (the rule's mechanism mismatches its stated
         intent). The rest do not meet the inclusion criteria: MO (the fix changes a sink, a
         sanitizer or a library model) or other (the fix narrows the query by a condition on
         the flagged code, such as a response content type, a request target or a variable
         name). Only IM fixes enter the ground truth.

Source: https://raw.githubusercontent.com/github/codeql/main/java/ql/src/CHANGELOG.md
(snapshot in misc/im_validation/, packs 0.0.4 to 1.11.11).
"""
import json
import re
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parents[1] / "misc/im_validation"
CHANGELOG = OUT_DIR / "codeql_java_queries_CHANGELOG.md"

# Stage-3 fixes: (pack version, unique text fragment, label, fixing PR or note).
# SHA-384 and SHA3 are two bullets of one fix (PR 18084/18087) and count once.
FIXES = [
    ("1.11.3", "`java/zipslip` query no longer reports archive entry", "MO", "read-only sinks (FileCreationSink library)"),
    ("1.10.1", "fixed-length prefix or suffix", "MO", "sensitive-log substring sanitizer"),
    ("1.9.0", "`String.matches` are now treated as sanitizers", "MO", "ssrf sanitizer"),
    ("1.4.0", "`java/toctou-race-condition`", "MO", "locking model"),
    ("1.4.0", "`java/improper-intent-verification`", "MO", "empty onReceive"),
    ("1.3.0", "Cross-site scripting", "other", "condition on the response content type"),
    ("1.1.10", "Added SHA-384", "IM", "PR 18084/18087 incomplete secure-hash allowlist"),
    ("1.1.10", "Added SHA3", "IM", "same fix as SHA-384 (merged)"),
    ("1.1.10", "no longer report uses of hash functions such as `MD5`", "IM", "PR 17869 hash vs encryption conflation"),
    ("1.1.2", "\"tokenizer\"", "MO", "sensitive-log source name filter"),
    ("1.1.2", "split out of `java/stack-trace-exposure`", "IM", "PR 17075 stack-trace vs getMessage conflation"),
    ("1.1.0", "no longer alerts about `RSA/ECB`", "IM", "PR 16482 ECB substring over-match"),
    ("1.1.0", "`java/tainted-permissions-check` now uses threat models", "IM", "PR 16772 local vs remote attacker"),
    ("1.0.0", "sanitizer of the query `java/zipslip`", "MO", "safe-type sanitizer"),
    ("0.8.13", "`tokenImage`", "MO", "sensitive-log source name filter"),
    ("0.8.13", "sanitizers for relative URLs", "MO", "ssrf/url-redirection sanitizers"),
    ("0.8.10", "contain \"null\"", "MO", "sensitive-log source name filter"),
    ("0.8.9", "sinks of the queries `java/path-injection`", "MO", "sink rework"),
    ("0.8.9", "`java/unvalidated-url-redirection` now sanitizes", "MO", "sanitizer"),
    ("0.8.6", "`java/android/missing-certificate-pinning`", "other", "condition on the request target (local filesystem)"),
    ("0.8.6", "`java/ognl-injection`", "MO", "spurious sinks"),
    ("0.5.0", "`java/maven/non-https-url`", "MO", "disabled repositories"),
    ("0.3.3", "Improved sanitizers for `java/sensitive-log`", "MO", "sanitizers"),
    ("0.3.2", "effectively duplicates", "MO", "result de-duplication"),
    ("0.1.3", "usernames as sensitive", "other", "condition on the variable name (usernames)"),
    ("0.1.2", "`request.isSecure()`", "MO", "insecure-cookie guard"),
    ("0.1.1", "`cookie.setSecure(...)`", "MO", "insecure-cookie constant"),
]
MERGED = {"Added SHA3"}


def parse(text):
    items = []
    for block in re.split(r"^## ", text, flags=re.M)[1:]:
        ver, body = block.split("\n", 1)
        cur = None
        for line in body.split("\n"):
            if line.startswith("* "):
                cur = {"version": ver.strip(), "text": line[2:].strip()}
                items.append(cur)
            elif cur and line.startswith("  ") and line.strip():
                cur["text"] += " " + line.strip()
    return items


def main():
    text = CHANGELOG.read_text()
    items = parse(text)
    named = [i for i in items if re.search(r"java/[\w/-]+|`\w+\.ql`", i["text"])]
    rows = []
    for ver, frag, label, note in FIXES:
        hit = [i for i in items if i["version"] == ver and frag in i["text"]]
        assert len(hit) == 1, (ver, frag, len(hit))
        rows.append({"version": ver, "label": label, "note": note,
                     "merged": frag in MERGED, "text": hit[0]["text"]})
    fixes = [r for r in rows if not r["merged"]]
    count = lambda lab: sum(r["label"] == lab for r in fixes)
    funnel = {
        "versions": len(re.findall(r"^## ", text, flags=re.M)),
        "bullets": len(items),
        "bullets_naming_a_query": len(named),
        "fp_narrowing_security_fixes": len(fixes),
        "IM": count("IM"), "MO": count("MO"), "other": count("other"),
    }
    json.dump({"funnel": funnel, "fixes": rows}, open(OUT_DIR / "im_changelog_funnel.json", "w"), indent=1)
    print(json.dumps(funnel, indent=1))


if __name__ == "__main__":
    main()
