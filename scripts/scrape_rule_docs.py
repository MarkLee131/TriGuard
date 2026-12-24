#!/usr/bin/env python3
"""Scrape a SAST tool's rule documentation into the TriGuard KB schema.

Automates the collection of the rule context (D).

Examples:
  python scripts/scrape_rule_docs.py --tool codeql   --lang java --limit 5
  python scripts/scrape_rule_docs.py --tool semgrep  --lang java
  python scripts/scrape_rule_docs.py --tool spotbugs

A GITHUB_TOKEN env var raises the GitHub API rate limit (recommended for a full scrape).
"""
import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from triguard.scraper import get_scraper, SCRAPERS


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, choices=sorted(SCRAPERS))
    ap.add_argument("--limit", type=int, default=None, help="cap number of rules (for testing)")
    ap.add_argument("--lang", default="java", help="target language (codeql/semgrep)")
    ap.add_argument("--ref", default=None, help="git ref/branch override")
    ap.add_argument("--path", default=None, help="repo subpath override (broaden/narrow scope)")
    ap.add_argument("--all", action="store_true", help="include non-security rules (semgrep/spotbugs)")
    ap.add_argument("--cache-dir", default=None, help="disk cache dir for fetched docs")
    ap.add_argument("--out", default=None,
                    help="output JSON (default: tools-data/<tool>/<tool>-rules-scraped.json)")
    args = ap.parse_args()

    scraper = get_scraper(args.tool, cache_dir=args.cache_dir)
    kwargs = {"limit": args.limit, "lang": args.lang}
    if args.ref:
        kwargs["ref"] = args.ref
    if args.path:
        kwargs["path"] = args.path
    if args.tool in ("semgrep", "spotbugs"):
        kwargs["security_only"] = not args.all

    print(f"[scrape] {args.tool}: fetching rule docs (limit={args.limit})...", file=sys.stderr)
    kb = scraper.scrape(**kwargs)

    out = Path(args.out) if args.out else PROJECT_ROOT / "tools-data" / args.tool / f"{args.tool}-rules-scraped.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(kb, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[scrape] {len(kb['rules'])} rules, {len(kb['cwe_index'])} CWE entries -> {out}")
    # Show a couple of sample rule ids
    for rid in list(kb["rules"])[:3]:
        r = kb["rules"][rid]
        print(f"    - {rid}  cwe={r['metadata'].get('cwe_ids')}  ({r['name'][:50]})")


if __name__ == "__main__":
    main()
