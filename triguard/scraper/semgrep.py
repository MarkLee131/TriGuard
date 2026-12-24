"""Semgrep rule-doc scraper: registry YAML from semgrep/semgrep-rules."""
from __future__ import annotations
import re
from typing import Dict, Optional

import yaml

from .base import BaseDocScraper, norm_cwe

RAW = "https://raw.githubusercontent.com/semgrep/semgrep-rules/{ref}/{path}"


class SemgrepDocScraper(BaseDocScraper):
    tool_name = "semgrep"

    def scrape(self, limit: Optional[int] = None, lang: str = "java", ref: str = "develop",
               path: Optional[str] = None, security_only: bool = True, **kw) -> Dict:
        # Default to the language's security rules; pass --path to broaden (e.g. "java").
        path = path or f"{lang}/lang/security"
        rules: Dict[str, Dict] = {}
        for p in self.gh_walk("semgrep", "semgrep-rules", ref, path, ".yaml", limit):
            if limit and len(rules) >= limit:
                break
            try:
                doc = yaml.safe_load(self.get(RAW.format(ref=ref, path=p)))
            except Exception:
                continue
            for rule in (doc or {}).get("rules", []) or []:
                if limit and len(rules) >= limit:
                    break
                rid = rule.get("id")
                if not rid:
                    continue
                md = rule.get("metadata", {}) or {}
                if security_only and md.get("category") != "security" and not md.get("cwe"):
                    continue
                cwe_raw = md.get("cwe") or []
                if isinstance(cwe_raw, str):
                    cwe_raw = [cwe_raw]
                cwe_ids, inline = [], {}
                for c in cwe_raw:
                    cid = norm_cwe(c)
                    if not cid:
                        continue
                    cwe_ids.append(cid)
                    nm = re.sub(r"^CWE-\d+:\s*", "", str(c)).strip()
                    if nm and nm != str(c):
                        inline[cid] = nm
                refs = md.get("references") or []
                if isinstance(refs, str):
                    refs = [refs]
                msg = re.sub(r"\s+", " ", str(rule.get("message", ""))).strip()
                patterns = {k: rule[k] for k in rule if k.startswith("pattern")}
                cwe_ids = list(dict.fromkeys(cwe_ids))
                r = self.make_rule(
                    rid, rid.replace("-", " ").replace("_", " ").title(), msg,
                    cwe_ids=cwe_ids, severity=str(rule.get("severity", "")),
                    tags=[t for t in ([md.get("category")] + list(md.get("owasp") or [])) if t],
                    vuln_type=(inline.get(cwe_ids[0]) if cwe_ids else "") or md.get("category", ""),
                    doc_recommendation=msg, analysis_type="pattern",
                    query_code=yaml.safe_dump(patterns, sort_keys=False)[:4000],
                    references=refs, inline_cwe_names=inline,
                    source_url=f"https://github.com/semgrep/semgrep-rules/blob/{ref}/{p}",
                    extra_meta={"languages": rule.get("languages", []), "owasp": md.get("owasp", [])},
                )
                rules[rid] = r
        return self.build_kb(rules, tool_version=ref)
