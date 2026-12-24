"""CodeQL rule-doc scraper: parses query metadata (.ql) + help (.qhelp) from github/codeql."""
from __future__ import annotations
import re
from typing import Dict, Optional

from .base import BaseDocScraper, norm_cwe, strip_tags

RAW = "https://raw.githubusercontent.com/github/codeql/{ref}/{path}"


def _f(pat: str, s: str) -> str:
    m = re.search(pat, s, re.S)
    return m.group(1) if m else ""


class CodeQLDocScraper(BaseDocScraper):
    tool_name = "codeql"

    def _parse_ql(self, text: str) -> Dict[str, str]:
        m = re.search(r"/\*\*(.*?)\*/", text, re.S)
        if not m:
            return {}
        body = "\n".join(re.sub(r"^\s*\*\s?", "", ln) for ln in m.group(1).splitlines())

        def tag(name: str, multi: bool = False) -> str:
            if multi:
                mm = re.search(rf"@{name}\s+(.*?)(?=\n@|\Z)", body, re.S)
                return re.sub(r"\s+", " ", mm.group(1)).strip() if mm else ""
            mm = re.search(rf"@{name}[ \t]+(.*)", body)
            return mm.group(1).strip() if mm else ""

        return {
            "id": tag("id"), "name": tag("name", True), "description": tag("description", True),
            "kind": tag("kind"), "severity": tag(r"problem\.severity"),
            "security_severity": tag("security-severity"), "precision": tag("precision"),
            "tags": tag("tags", True),
        }

    def scrape(self, limit: Optional[int] = None, lang: str = "java", ref: str = "main",
               path: Optional[str] = None, **kw) -> Dict:
        path = path or f"{lang}/ql/src/Security"
        rules: Dict[str, Dict] = {}
        for p in self.gh_walk("github", "codeql", ref, path, ".ql", limit):
            try:
                ql = self.get(RAW.format(ref=ref, path=p))
            except Exception:
                continue
            meta = self._parse_ql(ql)
            rid = meta.get("id")
            if not rid:
                continue
            tags = meta.get("tags", "").split()
            cwe_ids = list(dict.fromkeys(norm_cwe(t) for t in tags if "cwe-" in t.lower()))
            overview = recommendation = ""
            try:
                qh = self.get(RAW.format(ref=ref, path=re.sub(r"\.ql$", ".qhelp", p)))
                overview = strip_tags(_f(r"<overview>(.*?)</overview>", qh))
                recommendation = strip_tags(_f(r"<recommendation>(.*?)</recommendation>", qh))
            except Exception:
                pass
            body = ql[ql.find("*/") + 2:].strip() if "*/" in ql else ql
            r = self.make_rule(
                rid, meta.get("name", rid), meta.get("description") or overview,
                cwe_ids=[c for c in cwe_ids if c], severity=meta.get("severity", ""),
                precision=meta.get("precision", ""), kind=meta.get("kind", ""), tags=tags,
                vuln_type=meta.get("name", ""), doc_recommendation=recommendation or overview,
                analysis_type="taint", query_code=body[:4000],
                references=[f"https://github.com/github/codeql/blob/{ref}/{p}"],
                source_url=f"https://github.com/github/codeql/blob/{ref}/{p}",
                extra_meta={"security_severity": meta.get("security_severity", "")},
            )
            r["query_path"] = p
            rules[rid] = r
        return self.build_kb(rules, tool_version=ref)
