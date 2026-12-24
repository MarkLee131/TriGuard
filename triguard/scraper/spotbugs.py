"""SpotBugs rule-doc scraper: bug-pattern metadata (findbugs.xml + messages.xml)."""
from __future__ import annotations
import re
from typing import Dict, Optional

from .base import BaseDocScraper, norm_cwe, strip_tags

FINDBUGS = "https://raw.githubusercontent.com/spotbugs/spotbugs/{ref}/spotbugs/etc/findbugs.xml"
MESSAGES = "https://raw.githubusercontent.com/spotbugs/spotbugs/{ref}/spotbugs/etc/messages.xml"
SEC_CATS = {"SECURITY", "MALICIOUS_CODE"}


def _f(pat: str, s: str) -> str:
    m = re.search(pat, s, re.S)
    return m.group(1) if m else ""


class SpotBugsDocScraper(BaseDocScraper):
    tool_name = "spotbugs"

    def scrape(self, limit: Optional[int] = None, ref: str = "master",
               security_only: bool = True, **kw) -> Dict:
        findbugs = self.get(FINDBUGS.format(ref=ref))
        messages = self.get(MESSAGES.format(ref=ref))

        # findbugs.xml: bug-pattern type -> (category, cweid)
        info: Dict[str, tuple] = {}
        for m in re.finditer(r"<BugPattern\b([^>]*?)/?>", findbugs):
            a = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
            if a.get("type"):
                info[a["type"]] = (a.get("category", ""), a.get("cweid", ""))

        rules: Dict[str, Dict] = {}
        for m in re.finditer(r'<BugPattern\s+type="([^"]+)"\s*>(.*?)</BugPattern>', messages, re.S):
            if limit and len(rules) >= limit:
                break
            typ, b = m.group(1), m.group(2)
            short = strip_tags(_f(r"<ShortDescription>(.*?)</ShortDescription>", b))
            details = _f(r"<Details>\s*<!\[CDATA\[(.*?)\]\]>", b) or _f(r"<Details>(.*?)</Details>", b)
            category, cweid = info.get(typ, ("", ""))
            cwe_ids, inline = ([norm_cwe(cweid)] if cweid else []), {}
            for lm in re.finditer(r"definitions/(\d+)\.html[^>]*>\s*([^<]*)", details):
                cid = norm_cwe(lm.group(1))
                cwe_ids.append(cid)
                nm = re.sub(r"^CWE-\d+:\s*", "", lm.group(2)).strip()
                if nm:
                    inline[cid] = nm
            cwe_ids = list(dict.fromkeys(c for c in cwe_ids if c))
            if security_only and category not in SEC_CATS and not cwe_ids:
                continue
            desc = (short + (". " + strip_tags(details) if details else "")).strip()
            r = self.make_rule(
                typ, short or typ, desc, cwe_ids=cwe_ids,
                tags=[category] if category else [],
                vuln_type=(inline.get(cwe_ids[0]) if cwe_ids else "") or category,
                doc_recommendation=strip_tags(details), analysis_type="semantic",
                inline_cwe_names=inline,
                source_url="https://spotbugs.readthedocs.io/en/latest/bugDescriptions.html",
                extra_meta={"category": category},
            )
            rules[typ] = r
        return self.build_kb(rules, tool_version=ref)
