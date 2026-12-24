"""Rule-documentation scrapers.

Automate collection of a SAST tool's rule documentation into the standardized TriGuard
knowledge base (tools-data/RULE_KB_SCHEMA.md), removing the need to hand-assemble rule
context. Run via scripts/scrape_rule_docs.py.
"""
from .base import BaseDocScraper
from .codeql import CodeQLDocScraper
from .semgrep import SemgrepDocScraper
from .spotbugs import SpotBugsDocScraper

SCRAPERS = {
    "codeql": CodeQLDocScraper,
    "semgrep": SemgrepDocScraper,
    "spotbugs": SpotBugsDocScraper,
}


def get_scraper(tool: str, **kwargs) -> BaseDocScraper:
    if tool not in SCRAPERS:
        raise ValueError(f"unknown tool {tool!r}; available: {sorted(SCRAPERS)}")
    return SCRAPERS[tool](**kwargs)


__all__ = ["BaseDocScraper", "SCRAPERS", "get_scraper",
           "CodeQLDocScraper", "SemgrepDocScraper", "SpotBugsDocScraper"]
