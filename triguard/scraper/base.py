"""Base for rule-documentation scrapers.

Automates collection of a SAST tool's rule documentation and emits the standardized
TriGuard knowledge base (see tools-data/RULE_KB_SCHEMA.md).
Concrete scrapers: CodeQL, Semgrep, SpotBugs.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, List, Optional, Any

import requests

_REPO_ROOT = Path(__file__).resolve().parents[2]
# Reuse the curated MITRE cwe_index already shipped, to enrich cwe_details offline.
_CWE_SRC = _REPO_ROOT / "tools-data" / "codeql" / "codeql-java-rules-full.json"


def _load_cwe_lookup() -> Dict[str, Dict]:
    try:
        return json.loads(_CWE_SRC.read_text(encoding="utf-8")).get("cwe_index", {})
    except Exception:
        return {}


def norm_cwe(raw: str) -> str:
    """'external/cwe/cwe-089' | 'CWE-89: ...' | '89' -> 'CWE-89'."""
    m = re.search(r"(\d+)", str(raw))
    return f"CWE-{int(m.group(1))}" if m else ""


def strip_tags(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", text).strip()


class BaseDocScraper(ABC):
    """Fetch + parse a tool's rule docs into the standard KB dict."""

    tool_name: str = "base"

    def __init__(self, cache_dir: Optional[str] = None, github_token: Optional[str] = None, timeout: int = 30):
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "TriGuard-doc-scraper"
        tok = github_token or os.environ.get("GITHUB_TOKEN")
        if tok:
            self.session.headers["Authorization"] = f"Bearer {tok}"
        self.timeout = timeout
        self.cache = Path(cache_dir) if cache_dir else None
        if self.cache:
            self.cache.mkdir(parents=True, exist_ok=True)
        self._cwe = _load_cwe_lookup()

    # ----- HTTP (with optional disk cache; raw.githubusercontent does not hit API limits) -----
    def get(self, url: str, as_json: bool = False, params: Optional[Dict] = None) -> Any:
        key = None
        if self.cache:
            key = self.cache / (hashlib.sha1((url + json.dumps(params or {})).encode()).hexdigest()
                                + (".json" if as_json else ".txt"))
            if key.exists():
                raw = key.read_text(encoding="utf-8")
                return json.loads(raw) if as_json else raw
        r = self.session.get(url, params=params, timeout=self.timeout)
        r.raise_for_status()
        out = r.text
        if key:
            key.write_text(out, encoding="utf-8")
        return json.loads(out) if as_json else out

    def gh_walk(self, owner: str, repo: str, ref: str, path: str, suffix: str,
                limit: Optional[int] = None, _acc: Optional[List[str]] = None) -> List[str]:
        """DFS the GitHub contents API for files ending in `suffix` (stops at `limit`)."""
        acc = _acc if _acc is not None else []
        url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
        for it in self.get(url, as_json=True, params={"ref": ref}):
            if limit and len(acc) >= limit:
                break
            if it["type"] == "file" and it["name"].endswith(suffix):
                acc.append(it["path"])
            elif it["type"] == "dir":
                self.gh_walk(owner, repo, ref, it["path"], suffix, limit, acc)
        return acc

    # ----- KB construction -----
    def cwe_details(self, cwe_ids: List[str], inline_names: Optional[Dict[str, str]] = None) -> List[Dict]:
        out = []
        for cid in cwe_ids:
            e = self._cwe.get(cid, {})
            out.append({
                "cwe_id": cid,
                "name": e.get("name") or (inline_names or {}).get(cid, ""),
                "description": e.get("description", ""),
                "potential_mitigations": e.get("potential_mitigations", ""),
                "common_consequences": e.get("common_consequences", ""),
            })
        return out

    def make_rule(self, rule_id: str, name: str, description: str, *,
                  cwe_ids: Optional[List[str]] = None, severity: str = "", precision: str = "",
                  kind: str = "", tags: Optional[List[str]] = None, vuln_type: str = "",
                  doc_recommendation: str = "", analysis_type: str = "", query_code: str = "",
                  taint_config: Optional[Dict] = None, references: Optional[List[str]] = None,
                  extra_meta: Optional[Dict] = None, inline_cwe_names: Optional[Dict] = None,
                  source_url: str = "") -> Dict:
        cwe_ids = [c for c in (cwe_ids or []) if c]
        meta: Dict[str, Any] = {"severity": severity, "precision": precision, "kind": kind,
                                "cwe_ids": cwe_ids, "tags": tags or []}
        if references:
            meta["references"] = references
        if source_url:
            meta["source_url"] = source_url
        if extra_meta:
            meta.update(extra_meta)
        return {
            "rule_id": rule_id,
            "name": name,
            "description": description,
            "metadata": meta,
            "intention": {
                "vulnerability_type": vuln_type or name,
                "cwe_details": self.cwe_details(cwe_ids, inline_cwe_names),
                "doc_recommendation": doc_recommendation,
            },
            "mechanism": {
                "analysis_type": analysis_type,
                "query_code": query_code,
                "taint_config": taint_config or {},
            },
        }

    def build_kb(self, rules: Dict[str, Dict], tool_version: str = "") -> Dict:
        used = sorted({c for r in rules.values() for c in r["metadata"].get("cwe_ids", [])})
        cwe_index = {c: self._cwe[c] for c in used if c in self._cwe}
        return {
            "version": "1.0.0",
            "tool": {"name": self.tool_name, "version": tool_version},
            "cwe_index": cwe_index,
            "rules": rules,
        }

    @abstractmethod
    def scrape(self, limit: Optional[int] = None, **kwargs) -> Dict:
        """Fetch + parse rule docs -> KB dict {version, tool, cwe_index, rules}."""
        raise NotImplementedError
