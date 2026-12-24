"""
I-M Analysis Cache

Caches Intent-Mechanism analysis results for rule reuse.
Since I (Intent) and M (Mechanism) are rule-level properties,
the I-M consistency analysis can be reused across alerts with the same rule_id.

Two levels of caching:
1. Session-level (in-memory): Reuse within same SARIF report processing
2. Persistent (file-based): Reuse across sessions (optional)
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
from threading import Lock


@dataclass
class IMAnalysisResult:
    """Cached I-M analysis result for a rule"""
    rule_id: str

    # Intent information
    intent: Dict[str, Any]  # CWE, description, threat model

    # Mechanism information
    mechanism: Dict[str, Any]  # sources, sinks, sanitizers, query logic

    # I-M consistency analysis
    im_consistent: bool
    im_issues: list
    im_evidence: list

    # Metadata
    analyzed_by: str  # model name
    timestamp: str
    cache_version: str = "1.0"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IMAnalysisResult":
        return cls(**data)


class IMCache:
    """
    Cache for I-M (Intent-Mechanism) analysis results.

    Usage:
        cache = IMCache(persistent=True, cache_dir="./cache")

        # Check if cached
        if cache.has(rule_id):
            im_result = cache.get(rule_id)
        else:
            # Analyze and cache
            im_result = analyze_im(rule_id)
            cache.put(rule_id, im_result)
    """

    CACHE_FILENAME = "im_analysis_cache.json"

    def __init__(
        self,
        persistent: bool = False,
        cache_dir: Optional[str] = None,
        model: str = ""
    ):
        """
        Initialize I-M cache.

        Args:
            persistent: If True, cache is saved to disk and survives sessions
            cache_dir: Directory for persistent cache file
            model: Model name used for analysis (for cache invalidation)
        """
        self.persistent = persistent
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.model = model

        # In-memory cache: Dict[rule_id, IMAnalysisResult]
        self._cache: Dict[str, IMAnalysisResult] = {}
        self._lock = Lock()

        # Statistics
        self.hits = 0
        self.misses = 0

        # Load persistent cache if enabled
        if self.persistent and self.cache_dir:
            self._load_persistent_cache()

    def _get_cache_file(self) -> Path:
        """Get path to persistent cache file"""
        if self.cache_dir:
            return self.cache_dir / self.CACHE_FILENAME
        return Path.cwd() / self.CACHE_FILENAME

    def _load_persistent_cache(self):
        """Load cache from disk"""
        cache_file = self._get_cache_file()
        if cache_file.exists():
            try:
                with open(cache_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for rule_id, item in data.get("cache", {}).items():
                        try:
                            self._cache[rule_id] = IMAnalysisResult.from_dict(item)
                        except (TypeError, KeyError):
                            # Skip invalid cache entries
                            pass
            except (json.JSONDecodeError, IOError):
                # Start with empty cache if file is corrupted
                self._cache = {}

    def _save_persistent_cache(self):
        """Save cache to disk"""
        if not self.persistent or not self.cache_dir:
            return

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        cache_file = self._get_cache_file()

        data = {
            "version": "1.0",
            "updated_at": datetime.now().isoformat(),
            "model": self.model,
            "cache": {
                rule_id: result.to_dict()
                for rule_id, result in self._cache.items()
            }
        }

        with open(cache_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def has(self, rule_id: str) -> bool:
        """Check if rule_id has cached I-M analysis (tracks hit/miss stats)"""
        with self._lock:
            exists = rule_id in self._cache
            if exists:
                self.hits += 1
            else:
                self.misses += 1
            return exists

    def get(self, rule_id: str) -> Optional[IMAnalysisResult]:
        """
        Get cached I-M analysis for rule_id.

        Note: Does NOT update hit/miss stats (use has() for tracking).

        Returns:
            IMAnalysisResult if cached, None otherwise
        """
        with self._lock:
            return self._cache.get(rule_id)

    def get_inconsistent_rules(self) -> List[str]:
        """Return rule_ids whose cached I-M analysis is inconsistent.

        These seed the I-M half of the rule-defect set G: I-M is
        rule-level, so one inconsistent verdict marks the rule a defect regardless of
        any individual warning's verdict.
        """
        with self._lock:
            return sorted(rid for rid, r in self._cache.items() if not r.im_consistent)

    def put(
        self,
        rule_id: str,
        intent: Dict[str, Any],
        mechanism: Dict[str, Any],
        im_consistent: bool,
        im_issues: list,
        im_evidence: list
    ) -> IMAnalysisResult:
        """
        Store I-M analysis result in cache.

        Args:
            rule_id: Rule identifier
            intent: Intent information dict
            mechanism: Mechanism information dict
            im_consistent: Whether I-M is consistent
            im_issues: List of I-M inconsistency issues
            im_evidence: List of evidence items

        Returns:
            The cached IMAnalysisResult
        """
        result = IMAnalysisResult(
            rule_id=rule_id,
            intent=intent,
            mechanism=mechanism,
            im_consistent=im_consistent,
            im_issues=im_issues,
            im_evidence=im_evidence,
            analyzed_by=self.model,
            timestamp=datetime.now().isoformat()
        )

        with self._lock:
            self._cache[rule_id] = result

            # Save to disk if persistent
            if self.persistent:
                self._save_persistent_cache()

        return result

    def clear(self):
        """Clear all cached entries"""
        with self._lock:
            self._cache.clear()
            self.hits = 0
            self.misses = 0

            # Remove persistent cache file
            if self.persistent:
                cache_file = self._get_cache_file()
                if cache_file.exists():
                    cache_file.unlink()

    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        with self._lock:
            total = self.hits + self.misses
            hit_rate = self.hits / total if total > 0 else 0
            return {
                "cached_rules": len(self._cache),
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate": round(hit_rate, 3),
                "persistent": self.persistent
            }

    def to_prompt_context(self, rule_id: str) -> Optional[str]:
        """
        Convert cached I-M analysis to prompt context for agent.

        Returns:
            Formatted string for injection into agent prompt, or None if not cached
        """
        result = self.get(rule_id)
        if not result:
            return None

        # Format for prompt injection
        context = f"""<cached_im_analysis>
<rule_id>{result.rule_id}</rule_id>

<intent>
{json.dumps(result.intent, indent=2, ensure_ascii=False)}
</intent>

<mechanism>
{json.dumps(result.mechanism, indent=2, ensure_ascii=False)}
</mechanism>

<im_consistency>
  <consistent>{str(result.im_consistent).lower()}</consistent>
  <issues>
    {"".join(f"<issue>{issue}</issue>" for issue in result.im_issues) if result.im_issues else "<issue>None</issue>"}
  </issues>
  <evidence>
    {"".join(f"<item>{item}</item>" for item in result.im_evidence) if result.im_evidence else "<item>None</item>"}
  </evidence>
</im_consistency>

<note>I-M analysis is pre-computed and cached. Focus on M-O and I-O analysis for this specific alert.</note>
</cached_im_analysis>"""

        return context


# Convenience function for creating appropriate cache
def create_im_cache(
    persistent: bool = False,
    cache_dir: Optional[str] = None,
    model: str = ""
) -> IMCache:
    """
    Create an I-M cache instance.

    Args:
        persistent: If True, cache survives across sessions
        cache_dir: Directory for persistent cache
        model: Model name for cache metadata

    Returns:
        IMCache instance
    """
    return IMCache(
        persistent=persistent,
        cache_dir=cache_dir,
        model=model
    )
