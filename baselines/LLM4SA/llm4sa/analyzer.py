"""
LLM4SA Analyzer - Core analysis logic.

Implements the LLM4SA approach: multi-sampling with majority voting.
"""

import logging
from typing import List, Tuple, Optional
from dataclasses import dataclass

from .llm import LLMClient
from .prompts import get_system_prompt, format_user_prompt
from .adapter import Alert

logger = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    """Result of analyzing a single alert."""
    alert: Alert
    verdict: str  # "TP", "FP", "UNKNOWN"
    raw_responses: List[str]
    votes: dict  # {"tp": n, "fp": n, "unknown": n}
    total_tokens: int


class LLM4SAAnalyzer:
    """
    LLM4SA analyzer using majority voting.

    The original LLM4SA uses n=7 samples and majority voting.
    """

    def __init__(
        self,
        llm_client: LLMClient,
        n_samples: int = 7,
        temperature: float = 0.7,
    ):
        """
        Initialize analyzer.

        Args:
            llm_client: LLM client for API calls
            n_samples: Number of samples for voting (default 7 per paper)
            temperature: Sampling temperature
        """
        self.llm = llm_client
        self.n_samples = n_samples
        self.temperature = temperature

    def analyze(
        self,
        alert: Alert,
        code_snippet: str,
        bug_report: str,
    ) -> AnalysisResult:
        """
        Analyze a single alert using LLM4SA approach.

        Args:
            alert: The SAST alert
            code_snippet: Code context around alert
            bug_report: Formatted bug report JSON

        Returns:
            AnalysisResult with verdict and details
        """
        # Build messages
        system_prompt = get_system_prompt(alert.category)
        user_prompt = format_user_prompt(bug_report, code_snippet)

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        # Query LLM with multiple samples
        try:
            responses, total_tokens = self.llm.query(
                messages=messages,
                n_choices=self.n_samples,
                temperature=self.temperature,
            )
        except Exception as e:
            logger.error(f"LLM query failed for {alert.test_name}: {e}")
            return AnalysisResult(
                alert=alert,
                verdict="UNKNOWN",
                raw_responses=[],
                votes={"tp": 0, "fp": 0, "unknown": 0},
                total_tokens=0,
            )

        # Parse responses and vote
        votes = {"tp": 0, "fp": 0, "unknown": 0}
        for response in responses:
            vote = self._parse_verdict(response)
            votes[vote] += 1

        # Determine final verdict by majority
        verdict = self._majority_vote(votes)

        return AnalysisResult(
            alert=alert,
            verdict=verdict,
            raw_responses=responses,
            votes=votes,
            total_tokens=total_tokens,
        )

    def _parse_verdict(self, response: str) -> str:
        """
        Parse verdict from LLM response.

        Looks for markers: @@@ real bug @@@, @@@ false alarm @@@, @@@ unknown @@@
        """
        response_lower = response.lower()

        # Check last few lines for the verdict marker
        lines = response_lower.strip().split('\n')
        last_lines = '\n'.join(lines[-5:]) if len(lines) >= 5 else response_lower

        if '@@@ real bug @@@' in last_lines or 'real bug' in last_lines:
            return "tp"
        elif '@@@ false alarm @@@' in last_lines or 'false alarm' in last_lines:
            return "fp"
        elif '@@@ unknown @@@' in last_lines:
            return "unknown"

        if '@@@ real bug @@@' in response_lower:
            return "tp"
        elif '@@@ false alarm @@@' in response_lower:
            return "fp"

        return "unknown"

    def _majority_vote(self, votes: dict) -> str:
        """
        Determine verdict by majority voting.

        Original LLM4SA logic (from inspector.py):
            confident_value = n_choices/2 + 1
            if TP_num >= confident_value: "real bug"
            elif FP_num >= confident_value: "false alarm"
            else: "unknown"
        """
        threshold = self.n_samples // 2 + 1

        # Standard majority voting (original LLM4SA)
        if votes["tp"] >= threshold:
            return "TP"
        elif votes["fp"] >= threshold:
            return "FP"
        else:
            return "UNKNOWN"

    def analyze_batch(
        self,
        cases: List[Tuple[Alert, str, str]],
        verbose: bool = False,
    ) -> List[AnalysisResult]:
        """
        Analyze multiple alerts.

        Args:
            cases: List of (alert, code_snippet, bug_report) tuples
            verbose: Print progress

        Returns:
            List of AnalysisResults
        """
        results = []
        total = len(cases)

        for i, (alert, code_snippet, bug_report) in enumerate(cases):
            if verbose:
                logger.info(f"Analyzing {i+1}/{total}: {alert.test_name}")

            result = self.analyze(alert, code_snippet, bug_report)
            results.append(result)

            if verbose:
                logger.info(f"  -> {result.verdict} (votes: {result.votes})")

        return results
