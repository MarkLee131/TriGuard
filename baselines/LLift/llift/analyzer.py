"""
LLift Two-Phase Analyzer for Java Web Security.

Implements the LLift approach:
- Phase 1 (Preprocess): Identify sanitizers and security checks
- Phase 2 (Analyze): Determine if sanitization is effective
- Supports multi-turn dialogue for clarification
"""

import os
import json
import logging
import time
from typing import List, Dict, Tuple, Optional, Any
from dataclasses import dataclass
from openai import OpenAI

from .prompts import PreprocessPrompt, AnalyzePrompt, get_vuln_context
from .llm import get_api_key

logger = logging.getLogger(__name__)


@dataclass
class Alert:
    """SAST alert from CodeQL."""
    test_name: str
    rule_id: str
    file_path: str
    line_number: int
    message: str
    category: str
    dataflow: List[Dict]


@dataclass
class PreprocessResult:
    """Result from Phase 1 (Preprocess)."""
    sanitizer: Optional[str]
    tainted_var: Optional[str]
    security_check: Optional[str]
    sink: Optional[str]
    effective: Optional[bool]
    reason: str
    raw_response: str


@dataclass
class AnalysisResult:
    """Final analysis result from Phase 2."""
    alert: Alert
    verdict: str  # "TP", "FP", "UNKNOWN"
    confidence: str
    preprocess: PreprocessResult
    sanitization_status: str  # "must_sanitize", "may_sanitize", "not_sanitized"
    reason: str
    total_tokens: int
    dialog_turns: int
    raw_response: str = ""


class LLiftAnalyzer:
    """
    LLift-style two-phase analyzer for Java web security.

    Phase 1: Identify sanitizers and security checks
    Phase 2: Determine effective sanitization with multi-turn dialogue
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: str = "gpt-4o",
        max_dialog_turns: int = 3,
        env_file: Optional[str] = None,
    ):
        """
        Initialize LLift analyzer.

        Args:
            api_key: OpenAI API key (loads from .api_key.env if not provided)
            base_url: API base URL (defaults to OPENAI_BASE_URL env var or OpenAI default)
            model: Model to use
            max_dialog_turns: Maximum dialogue turns in Phase 2
            env_file: Optional path to .api_key.env file
        """
        # Load API key: explicit > .api_key.env > environment variable
        if api_key is None:
            api_key = get_api_key("openai", env_file)
        if api_key is None:
            api_key = os.environ.get("OPENAI_API_KEY")

        self.api_key = api_key
        self.base_url = base_url or os.environ.get("OPENAI_BASE_URL")
        self.model = model
        self.max_dialog_turns = max_dialog_turns

        if not self.api_key:
            raise ValueError(
                "API key not found. Please either:\n"
                "1. Set OPENAI_API_KEY in .api_key.env file\n"
                "2. Set OPENAI_API_KEY environment variable\n"
                "3. Pass api_key parameter explicitly"
            )

        self.client = OpenAI(
            api_key=self.api_key,
            base_url=self.base_url,
        )

    def _call_llm(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = 2048,
        temperature: float = 0.7,
    ) -> Tuple[str, int]:
        """Call LLM API with retry logic."""
        # Newer models (gpt-5-*, o1-*, o3-*) use max_completion_tokens and don't support temperature
        use_new_api = self.model.startswith("gpt-5") or self.model.startswith("o1") or self.model.startswith("o3")

        for attempt in range(3):
            try:
                if use_new_api:
                    # gpt-5-mini only supports temperature=1 (default), so we don't pass it
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=messages,
                        max_completion_tokens=max_tokens,
                    )
                else:
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=messages,
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
                content = response.choices[0].message.content
                tokens = response.usage.total_tokens if response.usage else 0
                return content, tokens
            except Exception as e:
                logger.warning(f"API error (attempt {attempt + 1}): {e}")
                if attempt < 2:
                    time.sleep((attempt + 1) * 2)
                else:
                    raise
        return "", 0

    def _parse_json(self, text: str) -> Optional[Dict]:
        """Return the first non-empty JSON object in the response, with its nested objects."""
        decoder = json.JSONDecoder(strict=False)
        pos = text.find('{')
        while pos != -1:
            try:
                parsed, _ = decoder.raw_decode(text, pos)
                if parsed:
                    return parsed
            except json.JSONDecodeError:
                pass
            pos = text.find('{', pos + 1)
        return None

    def phase1_preprocess(
        self,
        alert: Alert,
        code_context: str,
    ) -> Tuple[PreprocessResult, int]:
        """
        Phase 1: Identify sanitizers and security checks.

        Args:
            alert: The SAST alert
            code_context: Code snippet around the alert

        Returns:
            Tuple of (PreprocessResult, tokens_used)
        """
        vuln_context = get_vuln_context(alert.category)

        # Build initial message
        user_message = f"""
Vulnerability Type: {alert.category.upper()}
{vuln_context}

Alert Location: {alert.file_path}:{alert.line_number}
Alert Message: {alert.message}

Code Context:
```java
{code_context}
```

Identify the sanitization functions and security checks for the tainted data.
"""

        messages = [
            {"role": "system", "content": PreprocessPrompt.system},
            {"role": "user", "content": user_message},
        ]

        total_tokens = 0

        # First response
        response1, tokens1 = self._call_llm(messages)
        total_tokens += tokens1
        logger.debug(f"Preprocess response 1: {response1[:200]}...")

        # Continue for refinement
        messages.extend([
            {"role": "assistant", "content": response1},
            {"role": "user", "content": PreprocessPrompt.continue_text},
        ])

        response2, tokens2 = self._call_llm(messages)
        total_tokens += tokens2
        logger.debug(f"Preprocess response 2: {response2[:200]}...")

        # Get JSON output
        messages.extend([
            {"role": "assistant", "content": response2},
            {"role": "user", "content": PreprocessPrompt.json_gen},
        ])

        response3, tokens3 = self._call_llm(messages, temperature=0.3)
        total_tokens += tokens3

        # Parse result
        parsed = self._parse_json(response3)

        if parsed:
            result = PreprocessResult(
                sanitizer=parsed.get("sanitizer") or parsed.get("sanitizers"),
                tainted_var=parsed.get("tainted_var"),
                security_check=parsed.get("security_check"),
                sink=parsed.get("sink"),
                effective=parsed.get("effective"),
                reason=parsed.get("reason", ""),
                raw_response=response3,
            )
        else:
            result = PreprocessResult(
                sanitizer=None,
                tainted_var=None,
                security_check=None,
                sink=None,
                effective=None,
                reason="Failed to parse preprocess result",
                raw_response=response3,
            )

        return result, total_tokens

    def phase2_analyze(
        self,
        alert: Alert,
        preprocess: PreprocessResult,
        code_context: str,
    ) -> Tuple[Dict, int, int]:
        """
        Phase 2: Determine if sanitization is effective.

        Supports multi-turn dialogue for clarification.

        Args:
            alert: The SAST alert
            preprocess: Result from Phase 1
            code_context: Code snippet

        Returns:
            Tuple of (result_dict, tokens_used, dialog_turns)
        """
        vuln_context = get_vuln_context(alert.category)

        # Build context from preprocess
        preprocess_info = f"""
Sanitizer: {preprocess.sanitizer or 'None identified'}
Tainted Variable: {preprocess.tainted_var or 'Unknown'}
Security Check: {preprocess.security_check or 'None'}
Sink: {preprocess.sink or 'Unknown'}
Initial Assessment: {'Effective' if preprocess.effective else 'Not effective' if preprocess.effective is False else 'Unknown'}
Reason: {preprocess.reason}
"""

        user_message = f"""
Vulnerability Type: {alert.category.upper()}
{vuln_context}

Preprocess Results:
{preprocess_info}

Code Context:
```java
{code_context}
```

Determine if the tainted data is effectively sanitized before reaching the sink.
"""

        messages = [
            {"role": "system", "content": AnalyzePrompt.system},
            {"role": "user", "content": user_message},
        ]

        total_tokens = 0
        dialog_turns = 0

        # Main analysis
        response, tokens = self._call_llm(messages)
        total_tokens += tokens
        dialog_turns += 1

        messages.append({"role": "assistant", "content": response})

        # Multi-turn dialogue loop
        for turn in range(self.max_dialog_turns):
            parsed = self._parse_json(response)

            if parsed and parsed.get("ret") == "need_more_info":
                clarification = "I don't have additional function definitions available. " \
                               "Please proceed with your analysis based on the code context provided. " \
                               "If a function's behavior is unclear, make reasonable assumptions based on its name and usage."

                messages.append({"role": "user", "content": clarification})
                response, tokens = self._call_llm(messages)
                total_tokens += tokens
                dialog_turns += 1
                messages.append({"role": "assistant", "content": response})
            else:
                break

        # Self-refinement
        messages.append({"role": "user", "content": AnalyzePrompt.continue_text})
        response, tokens = self._call_llm(messages)
        total_tokens += tokens
        dialog_turns += 1
        messages.append({"role": "assistant", "content": response})

        # Get JSON output
        messages.append({"role": "user", "content": AnalyzePrompt.json_gen})
        final_response, tokens = self._call_llm(messages, temperature=0.3)
        total_tokens += tokens

        result = self._parse_json(final_response)
        if not result:
            result = {
                "ret": "failed",
                "verdict": "UNKNOWN",
                "confidence": "low",
                "response": {"reason": "Failed to parse analysis result"},
            }
        result["raw_response"] = final_response

        return result, total_tokens, dialog_turns

    def analyze(
        self,
        alert: Alert,
        code_context: str,
    ) -> AnalysisResult:
        """
        Full two-phase analysis.

        Args:
            alert: The SAST alert
            code_context: Code snippet

        Returns:
            AnalysisResult with verdict and details
        """
        total_tokens = 0

        # Phase 1: Preprocess
        logger.info(f"Phase 1 (Preprocess) for {alert.test_name}")
        preprocess, tokens1 = self.phase1_preprocess(alert, code_context)
        total_tokens += tokens1

        # Phase 2: Analyze
        logger.info(f"Phase 2 (Analyze) for {alert.test_name}")
        analysis, tokens2, dialog_turns = self.phase2_analyze(alert, preprocess, code_context)
        total_tokens += tokens2

        # Extract verdict
        verdict = analysis.get("verdict", "UNKNOWN")
        if verdict not in ["TP", "FP", "UNKNOWN"]:
            response = analysis.get("response", {})
            if response.get("must_sanitize"):
                verdict = "FP"
            elif response.get("not_sanitized"):
                verdict = "TP"
            else:
                verdict = "UNKNOWN"

        # Extract sanitization status
        response = analysis.get("response", {})
        if response.get("must_sanitize"):
            status = "must_sanitize"
        elif response.get("may_sanitize"):
            status = "may_sanitize"
        elif response.get("not_sanitized"):
            status = "not_sanitized"
        else:
            status = "unknown"

        reason = response.get("reason", "") if isinstance(response, dict) else str(response)

        return AnalysisResult(
            alert=alert,
            verdict=verdict,
            confidence=analysis.get("confidence", "medium"),
            preprocess=preprocess,
            sanitization_status=status,
            reason=reason,
            total_tokens=total_tokens,
            dialog_turns=dialog_turns,
            raw_response=analysis.get("raw_response", ""),
        )
