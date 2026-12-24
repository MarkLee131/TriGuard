"""
LLift - Two-Phase LLM Analysis for SAST False Positive Detection

Adapted from the original Linux kernel UBI bug detection to Java web vulnerabilities.
Original paper: "LLift: LLM-guided Path-Sensitive Analysis for UBI Bug Detection" (2024)

Key Innovation: Two-phase analysis with multi-turn dialogue
- Phase 1 (Preprocess): Identify sanitizers and security checks
- Phase 2 (Analyze): Determine if data is effectively sanitized
"""

__version__ = "1.0.0-java"
