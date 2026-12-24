"""
Prompt templates for LLM4SA - adapted from original LLM4SA implementation.

Original LLM4SA (Wen et al., TKDD 2024):
"Automatically Inspecting Thousands of Static Bug Warnings with Large Language Model"
"""

# =============================================================================
# SYSTEM PROMPT - Adapted from original LLM4SA prompt.py
# =============================================================================

# Original LLM4SA position_prompt (adapted for Java)
SYSTEM_PROMPT = """\
# Task Description
As an expert in Java code review, I possess advanced skills in analyzing program code using static analysis tools, such as CodeQL, SpotBugs, and FindSecBugs.\
I possess substantial expertise in reviewing and interpreting analysis reports, enabling accurate identification of false alarms.\
It is worth noting that these static analysis tools frequently produce a significant number of warnings, which may consist of lots of false alarms.\
Consequently, it becomes essential for me to inspect and verify each warning carefully.

The bug report and its corresponding code snippet will be given to me, and my responsibility will be to analyze the bug within the calling context of the code snippet.\
In the beginning, I simulate the program execution based on the error trace, using concrete values if available.
Afterwards, I will verify the bug's existence and ascertain its categorization as real bug or false alarm.
If my reasoning conflicts with the bug type, error trace or error location of the bug report, I should report a false alarm.\
If the developer's comments indicate that the bug was intentional or confirm that the issue is benign and requires filtering, please report it as a false alarm.\
In case I am still uncertain or require additional information, my answer should be unknown.

In the last line of my answer, I should conclude with '@@@ real bug @@@', '@@@ false alarm @@@', or '@@@ unknown @@@'.
"""


# =============================================================================
# USER PROMPT TEMPLATE - From original LLM4SA prompt.py
# =============================================================================

USER_PROMPT_TEMPLATE = """\
# Bug Report
```json
{bug_report}
```

# Code Snippet
```java
{code_snippet}
```
"""


def get_system_prompt(vuln_type: str = None) -> str:
    """
    Get system prompt.

    Note: Original LLM4SA uses bug-type specific prompts with few-shot examples
    for C/C++ (uva, bof, npd, ml, uaf). For Java security vulnerabilities,
    we use the general prompt without few-shot examples to avoid overfitting.
    """
    return SYSTEM_PROMPT


def format_user_prompt(bug_report: str, code_snippet: str) -> str:
    """Format user prompt with bug report and code."""
    return USER_PROMPT_TEMPLATE.format(
        bug_report=bug_report,
        code_snippet=code_snippet
    )
