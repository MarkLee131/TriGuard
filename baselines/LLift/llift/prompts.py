"""
Two-Phase Prompt Templates for Java Web Security Analysis.

Adapted from LLift's UBI detection approach:
- Original: initializer → sanitizer
- Original: postcondition → security_check
- Original: must_init/may_init → must_sanitize/may_sanitize

Phase 1 (Preprocess): Identify sanitization functions and security checks
Phase 2 (Analyze): Determine if tainted data is effectively sanitized
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Prompt:
    """Prompt template with multi-turn support."""
    system: str
    json_gen: str
    heading: Optional[str] = None
    continue_text: Optional[str] = None


# =============================================================================
# PHASE 1: PREPROCESS - Identify Sanitizers and Security Checks
# =============================================================================

PREPROCESS_SYSTEM = """
You are a Java web security expert. Your task is to identify functions (called "sanitizers") that might sanitize, validate, or encode tainted data before it reaches a dangerous sink.

A "sanitizer" is a function that transforms or validates data to prevent security vulnerabilities. Examples include:
- SQL: PreparedStatement.setString(), input validation
- XSS: ESAPI.encoder().encodeForHTML(), StringEscapeUtils.escapeHtml()
- Command Injection: input whitelisting, ProcessBuilder with argument list
- Path Traversal: getCanonicalPath(), path validation

Another important aspect is the "security check" - conditions that must be true for the tainted data to reach the sink. The golden rule is: "under what conditions does the tainted data reach the dangerous operation?"

Types of security checks:

Type A. Validation Before Use:
```java
if (isValidInput(userInput)) {
    // use userInput in SQL query
}
```
Here the security check is "isValidInput(userInput) == true".

Type B. Early Return on Invalid Input:
```java
if (!isWhitelisted(param)) {
    return; // or throw exception
}
// use param in command execution
```
Here the security check is "isWhitelisted(param) == true".

Type C. Safe API Usage:
```java
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setString(1, userInput);
```
Here the sanitizer is "PreparedStatement.setString()" which inherently prevents SQL injection.

Important Considerations:
1. Identify ALL sanitization functions between the source (user input) and the sink (dangerous operation)
2. Note any validation or encoding functions
3. Determine the security check conditions for the data to reach the sink
4. Consider framework-provided protections (e.g., ORM, template engines)

Think step by step and identify the sanitization path from source to sink.
"""

PREPROCESS_CONTINUE = """
Review your analysis and consider:
1. Did you identify ALL sanitization/encoding functions applied to the tainted data?
2. Are the security checks you identified actually enforced (not in dead code)?
3. Is the sanitization EFFECTIVE for the specific vulnerability type?
   - HTML encoding does NOT prevent SQL injection
   - SQL parameterization does NOT prevent XSS
4. If no sanitization exists, explicitly state "no sanitizer found"
5. Consider if the "tainted" data is actually controllable by attackers

Refine your analysis step by step.
"""

PREPROCESS_JSON_GEN = """
Conclude your analysis in JSON format:

For a single sanitization path:
{
    "sanitizer": "ESAPI.encoder().encodeForHTML(userInput)",
    "tainted_var": "userInput",
    "security_check": "userInput != null",
    "sink": "response.getWriter().println()",
    "effective": true,
    "reason": "HTML encoding prevents XSS when output to HTML context"
}

For multiple sanitization steps:
{
    "sanitizers": [
        {"function": "trim()", "purpose": "whitespace removal"},
        {"function": "encodeForHTML()", "purpose": "XSS prevention"}
    ],
    "tainted_var": "userInput",
    "security_check": null,
    "sink": "response.getWriter().println()",
    "effective": true,
    "reason": "Proper HTML encoding applied before output"
}

If NO sanitization found:
{
    "sanitizer": null,
    "tainted_var": "userInput",
    "security_check": null,
    "sink": "statement.executeQuery(query)",
    "effective": false,
    "reason": "No parameterization or escaping before SQL execution"
}
"""


# =============================================================================
# PHASE 2: ANALYZE - Determine Effective Sanitization
# =============================================================================

ANALYZE_SYSTEM = """
You are a Java web security expert. Based on the preprocessed sanitization information, determine if the tainted data is EFFECTIVELY sanitized before reaching the dangerous sink.

You will receive:
1. Sanitizer information from Phase 1
2. The vulnerability type being analyzed
3. Code context

Your task is to determine:
- "must_sanitize": Data is ALWAYS sanitized before reaching sink (FALSE POSITIVE)
- "may_sanitize": Data MIGHT be sanitized (depends on runtime conditions)
- "not_sanitized": Data reaches sink WITHOUT effective sanitization (TRUE POSITIVE)

Key Analysis Rules:

1. EFFECTIVE Sanitization - Sanitization must match the vulnerability type:
   - SQL Injection: PreparedStatement, parameterized queries, SQL escaping
   - XSS: HTML encoding, JavaScript encoding, URL encoding (context-appropriate)
   - Command Injection: Whitelisting, ProcessBuilder with separate args
   - Path Traversal: Canonical path check, directory restriction

2. INEFFECTIVE Sanitization - Common mistakes:
   - Using HTML encoding for SQL injection (WRONG)
   - Using SQL escaping for XSS (WRONG)
   - Encoding after the sink (TOO LATE)
   - Encoding only some code paths (INCOMPLETE)

3. Consider Control Flow:
   - Are there paths where sanitization is bypassed?
   - Is sanitization inside a conditional that might not execute?
   - Can exceptions skip the sanitization?

4. Framework Considerations:
   - Some frameworks auto-escape (e.g., Thymeleaf for HTML)
   - ORM frameworks typically prevent SQL injection
   - Check if protections are actually enabled

Think step by step and determine the sanitization status.
"""

ANALYZE_CONTINUE = """
Review your analysis carefully:

1. Is the sanitization applied to the SAME variable that reaches the sink?
   - Watch for variable reassignment or copies
   - Ensure the sanitized version is what's used

2. Does the sanitization COMPLETELY cover the threat?
   - Partial sanitization may still be vulnerable
   - Multiple injection points need individual protection

3. Consider edge cases:
   - Null values
   - Empty strings
   - Unicode/encoding issues
   - Double encoding

4. If you identified "may_sanitize", specify:
   - Under what condition is it sanitized?
   - Under what condition is it NOT sanitized?

Conclude with your final determination.
"""

ANALYZE_JSON_GEN = """
Generate the final analysis result in JSON format:

For DEFINITELY SANITIZED (False Positive):
{
    "ret": "success",
    "verdict": "FP",
    "confidence": "high",
    "response": {
        "must_sanitize": true,
        "sanitization_path": "userInput → encodeForHTML() → response.write()",
        "reason": "HTML encoding is applied on all paths before output"
    }
}

For DEFINITELY NOT SANITIZED (True Positive):
{
    "ret": "success",
    "verdict": "TP",
    "confidence": "high",
    "response": {
        "not_sanitized": true,
        "vulnerable_path": "userInput → string concat → executeQuery()",
        "reason": "User input directly concatenated into SQL query"
    }
}

For UNCERTAIN (May be sanitized):
{
    "ret": "success",
    "verdict": "UNKNOWN",
    "confidence": "low",
    "response": {
        "may_sanitize": true,
        "condition": "if isAdmin is true, validation is skipped",
        "reason": "Sanitization depends on runtime condition"
    }
}
"""

ANALYZE_HEADING = 'I need more information about the function `{}` to continue analysis.\n{{"ret": "need_more_info", "response": [{{"type": "function_def", "name": "{}"}}]}}'


# =============================================================================
# VULNERABILITY-SPECIFIC CONTEXT
# =============================================================================

VULN_CONTEXT = {
    "sqli": """
Vulnerability: SQL Injection
Effective Sanitizers: PreparedStatement, parameterized queries, JPA/Hibernate parameters
Ineffective: HTML encoding, generic input validation without SQL-specific escaping
Key Check: Is user input directly concatenated into SQL string?
""",
    "xss": """
Vulnerability: Cross-Site Scripting
Effective Sanitizers: ESAPI.encoder().encodeForHTML/JS/URL, HtmlUtils.htmlEscape
Ineffective: SQL parameterization, generic trim/validation
Key Check: Is user input written to response without context-appropriate encoding?
""",
    "cmdi": """
Vulnerability: Command Injection
Effective Sanitizers: Whitelist validation, ProcessBuilder with argument array
Ineffective: HTML/SQL encoding, blacklist filtering
Key Check: Is user input part of a shell command string?
""",
    "pathtraver": """
Vulnerability: Path Traversal
Effective Sanitizers: getCanonicalPath() + base path validation, FilenameUtils.normalize + check
Ineffective: Simple string replace of "..", encoding
Key Check: Can user control path components to access unauthorized files?
""",
    "weakrand": """
Vulnerability: Weak Random Number Generator
Effective Sanitizers: NONE - using java.util.Random for security is inherently insecure
The vulnerability is in the API choice, not in how the output is used
Key Check: Is java.util.Random used for security-sensitive values (tokens, keys)?
""",
    "hash": """
Vulnerability: Weak Hash Algorithm
Effective Sanitizers: NONE for security contexts - MD5/SHA1 are cryptographically broken
For non-security uses (checksums, cache keys), weak hashes may be acceptable
Key Check: Is the hash used for security purposes (passwords, signatures)?
""",
    "crypto": """
Vulnerability: Weak Cryptography
Effective Sanitizers: NONE - weak algorithms (DES, RC4) are inherently insecure
Key Check: Is a deprecated/weak algorithm used for actual encryption?
""",
    "trustbound": """
Vulnerability: Trust Boundary Violation
Effective Sanitizers: Input validation before storing in session
Ineffective: Validation only on retrieval
Key Check: Is untrusted data stored in session/trusted context without validation?
""",
}


# =============================================================================
# PROMPT INSTANCES
# =============================================================================

PreprocessPrompt = Prompt(
    system=PREPROCESS_SYSTEM,
    json_gen=PREPROCESS_JSON_GEN,
    continue_text=PREPROCESS_CONTINUE,
)

AnalyzePrompt = Prompt(
    system=ANALYZE_SYSTEM,
    json_gen=ANALYZE_JSON_GEN,
    heading=ANALYZE_HEADING,
    continue_text=ANALYZE_CONTINUE,
)


def get_vuln_context(vuln_type: str) -> str:
    """Get vulnerability-specific context for analysis."""
    return VULN_CONTEXT.get(vuln_type.lower(), "")
