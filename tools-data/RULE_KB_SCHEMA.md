# Rule Knowledge Base Schema

This document describes the JSON schema for SAST tool rule knowledge bases.
TriGuard uses a standardized schema that works for any SAST tool.

## File Structure

```
tools-data/
├── <tool-name>/
│   └── <tool-name>-rules.json    # Rule knowledge base
└── RULE_KB_SCHEMA.md             # This file
```

## JSON Schema

```json
{
  "version": "1.0.0",
  "tool": {
    "name": "tool_name",
    "version": "optional_version"
  },
  "cwe_index": {
    "CWE-89": {
      "cwe_id": "CWE-89",
      "name": "SQL Injection",
      "description": "...",
      "potential_mitigations": "...",
      "common_consequences": "..."
    }
  },
  "rules": {
    "rule/id": {
      "rule_id": "rule/id",
      "name": "Rule Name",
      "description": "Rule description",
      "query_path": "path/to/rule/implementation.ql",
      "metadata": {
        "cwe_ids": ["CWE-89"],
        "severity": "error",
        "precision": "high",
        "tags": ["security", "injection"]
      },
      "intention": {
        "vulnerability_type": "SQL Injection",
        "cwe_details": [
          {
            "cwe_id": "CWE-89",
            "name": "SQL Injection",
            "description": "..."
          }
        ],
        "doc_recommendation": "Use parameterized queries"
      },
      "mechanism": {
        "analysis_type": "taint",
        "query_code": "...",
        "taint_config": {
          "isSource": "source predicate",
          "isSink": "sink predicate",
          "isBarrier": "sanitizer predicate",
          "isAdditionalFlowStep": "additional flow step"
        }
      }
    }
  }
}
```

## Required Fields

### Top Level
- `tool.name`: Tool identifier (e.g., "codeql", "semgrep")
- `rules`: Dictionary mapping rule IDs to rule objects

### Rule Object
- `rule_id`: Unique rule identifier
- `description`: Human-readable description
- `metadata.cwe_ids`: List of CWE IDs

### Intent (for I-M-O analysis)
- `intention.vulnerability_type`: Type of vulnerability detected
- `intention.cwe_details`: Array of CWE information objects

### Mechanism (for I-M-O analysis)
- `mechanism.analysis_type`: "taint", "pattern", or "semantic"
- `mechanism.taint_config`: Taint tracking configuration (for taint analysis)

## Optional Fields

### CWE Index
The `cwe_index` section provides detailed CWE information for cross-referencing.
This is optional but recommended for better analysis context.

### Mechanism Details
- `mechanism.query_code`: Source code of the rule implementation
- `mechanism.taint_config.isSource`: Source predicate definition
- `mechanism.taint_config.isSink`: Sink predicate definition
- `mechanism.taint_config.isBarrier`: Sanitizer/barrier predicate

## Adding a New SAST Tool

1. Create directory: `tools-data/<tool-name>/`
2. Create JSON file following this schema
3. Register the tool in `triguard/adapters/__init__.py`:

```python
from .base import GenericRuleKB

class MyToolKnowledgeBase(GenericRuleKB):
    def __init__(self, rules_path=None):
        kb_path = rules_path or "path/to/default/rules.json"
        super().__init__(kb_path)
        self._tool_name = "mytool"

# Register
RULE_KNOWLEDGE_BASES["mytool"] = MyToolKnowledgeBase
```

## Example: Minimal Rule Entry

```json
{
  "rule_id": "mytool/sql-injection",
  "name": "SQL Injection Detection",
  "description": "Detects SQL injection vulnerabilities",
  "metadata": {
    "cwe_ids": ["CWE-89"],
    "severity": "high"
  },
  "intention": {
    "vulnerability_type": "SQL Injection"
  },
  "mechanism": {
    "analysis_type": "taint"
  }
}
```

## Automated collection (rule-doc scraper)

Instead of hand-writing the KB, generate it from a tool's published rule documentation:

```bash
python scripts/scrape_rule_docs.py --tool codeql   --lang java   # .ql metadata + .qhelp
python scripts/scrape_rule_docs.py --tool semgrep  --lang java   # registry YAML
python scripts/scrape_rule_docs.py --tool spotbugs               # findbugs.xml + messages.xml
```

Output: `tools-data/<tool>/<tool>-rules-scraped.json` in this schema, with CWE details
auto-enriched from the bundled MITRE `cwe_index`. Use `--limit N` for a quick sample, and
set `GITHUB_TOKEN` to raise the GitHub API rate limit for a full scrape. Scrapers live in
`triguard/scraper/` (`BaseDocScraper` + one subclass per tool); add a tool by subclassing
`BaseDocScraper` and registering it in `triguard/scraper/__init__.py`.
