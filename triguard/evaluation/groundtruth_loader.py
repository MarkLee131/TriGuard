"""
Groundtruth Loader - Load known FP/TP cases

Loads the OWASP BenchmarkJava CSV file.
"""
import re
from pathlib import Path
from typing import Dict, List, Optional

from dataclasses import dataclass

from triguard.config import GroundTruthConfig


@dataclass
class GroundtruthCase:
    """Groundtruth case"""
    test_case_name: str  # e.g., "BenchmarkTest00105"
    vulnerability_type: str  # e.g., "sqli", "cmdi", "xss"
    label: str  # "FP" or "TP"
    source_file: str  # Source file path
    cwe: int = 0  # CWE ID


# ============================================================================
# CSV-based Groundtruth Loader (BenchmarkJava format)
# ============================================================================

class BenchmarkGroundTruthLoader:
    """Load groundtruth from BenchmarkJava CSV file"""

    VULN_TO_RULE_HINTS = {
        'sqli': ['sql', 'sqli', 'injection'],
        'cmdi': ['command', 'cmd', 'cmdi', 'exec'],
        'xss': ['xss', 'cross-site', 'scripting'],
        'pathtraver': ['path', 'traversal', 'directory', 'file'],
        'hash': ['hash', 'weak.*hash', 'md5', 'sha1'],
        'crypto': ['crypto', 'encrypt', 'cipher', 'weak.*crypto'],
        'ldapi': ['ldap', 'ldapi'],
        'trustbound': ['trust', 'boundary'],
        'weakrand': ['random', 'rand', 'prng'],
        'securecookie': ['cookie', 'secure.*cookie'],
        'xpathi': ['xpath', 'xpathi'],
    }

    def __init__(
        self,
        csv_path: str,
        config: Optional[GroundTruthConfig] = None
    ):
        """
        Initialize BenchmarkJava groundtruth loader.

        Args:
            csv_path: Path to the CSV file
            config: Optional configuration for column indices
        """
        self.csv_path = Path(csv_path)
        self.config = config or GroundTruthConfig()
        self.groundtruth: Dict[str, GroundtruthCase] = {}
        self._load()

    def _load(self):
        """Load CSV file"""
        cols = self.config.csv_columns
        test_name_col = cols.get('test_name', 0)
        category_col = cols.get('category', 1)
        is_real_vuln_col = cols.get('is_real_vuln', 2)
        cwe_col = cols.get('cwe', 3)

        with open(self.csv_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                parts = line.split(',')
                if len(parts) < 4:
                    continue

                test_name = parts[test_name_col].strip()
                category = parts[category_col].strip()
                is_real_vuln = parts[is_real_vuln_col].strip().lower() == 'true'
                cwe = int(parts[cwe_col].strip())

                # Label: TP if real vulnerability, FP otherwise
                label = "TP" if is_real_vuln else "FP"

                self.groundtruth[test_name] = GroundtruthCase(
                    test_case_name=test_name,
                    vulnerability_type=category,
                    label=label,
                    source_file=str(self.csv_path),
                    cwe=cwe
                )

    def get(self, test_name: str) -> Optional[GroundtruthCase]:
        """Get groundtruth for a test case"""
        return self.groundtruth.get(test_name)

    def get_all(self) -> List[GroundtruthCase]:
        """Get all groundtruth cases"""
        return list(self.groundtruth.values())

    def get_by_category(self, category: str) -> List[GroundtruthCase]:
        """Get cases by category"""
        return [gt for gt in self.groundtruth.values() if gt.vulnerability_type == category]

    def get_fps(self) -> List[GroundtruthCase]:
        """Get all false positives (not real vulnerabilities)"""
        return [gt for gt in self.groundtruth.values() if gt.label == "FP"]

    def get_tps(self) -> List[GroundtruthCase]:
        """Get all true positives (real vulnerabilities)"""
        return [gt for gt in self.groundtruth.values() if gt.label == "TP"]

    def get_hints_for_type(self, vuln_type: str) -> List[str]:
        """Get rule matching hints for a vulnerability type"""
        return self.VULN_TO_RULE_HINTS.get(vuln_type, [vuln_type])

    def get_statistics(self) -> Dict:
        """Get groundtruth statistics"""
        stats = {
            'total': len(self.groundtruth),
            'real_vulns': sum(1 for gt in self.groundtruth.values() if gt.label == "TP"),
            'non_vulns': sum(1 for gt in self.groundtruth.values() if gt.label == "FP"),
            'by_category': {}
        }

        for gt in self.groundtruth.values():
            if gt.vulnerability_type not in stats['by_category']:
                stats['by_category'][gt.vulnerability_type] = {'real': 0, 'non_real': 0}

            if gt.label == "TP":
                stats['by_category'][gt.vulnerability_type]['real'] += 1
            else:
                stats['by_category'][gt.vulnerability_type]['non_real'] += 1

        return stats

