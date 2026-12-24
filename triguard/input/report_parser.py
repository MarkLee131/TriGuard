"""
SAST Report Parser - Parse static analysis tool reports
Supports SARIF, XML (FindBugs), JSON formats
"""
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from pathlib import Path


@dataclass
class Location:
    """Code location"""
    file_path: str
    line_number: int
    column: Optional[int] = None
    snippet: Optional[str] = None


@dataclass
class Alert:
    """Single security alert"""
    alert_id: str
    rule_id: str
    file_path: str
    line_number: int
    message: str
    severity: str = "warning"
    dataflow_path: List[Location] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    rule_metadata: Optional[Dict[str, Any]] = None  # SARIF rule metadata
    
    @property
    def source_location(self) -> Optional[Location]:
        """Get dataflow source point"""
        return self.dataflow_path[0] if self.dataflow_path else None
    
    @property
    def sink_location(self) -> Location:
        """Get dataflow sink point"""
        return Location(self.file_path, self.line_number)


class SASTReportParser:
    """
    Static analysis report parser
    
    Supported formats:
    - SARIF (CodeQL, Semgrep, etc.)
    - XML (FindBugs, SpotBugs)
    - JSON (custom format)
    """
    
    def parse(self, report_path: str) -> List[Alert]:
        """
        Parse report file
        
        Args:
            report_path: Report file path
            
        Returns:
            List of Alerts
        """
        path = Path(report_path)
        
        if not path.exists():
            raise FileNotFoundError(f"Report file not found: {report_path}")
        
        suffix = path.suffix.lower()
        
        if suffix == '.sarif' or suffix == '.json':
            # Try to parse as SARIF
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            if '$schema' in data and 'sarif' in data.get('$schema', ''):
                return self._parse_sarif(data)
            else:
                return self._parse_json(data)
        
        elif suffix == '.xml':
            return self._parse_xml(path)
        
        else:
            raise ValueError(f"Unsupported report format: {suffix}")
    
    def _parse_sarif(self, data: Dict) -> List[Alert]:
        """Parse SARIF format report"""
        alerts = []
        alert_counter = 0
        
        for run in data.get('runs', []):
            tool_name = run.get('tool', {}).get('driver', {}).get('name', 'unknown')
            
            # Build rule ID to rule information mapping
            rules_map = {}
            for rule in run.get('tool', {}).get('driver', {}).get('rules', []):
                rules_map[rule['id']] = rule
            
            for result in run.get('results', []):
                rule_id = result.get('ruleId', 'unknown')
                message = result.get('message', {}).get('text', '')
                level = result.get('level', 'warning')
                
                # Get main location
                locations = result.get('locations', [])
                if not locations:
                    continue
                
                main_location = locations[0]
                physical_location = main_location.get('physicalLocation', {})
                artifact_location = physical_location.get('artifactLocation', {})
                region = physical_location.get('region', {})
                
                file_path = artifact_location.get('uri', '')
                line_number = region.get('startLine', 0)
                
                # Parse dataflow path
                dataflow_path = []
                code_flows = result.get('codeFlows', [])
                if code_flows:
                    for thread_flow in code_flows[0].get('threadFlows', []):
                        for loc in thread_flow.get('locations', []):
                            pl = loc.get('location', {}).get('physicalLocation', {})
                            al = pl.get('artifactLocation', {})
                            r = pl.get('region', {})
                            
                            dataflow_path.append(Location(
                                file_path=al.get('uri', ''),
                                line_number=r.get('startLine', 0),
                                column=r.get('startColumn'),
                                snippet=r.get('snippet', {}).get('text')
                            ))
                
                # Get rule metadata
                rule_metadata = rules_map.get(rule_id, None)
                
                alert_counter += 1
                alerts.append(Alert(
                    alert_id=f"{tool_name}_{alert_counter}",
                    rule_id=rule_id,
                    file_path=file_path,
                    line_number=line_number,
                    message=message,
                    severity=level,
                    dataflow_path=dataflow_path,
                    raw_data=result,
                    rule_metadata=rule_metadata
                ))
        
        return alerts
    
    def _parse_xml(self, path: Path) -> List[Alert]:
        """Parse XML format report (FindBugs/SpotBugs)"""
        alerts = []
        tree = ET.parse(path)
        root = tree.getroot()
        
        alert_counter = 0
        
        for bug in root.findall('.//BugInstance'):
            rule_id = bug.get('type', 'unknown')
            category = bug.get('category', '')
            priority = bug.get('priority', '2')
            
            # Get source file location
            source_line = bug.find('.//SourceLine')
            if source_line is not None:
                file_path = source_line.get('sourcepath', '')
                line_number = int(source_line.get('start', 0))
            else:
                continue
            
            # Get message
            message_elem = bug.find('.//LongMessage')
            message = message_elem.text if message_elem is not None else ''
            
            # Map priority to severity
            severity_map = {'1': 'error', '2': 'warning', '3': 'note'}
            severity = severity_map.get(priority, 'warning')
            
            alert_counter += 1
            alerts.append(Alert(
                alert_id=f"findbugs_{alert_counter}",
                rule_id=rule_id,
                file_path=file_path,
                line_number=line_number,
                message=message,
                severity=severity,
                raw_data={'category': category, 'priority': priority}
            ))
        
        return alerts
    
    def _parse_json(self, data: Dict) -> List[Alert]:
        """Parse generic JSON format"""
        alerts = []
        
        # Try common JSON structures
        results = data.get('results', data.get('alerts', data.get('findings', [])))
        
        for i, result in enumerate(results):
            alerts.append(Alert(
                alert_id=result.get('id', f"alert_{i}"),
                rule_id=result.get('rule_id', result.get('ruleId', 'unknown')),
                file_path=result.get('file', result.get('path', '')),
                line_number=result.get('line', result.get('lineNumber', 0)),
                message=result.get('message', ''),
                severity=result.get('severity', 'warning'),
                raw_data=result
            ))
        
        return alerts
