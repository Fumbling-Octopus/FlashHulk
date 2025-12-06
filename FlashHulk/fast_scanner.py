#!/usr/bin/env python3
"""
DOM Clobbering Fast Scanner - A pattern-based vulnerability detector
Based on insights from TheHulk and the USENIX Security 2025 paper

This tool provides a fast, lightweight detection of potential DOM clobbering
vulnerabilities by scanning JavaScript code for high-risk patterns without
performing full dynamic taint analysis.

Strategy:
1. First pass: Quick pattern matching on main page JS
2. If high-risk patterns found: Flag for deeper analysis
3. If no patterns: Skip deep analysis (major time savings)
"""

import re
import json
from dataclasses import dataclass, field
from typing import List, Dict, Set, Tuple, Optional
from enum import Enum
import urllib.request
import urllib.error
from html.parser import HTMLParser
import ssl
import sys


class RiskLevel(Enum):
    CRITICAL = 4  # Definite vulnerability pattern
    HIGH = 3      # Very likely vulnerable
    MEDIUM = 2    # Potentially vulnerable
    LOW = 1       # Minor concern
    NONE = 0      # No risk detected


@dataclass
class VulnerabilityPattern:
    """Represents a DOM clobbering vulnerability pattern"""
    name: str
    description: str
    source_pattern: str  # Regex for source
    sink_patterns: List[str]  # Regex patterns for sinks
    risk_level: RiskLevel
    exploit_template: Optional[str] = None
    cve_examples: List[str] = field(default_factory=list)


@dataclass
class Finding:
    """Represents a detected vulnerability finding"""
    pattern_name: str
    source_match: str
    sink_match: Optional[str]
    line_number: int
    code_snippet: str
    risk_level: RiskLevel
    exploit_suggestion: Optional[str]
    description: str


class DOMClobberingPatterns:
    """
    Patterns derived from TheHulk's analysis of real-world vulnerabilities.
    These patterns represent the most common DOM clobbering gadgets found
    in popular JavaScript libraries.
    """
    
    # ==========================================================================
    # SOURCE PATTERNS - Where attacker-controlled values can be injected
    # ==========================================================================
    
    SOURCE_PATTERNS = {
        # CRITICAL: document.currentScript - Most exploited pattern
        # Found in: Webpack, Vite, MathJax, Google Closure, etc.
        "currentScript": {
            "pattern": r"(?:document|doc)\.currentScript",
            "risk": RiskLevel.CRITICAL,
            "description": "document.currentScript can be clobbered with <img name='currentScript'>",
            "exploit": '<img name="currentScript" src="https://attacker.com" />',
            "cves": ["CVE-2024-43788", "CVE-2024-45812", "CVE-2024-47885"]
        },
        
        # HIGH: document.scripts - Collection that can be clobbered
        # Found in: Google API Client Library
        "scripts": {
            "pattern": r"document\.scripts(?:\[|\.|$)",
            "risk": RiskLevel.HIGH,
            "description": "document.scripts can be clobbered with named iframes/forms",
            "exploit": '<iframe name="scripts" src="https://apis.google.com/js/api.js"></iframe>',
            "cves": []
        },
        
        # HIGH: document.forms/embeds/images/links - Named collections
        "namedCollections": {
            "pattern": r"document\.(forms|embeds|images|links|anchors|applets)(?:\[|\.|$)",
            "risk": RiskLevel.HIGH,
            "description": "Named document collections can be clobbered",
            "exploit": '<form name="TARGET"></form>',
            "cves": []
        },
        
        # MEDIUM: window.X where X is checked for undefined
        "windowUndefined": {
            "pattern": r"(?:!window\.(\w+)|window\.(\w+)\s*(?:===?\s*undefined|\|\||\&\&)|if\s*\(\s*window\.(\w+))",
            "risk": RiskLevel.MEDIUM,
            "description": "Undefined window property check - can be clobbered",
            "exploit": '<a id="TARGET"></a><a id="TARGET" name="property" href="payload"></a>',
            "cves": []
        },
        
        # MEDIUM: document.getElementById (if result used unsafely)
        "getElementById": {
            "pattern": r"document\.getElementById\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
            "risk": RiskLevel.MEDIUM,
            "description": "getElementById result can be attacker-controlled element",
            "exploit": '<div id="TARGET">payload</div>',
            "cves": []
        },
        
        # MEDIUM: document.getElementsByName
        "getElementsByName": {
            "pattern": r"document\.getElementsByName\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
            "risk": RiskLevel.MEDIUM,
            "description": "getElementsByName returns attacker-injectable elements",
            "exploit": '<input name="TARGET" value="payload" />',
            "cves": []
        },
        
        # LOW: General document property access (may not be clobberable)
        "documentProperty": {
            "pattern": r"document\.([a-zA-Z_]\w*)",
            "risk": RiskLevel.LOW,
            "description": "Document property access - check if clobberable",
            "exploit": None,
            "cves": []
        }
    }
    
    # ==========================================================================
    # SINK PATTERNS - Where values flow to dangerous operations
    # ==========================================================================
    
    SINK_PATTERNS = {
        # CRITICAL: Script source assignment
        "scriptSrc": {
            "pattern": r"(?:script|\.src)\s*=\s*(?!['\"](https?://|data:|blob:)[^'\"]*['\"])",
            "risk": RiskLevel.CRITICAL,
            "description": "Script source assignment - can load attacker's script",
            "sink_type": "XSS"
        },
        
        # CRITICAL: eval/Function constructor
        "codeExecution": {
            "pattern": r"(?:eval|Function|setTimeout|setInterval)\s*\(",
            "risk": RiskLevel.CRITICAL,
            "description": "Dynamic code execution sink",
            "sink_type": "XSS"
        },
        
        # CRITICAL: innerHTML/outerHTML assignment
        "htmlInjection": {
            "pattern": r"\.(?:innerHTML|outerHTML)\s*=",
            "risk": RiskLevel.CRITICAL,
            "description": "HTML injection sink",
            "sink_type": "XSS"
        },
        
        # HIGH: Dynamic import
        "dynamicImport": {
            "pattern": r"import\s*\(",
            "risk": RiskLevel.HIGH,
            "description": "Dynamic import - can load attacker's module",
            "sink_type": "XSS"
        },
        
        # HIGH: fetch/XMLHttpRequest
        "requestSink": {
            "pattern": r"(?:fetch|XMLHttpRequest|\.open)\s*\(",
            "risk": RiskLevel.HIGH,
            "description": "Network request sink - CSRF risk",
            "sink_type": "CSRF"
        },
        
        # HIGH: location assignment
        "locationSink": {
            "pattern": r"(?:window\.)?location(?:\.href)?\s*=",
            "risk": RiskLevel.HIGH,
            "description": "Location assignment - open redirect risk",
            "sink_type": "Open Redirect"
        },
        
        # MEDIUM: document.write
        "documentWrite": {
            "pattern": r"document\.(?:write|writeln)\s*\(",
            "risk": RiskLevel.MEDIUM,
            "description": "Document write sink",
            "sink_type": "XSS"
        },
        
        # MEDIUM: setAttribute on script
        "setAttributeSink": {
            "pattern": r"\.setAttribute\s*\(\s*['\"](?:src|href|action)['\"]",
            "risk": RiskLevel.MEDIUM,
            "description": "setAttribute can set dangerous attributes",
            "sink_type": "XSS/CSRF"
        },
        
        # MEDIUM: Form action assignment
        "formAction": {
            "pattern": r"\.action\s*=",
            "risk": RiskLevel.MEDIUM,
            "description": "Form action assignment - CSRF risk",
            "sink_type": "CSRF"
        },
        
        # LOW: Cookie/Storage manipulation
        "storageSink": {
            "pattern": r"(?:document\.cookie|localStorage|sessionStorage)",
            "risk": RiskLevel.LOW,
            "description": "Storage manipulation sink",
            "sink_type": "Storage Manipulation"
        }
    }
    
    # ==========================================================================
    # COMBINED HIGH-RISK PATTERNS - Source + Sink combinations
    # ==========================================================================
    
    HIGH_RISK_COMBINATIONS = [
        # Webpack-style gadget: currentScript.src -> script.src
        {
            "name": "webpack_style",
            "source": r"(?:document|doc)\.currentScript",
            "sink": r"\.src\s*=",
            "confidence": 0.95,
            "description": "Webpack-style gadget: currentScript.src to script loading"
        },
        
        # MathJax-style gadget: window.X -> script loading
        {
            "name": "mathjax_style",
            "source": r"window\.(\w+)\.(?:AuthorConfig|root|url|base|config)",
            "sink": r"(?:src|href)\s*=",
            "confidence": 0.85,
            "description": "MathJax-style gadget: window config to script loading"
        },
        
        # MathJax init check pattern
        {
            "name": "mathjax_init",
            "source": r"!window\.(\w+)\s*\)",
            "sink": r"(?:src|href)\s*=",
            "confidence": 0.80,
            "description": "Window undefined check leading to script loading"
        },
        
        # Google API-style gadget: document.scripts -> textContent -> eval
        {
            "name": "google_api_style",
            "source": r"document\.scripts",
            "sink": r"(?:Function|eval)\s*\(",
            "confidence": 0.90,
            "description": "Google API-style gadget: scripts collection to code execution"
        },
        
        # getElementById + innerHTML (XSS)
        {
            "name": "getbyid_innerhtml",
            "source": r"getElementById\s*\(",
            "sink": r"\.innerHTML\s*=",
            "confidence": 0.85,
            "description": "getElementById to innerHTML - XSS risk"
        },
        
        # forms collection + action/submit
        {
            "name": "forms_action",
            "source": r"document\.forms\[",
            "sink": r"(?:\.action\s*=|\.submit\s*\()",
            "confidence": 0.85,
            "description": "Forms collection to action/submit - CSRF risk"
        },
        
        # Generic nested lookup -> URL loading
        {
            "name": "nested_lookup",
            "source": r"(?:window|document)\.(\w+)\.(\w+)",
            "sink": r"(?:fetch|XMLHttpRequest|import)\s*\(",
            "confidence": 0.70,
            "description": "Nested property lookup to network request"
        }
    ]


class JSExtractor(HTMLParser):
    """Extract JavaScript from HTML pages"""
    
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.inline_scripts = []
        self.current_script = None
        self.in_script = False
        
    def handle_starttag(self, tag, attrs):
        if tag == 'script':
            self.in_script = True
            attrs_dict = dict(attrs)
            src = attrs_dict.get('src')
            if src:
                self.scripts.append(src)
            self.current_script = ""
            
    def handle_endtag(self, tag):
        if tag == 'script' and self.in_script:
            if self.current_script and self.current_script.strip():
                self.inline_scripts.append(self.current_script)
            self.in_script = False
            self.current_script = None
            
    def handle_data(self, data):
        if self.in_script and self.current_script is not None:
            self.current_script += data


class FastDOMClobberScanner:
    """
    Fast pattern-based DOM Clobbering vulnerability scanner.
    
    This scanner uses static pattern matching to quickly identify
    potential vulnerabilities without the overhead of full dynamic analysis.
    """
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.patterns = DOMClobberingPatterns()
        self.findings: List[Finding] = []
        self.risk_score = 0
        
    def scan_javascript(self, js_code: str, source_url: str = "inline") -> List[Finding]:
        """
        Scan JavaScript code for DOM clobbering patterns.
        
        Args:
            js_code: The JavaScript source code to scan
            source_url: URL or identifier for the source
            
        Returns:
            List of Finding objects
        """
        findings = []
        lines = js_code.split('\n')
        
        # Track found sources and sinks for combination analysis
        found_sources = []
        found_sinks = []
        
        # Phase 1: Scan for source patterns
        for source_name, source_info in self.patterns.SOURCE_PATTERNS.items():
            pattern = re.compile(source_info["pattern"], re.IGNORECASE)
            
            for line_num, line in enumerate(lines, 1):
                matches = pattern.finditer(line)
                for match in matches:
                    found_sources.append({
                        "name": source_name,
                        "match": match.group(0),
                        "line": line_num,
                        "position": match.start(),
                        "info": source_info
                    })
                    
        # Phase 2: Scan for sink patterns
        for sink_name, sink_info in self.patterns.SINK_PATTERNS.items():
            pattern = re.compile(sink_info["pattern"], re.IGNORECASE)
            
            for line_num, line in enumerate(lines, 1):
                matches = pattern.finditer(line)
                for match in matches:
                    found_sinks.append({
                        "name": sink_name,
                        "match": match.group(0),
                        "line": line_num,
                        "position": match.start(),
                        "info": sink_info
                    })
        
        # Phase 3: Check for high-risk combinations
        for combo in self.patterns.HIGH_RISK_COMBINATIONS:
            source_pattern = re.compile(combo["source"], re.IGNORECASE | re.MULTILINE)
            sink_pattern = re.compile(combo["sink"], re.IGNORECASE | re.MULTILINE)
            
            source_matches = list(source_pattern.finditer(js_code))
            sink_matches = list(sink_pattern.finditer(js_code))
            
            if source_matches and sink_matches:
                # High-risk combination found
                for source_match in source_matches:
                    source_line = js_code[:source_match.start()].count('\n') + 1
                    findings.append(Finding(
                        pattern_name=f"COMBO: {combo['name']}",
                        source_match=source_match.group(0),
                        sink_match=sink_matches[0].group(0) if sink_matches else None,
                        line_number=source_line,
                        code_snippet=self._get_code_context(lines, source_line),
                        risk_level=RiskLevel.CRITICAL,
                        exploit_suggestion=combo.get("exploit"),
                        description=f"{combo['description']} (confidence: {combo['confidence']*100:.0f}%)"
                    ))
        
        # Phase 4: Report individual high-risk sources near sinks
        for source in found_sources:
            if source["info"]["risk"].value >= RiskLevel.HIGH.value:
                # Check if there's a sink within reasonable distance
                nearby_sinks = [
                    s for s in found_sinks
                    if abs(s["line"] - source["line"]) <= 50  # Within 50 lines
                    and s["info"]["risk"].value >= RiskLevel.MEDIUM.value
                ]
                
                if nearby_sinks:
                    best_sink = max(nearby_sinks, key=lambda s: s["info"]["risk"].value)
                    findings.append(Finding(
                        pattern_name=source["name"],
                        source_match=source["match"],
                        sink_match=best_sink["match"],
                        line_number=source["line"],
                        code_snippet=self._get_code_context(lines, source["line"]),
                        risk_level=source["info"]["risk"],
                        exploit_suggestion=source["info"].get("exploit"),
                        description=f"{source['info']['description']} -> {best_sink['info']['description']}"
                    ))
                else:
                    # High-risk source without obvious sink (still worth reporting)
                    findings.append(Finding(
                        pattern_name=source["name"],
                        source_match=source["match"],
                        sink_match=None,
                        line_number=source["line"],
                        code_snippet=self._get_code_context(lines, source["line"]),
                        risk_level=RiskLevel.MEDIUM,  # Downgrade without sink
                        exploit_suggestion=source["info"].get("exploit"),
                        description=source["info"]["description"]
                    ))
        
        # Deduplicate findings
        seen = set()
        unique_findings = []
        for f in findings:
            key = (f.pattern_name, f.line_number, f.source_match)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)
        
        self.findings.extend(unique_findings)
        return unique_findings
    
    def _get_code_context(self, lines: List[str], line_num: int, context: int = 2) -> str:
        """Get code context around a line"""
        start = max(0, line_num - context - 1)
        end = min(len(lines), line_num + context)
        context_lines = []
        for i in range(start, end):
            prefix = ">>> " if i == line_num - 1 else "    "
            context_lines.append(f"{i+1:4d} {prefix}{lines[i]}")
        return '\n'.join(context_lines)
    
    def scan_url(self, url: str) -> Dict:
        """
        Scan a URL for DOM clobbering vulnerabilities.
        
        Args:
            url: The URL to scan
            
        Returns:
            Dict containing scan results
        """
        results = {
            "url": url,
            "findings": [],
            "risk_score": 0,
            "recommendation": "",
            "scripts_analyzed": 0
        }
        
        try:
            # Fetch the page
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            req = urllib.request.Request(url, headers={
                'User-Agent': 'Mozilla/5.0 (compatible; DOMClobberScanner/1.0)'
            })
            
            with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                html = response.read().decode('utf-8', errors='ignore')
                
            # Extract JavaScript
            extractor = JSExtractor()
            extractor.feed(html)
            
            # Scan inline scripts
            for i, script in enumerate(extractor.inline_scripts):
                findings = self.scan_javascript(script, f"{url}#inline-{i}")
                results["findings"].extend([self._finding_to_dict(f) for f in findings])
                results["scripts_analyzed"] += 1
            
            # Scan external scripts (first level only for speed)
            for script_url in extractor.scripts[:10]:  # Limit to first 10
                if not script_url.startswith(('http://', 'https://')):
                    if script_url.startswith('//'):
                        script_url = 'https:' + script_url
                    elif script_url.startswith('/'):
                        from urllib.parse import urlparse
                        parsed = urlparse(url)
                        script_url = f"{parsed.scheme}://{parsed.netloc}{script_url}"
                    else:
                        continue
                        
                try:
                    req = urllib.request.Request(script_url, headers={
                        'User-Agent': 'Mozilla/5.0 (compatible; DOMClobberScanner/1.0)'
                    })
                    with urllib.request.urlopen(req, timeout=10, context=ctx) as response:
                        js_code = response.read().decode('utf-8', errors='ignore')
                        findings = self.scan_javascript(js_code, script_url)
                        results["findings"].extend([self._finding_to_dict(f) for f in findings])
                        results["scripts_analyzed"] += 1
                except Exception as e:
                    if self.verbose:
                        print(f"  [!] Failed to fetch {script_url}: {e}")
                        
        except Exception as e:
            results["error"] = str(e)
            
        # Calculate risk score
        for finding in results["findings"]:
            if finding["risk_level"] == "CRITICAL":
                results["risk_score"] += 10
            elif finding["risk_level"] == "HIGH":
                results["risk_score"] += 5
            elif finding["risk_level"] == "MEDIUM":
                results["risk_score"] += 2
            else:
                results["risk_score"] += 1
                
        # Set recommendation
        if results["risk_score"] >= 15:
            results["recommendation"] = "DEEP_ANALYSIS_REQUIRED"
        elif results["risk_score"] >= 5:
            results["recommendation"] = "MANUAL_REVIEW_RECOMMENDED"
        elif results["risk_score"] > 0:
            results["recommendation"] = "LOW_PRIORITY_CHECK"
        else:
            results["recommendation"] = "LIKELY_SAFE"
            
        return results
    
    def _finding_to_dict(self, finding: Finding) -> Dict:
        """Convert Finding to dictionary"""
        return {
            "pattern_name": finding.pattern_name,
            "source_match": finding.source_match,
            "sink_match": finding.sink_match,
            "line_number": finding.line_number,
            "code_snippet": finding.code_snippet,
            "risk_level": finding.risk_level.name,
            "exploit_suggestion": finding.exploit_suggestion,
            "description": finding.description
        }
    
    def generate_report(self, results: Dict) -> str:
        """Generate a human-readable report"""
        report = []
        report.append("=" * 70)
        report.append("DOM CLOBBERING FAST SCAN REPORT")
        report.append("=" * 70)
        report.append(f"\nURL: {results['url']}")
        report.append(f"Scripts Analyzed: {results['scripts_analyzed']}")
        report.append(f"Risk Score: {results['risk_score']}")
        report.append(f"Recommendation: {results['recommendation']}")
        
        if results.get("error"):
            report.append(f"\n[ERROR] {results['error']}")
            
        if results["findings"]:
            report.append(f"\n{'='*70}")
            report.append(f"FINDINGS ({len(results['findings'])} total)")
            report.append("=" * 70)
            
            # Group by risk level
            by_risk = {}
            for f in results["findings"]:
                risk = f["risk_level"]
                if risk not in by_risk:
                    by_risk[risk] = []
                by_risk[risk].append(f)
            
            for risk in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                if risk in by_risk:
                    report.append(f"\n[{risk}] ({len(by_risk[risk])} findings)")
                    report.append("-" * 40)
                    for f in by_risk[risk]:
                        report.append(f"\n  Pattern: {f['pattern_name']}")
                        report.append(f"  Source: {f['source_match']}")
                        if f['sink_match']:
                            report.append(f"  Sink: {f['sink_match']}")
                        report.append(f"  Line: {f['line_number']}")
                        report.append(f"  Description: {f['description']}")
                        if f['exploit_suggestion']:
                            report.append(f"  Exploit: {f['exploit_suggestion']}")
                        report.append(f"\n  Code Context:")
                        for line in f['code_snippet'].split('\n'):
                            report.append(f"    {line}")
        else:
            report.append("\n[OK] No DOM clobbering patterns detected.")
            
        report.append("\n" + "=" * 70)
        return '\n'.join(report)


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Fast DOM Clobbering Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python fast_scanner.py https://example.com
  python fast_scanner.py --file script.js
  python fast_scanner.py --batch urls.txt --output results.json
        """
    )
    
    parser.add_argument('target', nargs='?', help='URL or file to scan')
    parser.add_argument('--file', '-f', help='JavaScript file to scan')
    parser.add_argument('--batch', '-b', help='File with URLs to scan (one per line)')
    parser.add_argument('--output', '-o', help='Output file (JSON format)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    
    args = parser.parse_args()
    
    scanner = FastDOMClobberScanner(verbose=args.verbose)
    
    if args.file:
        # Scan a JavaScript file
        with open(args.file, 'r') as f:
            js_code = f.read()
        findings = scanner.scan_javascript(js_code, args.file)
        
        if args.json:
            print(json.dumps([scanner._finding_to_dict(f) for f in findings], indent=2))
        else:
            for f in findings:
                print(f"[{f.risk_level.name}] {f.pattern_name} at line {f.line_number}")
                print(f"  {f.description}")
                if f.exploit_suggestion:
                    print(f"  Exploit: {f.exploit_suggestion}")
                print()
                
    elif args.batch:
        # Batch scan URLs
        results = []
        with open(args.batch, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
            
        for url in urls:
            print(f"Scanning: {url}", file=sys.stderr)
            result = scanner.scan_url(url)
            results.append(result)
            
            if result['recommendation'] == 'DEEP_ANALYSIS_REQUIRED':
                print(f"  [!] HIGH RISK - Recommend deep analysis", file=sys.stderr)
            elif result['recommendation'] == 'LIKELY_SAFE':
                print(f"  [OK] No significant patterns found", file=sys.stderr)
                
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
        else:
            print(json.dumps(results, indent=2))
            
    elif args.target:
        # Scan single URL
        if args.target.startswith(('http://', 'https://')):
            result = scanner.scan_url(args.target)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(scanner.generate_report(result))
        else:
            # Treat as file
            with open(args.target, 'r') as f:
                js_code = f.read()
            findings = scanner.scan_javascript(js_code, args.target)
            for f in findings:
                print(f"[{f.risk_level.name}] {f.pattern_name} at line {f.line_number}")
                print(f"  {f.description}")
                print()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
