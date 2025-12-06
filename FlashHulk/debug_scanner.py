#!/usr/bin/env python3
"""
Debug script to diagnose why scanning returns 0 findings
"""

import json
import sys
import urllib.request
import ssl
from html.parser import HTMLParser

# Add parent path
sys.path.insert(0, '.')
from fast_scanner import FastDOMClobberScanner, JSExtractor

def debug_single_url(url):
    """Debug scanning a single URL step by step"""
    print(f"\n{'='*60}")
    print(f"DEBUGGING: {url}")
    print('='*60)
    
    # Step 1: Try to fetch the page
    print("\n[1] Fetching page...")
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            html = resp.read().decode('utf-8', errors='ignore')
            print(f"    ✓ Fetched {len(html)} bytes")
            print(f"    First 200 chars: {html[:200]}...")
    except Exception as e:
        print(f"    ✗ FAILED: {e}")
        return
    
    # Step 2: Extract JavaScript
    print("\n[2] Extracting JavaScript...")
    try:
        extractor = JSExtractor()
        extractor.feed(html)
        print(f"    External scripts: {len(extractor.scripts)}")
        for s in extractor.scripts[:5]:
            print(f"      - {s[:80]}...")
        print(f"    Inline scripts: {len(extractor.inline_scripts)}")
        for i, s in enumerate(extractor.inline_scripts[:3]):
            print(f"      [{i}] {len(s)} chars: {s[:100]}...")
    except Exception as e:
        print(f"    ✗ FAILED: {e}")
        return
    
    # Step 3: Scan inline scripts
    print("\n[3] Scanning inline scripts...")
    scanner = FastDOMClobberScanner(verbose=True)
    total_findings = 0
    
    for i, script in enumerate(extractor.inline_scripts):
        findings = scanner.scan_javascript(script, f"inline-{i}")
        if findings:
            print(f"    Script {i}: {len(findings)} findings!")
            for f in findings:
                print(f"      [{f.risk_level.name}] {f.pattern_name}: {f.source_match}")
            total_findings += len(findings)
        else:
            print(f"    Script {i}: No patterns found ({len(script)} chars)")
    
    # Step 4: Try to fetch and scan external scripts
    print("\n[4] Scanning external scripts (first 3)...")
    for script_url in extractor.scripts[:3]:
        # Resolve relative URLs
        if script_url.startswith('//'):
            script_url = 'https:' + script_url
        elif script_url.startswith('/'):
            from urllib.parse import urlparse
            p = urlparse(url)
            script_url = f"{p.scheme}://{p.netloc}{script_url}"
        elif not script_url.startswith('http'):
            continue
            
        print(f"\n    Fetching: {script_url[:70]}...")
        try:
            req = urllib.request.Request(script_url, headers={
                'User-Agent': 'Mozilla/5.0'
            })
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                js = resp.read().decode('utf-8', errors='ignore')
                print(f"    Fetched {len(js)} bytes")
                
                findings = scanner.scan_javascript(js, script_url)
                if findings:
                    print(f"    ✓ {len(findings)} findings!")
                    for f in findings[:3]:
                        print(f"      [{f.risk_level.name}] {f.pattern_name}")
                    total_findings += len(findings)
                else:
                    print(f"    No patterns found")
        except Exception as e:
            print(f"    ✗ Failed: {e}")
    
    print(f"\n{'='*60}")
    print(f"TOTAL FINDINGS: {total_findings}")
    print('='*60)
    
    return total_findings


def analyze_results_file(filepath):
    """Analyze a results.json file for issues"""
    print(f"\nAnalyzing {filepath}...")
    
    with open(filepath) as f:
        data = json.load(f)
    
    results = data.get('results', [])
    print(f"Total results: {len(results)}")
    
    # Count errors
    errors = [r for r in results if r.get('error')]
    print(f"Results with errors: {len(errors)}")
    
    if errors:
        print("\nSample errors:")
        for e in errors[:5]:
            print(f"  {e['url']}: {e['error'][:80]}")
    
    # Count scripts analyzed
    scripts_counts = [r.get('scripts_analyzed', 0) for r in results]
    zero_scripts = sum(1 for c in scripts_counts if c == 0)
    print(f"\nResults with 0 scripts analyzed: {zero_scripts}")
    
    # Show some URLs that had scripts
    with_scripts = [r for r in results if r.get('scripts_analyzed', 0) > 0]
    print(f"Results with scripts: {len(with_scripts)}")
    
    if with_scripts:
        print("\nSample URLs with scripts:")
        for r in with_scripts[:5]:
            print(f"  {r['url']}: {r['scripts_analyzed']} scripts, {len(r.get('findings', []))} findings")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Debug DOM Clobbering Scanner")
    parser.add_argument('--url', help='Debug single URL')
    parser.add_argument('--results', help='Analyze results.json file')
    parser.add_argument('--urls', help='Debug first N URLs from file')
    parser.add_argument('-n', type=int, default=3, help='Number of URLs to test')
    
    args = parser.parse_args()
    
    if args.results:
        analyze_results_file(args.results)
    elif args.url:
        debug_single_url(args.url)
    elif args.urls:
        with open(args.urls) as f:
            urls = [line.strip() for line in f if line.strip()][:args.n]
        for url in urls:
            debug_single_url(url)
    else:
        # Default: test known vulnerable sites
        print("Testing with known patterns...")
        
        # Test the built-in test first
        test_code = """
        var doc = document;
        if (doc.currentScript) {
            var scriptUrl = doc.currentScript.src;
            var script = document.createElement('script');
            script.src = scriptUrl;
        }
        """
        
        scanner = FastDOMClobberScanner()
        findings = scanner.scan_javascript(test_code, "test")
        print(f"\nBuilt-in test: {len(findings)} findings")
        for f in findings:
            print(f"  [{f.risk_level.name}] {f.pattern_name}: {f.source_match}")
        
        if not findings:
            print("\n⚠️  Scanner not finding patterns in test code!")
            print("    Check that fast_scanner.py is not corrupted")


if __name__ == "__main__":
    main()
