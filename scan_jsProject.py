import os
import json
import time
from js_analyzer import analyze_js_file

# folders to skip
SKIP_FOLDERS = [
    "node_modules", ".git", "build", "dist",
    ".next", "coverage", "__pycache__",
    ".venv", "public", "assets"
]

# files to skip
SKIP_FILES = [
    ".min.js", ".test.js", ".spec.js",
    ".config.js", "webpack", "babel",
    ".eslint", "jest", "setupTests"
]


def should_skip_file(filepath):
    return any(skip in filepath for skip in SKIP_FILES)


def find_js_files(project_path):
    """Find all JS files in project excluding node_modules etc."""
    js_files = []

    for root, dirs, files in os.walk(project_path):
        # skip unwanted directories
        dirs[:] = [d for d in dirs if d not in SKIP_FOLDERS]

        for file in files:
            if file.endswith(".js") or file.endswith(".jsx"):
                full_path = os.path.join(root, file)
                if not should_skip_file(full_path):
                    js_files.append(full_path)

    return js_files


def scan_gocar(project_path):
    """Run full WEBSCAN analysis on goCar project."""

    print(f"\n{'='*60}")
    print(f"  WEBSCAN — Scanning goCar Project")
    print(f"  Path: {project_path}")
    print(f"{'='*60}")

    js_files = find_js_files(project_path)

    print(f"\n[WEBSCAN] Found {len(js_files)} JavaScript files\n")
    for f in js_files:
        print(f"  → {f.replace(project_path, '')}")

    all_findings     = []
    total_input_tok  = 0
    total_output_tok = 0
    total_tok        = 0
    files_with_vulns = 0
    failed_files     = []

    for i, filepath in enumerate(js_files):
        print(f"\n[{i+1}/{len(js_files)}] {filepath.replace(project_path,'')}")

        try:
            result   = analyze_js_file(filepath)
            findings = result["findings"]
            vulns    = [f for f in findings if f.get("vulnerable")]

            if vulns:
                files_with_vulns += 1

            total_input_tok  += result.get("total_input_tokens",  0)
            total_output_tok += result.get("total_output_tokens", 0)
            total_tok        += result.get("total_tokens",        0)

            all_findings.extend(findings)

        except Exception as e:
            print(f"  [ERROR] {e}")
            failed_files.append(filepath)
            continue

    # final summary
    all_vulns = [f for f in all_findings if f.get("vulnerable")]
    high      = len([f for f in all_vulns if f.get("severity") == "High"])
    medium    = len([f for f in all_vulns if f.get("severity") == "Medium"])
    low       = len([f for f in all_vulns if f.get("severity") == "Low"])

    print(f"\n{'='*60}")
    print(f"  GOCAR SCAN COMPLETE")
    print(f"{'='*60}")
    print(f"  JS files scanned       : {len(js_files)}")
    print(f"  Files with vulns       : {files_with_vulns}")
    print(f"  Total functions        : {len(all_findings)}")
    print(f"  Total vulnerabilities  : {len(all_vulns)}")
    print(f"  High severity          : {high}")
    print(f"  Medium severity        : {medium}")
    print(f"  Low severity           : {low}")
    print(f"  Total tokens used      : {total_tok}")
    if failed_files:
        print(f"  Failed files           : {len(failed_files)}")
    print(f"{'='*60}")

    # print all vulnerabilities found
    if all_vulns:
        print(f"\n{'='*60}")
        print(f"  VULNERABILITIES FOUND IN GOCAR")
        print(f"{'='*60}")
        for v in all_vulns:
            file_short = v.get("source_file","").replace(project_path,"")
            print(f"\n  [{v.get('severity')}] {v.get('vuln_type')}")
            print(f"  File     : {file_short}")
            print(f"  Function : {v.get('function_name')}()")
            print(f"  Line     : {v.get('line_number')}")
            print(f"  OWASP    : {v.get('owasp_category')}")
            print(f"  Problem  : {v.get('explanation')}")
            print(f"  Fix      : {v.get('fix')}")

    # save results
    os.makedirs("gocar_results", exist_ok=True)

    full_result = {
        "project":             "goCar",
        "project_path":        project_path,
        "files_scanned":       len(js_files),
        "files_with_vulns":    files_with_vulns,
        "total_functions":     len(all_findings),
        "total_vulnerabilities": len(all_vulns),
        "severity_breakdown": {
            "high": high, "medium": medium, "low": low
        },
        "findings":            all_findings,
        "model":               "gemini-3.1-flash-lite",
        "total_input_tokens":  total_input_tok,
        "total_output_tokens": total_output_tok,
        "total_tokens":        total_tok,
        "failed_files":        failed_files
    }

    results_path = "gocar_results/gocar_scan_results.json"
    with open(results_path, "w") as f:
        json.dump(full_result, f, indent=4)

    print(f"\n[WEBSCAN] Full results saved to: {results_path}")

    return full_result


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        project_path = sys.argv[1]
    else:
        print("Usage: python scan_gocar.py /path/to/goCar")
        print("Example: python scan_gocar.py ~/projects/goCar")
        import sys; sys.exit(1)

    if not os.path.exists(project_path):
        print(f"[ERROR] Path not found: {project_path}")
        sys.exit(1)

    scan_gocar(project_path)