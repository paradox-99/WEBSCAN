"""
Master evaluation script.

Run:  python evaluation/evaluator.py
"""
import json
import os
import sys
from pathlib import Path

# allow imports from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.llm_analyzer import analyze_file
from tools import bandit_runner, eslint_runner, phpcs_runner
from evaluation.metrics import calculate, aggregate

# ── Ground truth ───────────────────────────────────────────────────────────────
# Each entry: filepath -> {vulnerable_function, vuln_type}
BASE = Path(__file__).parent.parent / "test_files"

GROUND_TRUTH = {
    # Python
    str(BASE / "python/sqli.py"): {
        "vulnerable_function": "get_user_vulnerable",
        "vuln_type": "SQL Injection",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/xss.py"): {
        "vulnerable_function": "greet_vulnerable",
        "vuln_type": "XSS",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/csrf.py"): {
        "vulnerable_function": "transfer_vulnerable",
        "vuln_type": "CSRF",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/ssrf.py"): {
        "vulnerable_function": "fetch_url_vulnerable",
        "vuln_type": "SSRF",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/command_injection.py"): {
        "vulnerable_function": "ping_host_vulnerable",
        "vuln_type": "Command Injection",
        "language": "python",
        "tool": "bandit",
    },
    # JavaScript
    str(BASE / "javascript/sqli.js"): {
        "vulnerable_function": "route:/user_vulnerable",
        "vuln_type": "SQL Injection",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/xss.js"): {
        "vulnerable_function": "route:/greet_vulnerable",
        "vuln_type": "XSS",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/csrf.js"): {
        "vulnerable_function": "transfer_vulnerable",
        "vuln_type": "CSRF",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/ssrf.js"): {
        "vulnerable_function": "route:/fetch_vulnerable",
        "vuln_type": "SSRF",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/command_injection.js"): {
        "vulnerable_function": "route:/ping_vulnerable",
        "vuln_type": "Command Injection",
        "language": "javascript",
        "tool": "eslint",
    },
    # PHP
    str(BASE / "php/sqli.php"): {
        "vulnerable_function": "get_user_vulnerable",
        "vuln_type": "SQL Injection",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/xss.php"): {
        "vulnerable_function": "greet_user_vulnerable",
        "vuln_type": "XSS",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/csrf.php"): {
        "vulnerable_function": "process_transfer_vulnerable",
        "vuln_type": "CSRF",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/ssrf.php"): {
        "vulnerable_function": "fetch_url_vulnerable",
        "vuln_type": "SSRF",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/command_injection.php"): {
        "vulnerable_function": "ping_host_vulnerable",
        "vuln_type": "Command Injection",
        "language": "php",
        "tool": "phpcs",
    },

    # ── NEW: Advanced / Novel vulnerabilities ─────────────────────────────────

    # Python — semantic vulnerabilities rule-based tools cannot detect
    str(BASE / "python/ssti.py"): {
        "vulnerable_function": "greet_vulnerable",
        "vuln_type": "Server-Side Template Injection",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/deserialize.py"): {
        "vulnerable_function": "load_user_session_vulnerable",
        "vuln_type": "Insecure Deserialization",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/jwt_confusion.py"): {
        "vulnerable_function": "verify_token_vulnerable",
        "vuln_type": "JWT Algorithm Confusion",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/xxe.py"): {
        "vulnerable_function": "parse_xml_vulnerable",
        "vuln_type": "XML External Entity",
        "language": "python",
        "tool": "bandit",
    },
    str(BASE / "python/mass_assignment.py"): {
        "vulnerable_function": "update_profile_vulnerable",
        "vuln_type": "Mass Assignment",
        "language": "python",
        "tool": "bandit",
    },

    # JavaScript — logic-level vulnerabilities
    str(BASE / "javascript/prototype_pollution.js"): {
        "vulnerable_function": "deepMergeVulnerable",
        "vuln_type": "Prototype Pollution",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/nosql_injection.js"): {
        "vulnerable_function": "route:/login_vulnerable",
        "vuln_type": "NoSQL Injection",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/jwt_none.js"): {
        "vulnerable_function": "verifyTokenVulnerable",
        "vuln_type": "JWT None Algorithm",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/open_redirect.js"): {
        "vulnerable_function": "route:/login_vulnerable",
        "vuln_type": "Open Redirect",
        "language": "javascript",
        "tool": "eslint",
    },
    str(BASE / "javascript/regex_dos.js"): {
        "vulnerable_function": "route:/validate_input_vulnerable",
        "vuln_type": "ReDoS",
        "language": "javascript",
        "tool": "eslint",
    },

    # PHP — PHP-specific logic vulnerabilities
    str(BASE / "php/object_injection.php"): {
        "vulnerable_function": "load_preferences_vulnerable",
        "vuln_type": "PHP Object Injection",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/lfi.php"): {
        "vulnerable_function": "render_page_vulnerable",
        "vuln_type": "Local File Inclusion",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/type_juggling.php"): {
        "vulnerable_function": "verify_password_hash_vulnerable",
        "vuln_type": "PHP Type Juggling",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/zip_slip.php"): {
        "vulnerable_function": "extract_upload_vulnerable",
        "vuln_type": "Zip Slip",
        "language": "php",
        "tool": "phpcs",
    },
    str(BASE / "php/response_splitting.php"): {
        "vulnerable_function": "redirect_after_login_vulnerable",
        "vuln_type": "HTTP Response Splitting",
        "language": "php",
        "tool": "phpcs",
    },
}

# ── Helpers ────────────────────────────────────────────────────────────────────

def _webscan_detected(result: dict, gt: dict) -> bool:
    """Return True if WEBSCAN found the vulnerable function."""
    for finding in result.get("findings", []):
        if finding.get("vulnerable"):
            fn = finding.get("function", "")
            if fn == gt["vulnerable_function"] or gt["vulnerable_function"] in fn:
                return True
            # also accept any finding flagged for the same file
            if finding.get("vuln_type") and gt["vuln_type"].lower() in (
                finding.get("vuln_type") or ""
            ).lower():
                return True
    return False


def _webscan_false_positive(result: dict, gt: dict) -> bool:
    """Return True if WEBSCAN flagged the safe function."""
    safe_suffix = gt["vulnerable_function"].replace("_vulnerable", "_safe")
    for finding in result.get("findings", []):
        if finding.get("vulnerable"):
            fn = finding.get("function", "")
            if safe_suffix in fn:
                return True
    return False


def _tool_detected(findings: list[dict], gt: dict) -> bool:
    """Return True if the comparison tool found something in this file."""
    if findings and findings[0].get("error"):
        return False
    return len(findings) > 0


# ── Main ───────────────────────────────────────────────────────────────────────

def run_evaluation():
    rows = []          # per-file rows for the comparison table
    ws_metrics = {"python": [], "javascript": [], "php": []}
    tool_metrics = {"python": [], "javascript": [], "php": []}
    bandit_m = []
    eslint_m = []
    phpcs_m = []

    print("\nRunning WEBSCAN on all test files...\n")

    for filepath, gt in GROUND_TRUTH.items():
        lang = gt["language"]
        tool = gt["tool"]
        vuln_type = gt["vuln_type"]
        fname = Path(filepath).name

        # --- WEBSCAN ---
        ws_result = analyze_file(filepath, lang)
        ws_tp = 1 if _webscan_detected(ws_result, gt) else 0
        ws_fp = 1 if _webscan_false_positive(ws_result, gt) else 0
        ws_fn = 1 - ws_tp

        ws_metrics[lang].append(calculate(ws_tp, ws_fp, ws_fn))

        # --- Comparison tool ---
        if tool == "bandit":
            tool_findings = bandit_runner.run(filepath)
        elif tool == "eslint":
            tool_findings = eslint_runner.run(filepath)
        else:
            tool_findings = phpcs_runner.run(filepath)

        t_tp = 1 if _tool_detected(tool_findings, gt) else 0
        t_fp = 0
        t_fn = 1 - t_tp

        tool_metrics[lang].append(calculate(t_tp, t_fp, t_fn))
        if tool == "bandit":
            bandit_m.append(calculate(t_tp, t_fp, t_fn))
        elif tool == "eslint":
            eslint_m.append(calculate(t_tp, t_fp, t_fn))
        else:
            phpcs_m.append(calculate(t_tp, t_fp, t_fn))

        ws_sym  = "✅" if ws_tp else "❌"
        tool_sym = "✅" if t_tp else "❌"
        if tool_findings and tool_findings[0].get("error"):
            tool_sym = "⚠️ (not installed)"

        rows.append(
            {
                "language": lang.capitalize(),
                "vuln_type": vuln_type,
                "webscan": ws_sym,
                "tool": tool.upper(),
                "tool_result": tool_sym,
                "ws_result": ws_result,
                "tool_findings": tool_findings,
            }
        )

    # ── Print comparison table ─────────────────────────────────────────────────
    col1, col2, col3, col4 = 12, 20, 10, 24
    print("=" * (col1 + col2 + col3 + col4 + 7))
    print(
        f"{'Language':<{col1}} | {'Vuln Type':<{col2}} | {'WEBSCAN':<{col3}} | {'Comparison Tool':<{col4}}"
    )
    print("=" * (col1 + col2 + col3 + col4 + 7))
    for r in rows:
        tool_col = f"{r['tool']}: {r['tool_result']}"
        print(
            f"{r['language']:<{col1}} | {r['vuln_type']:<{col2}} | {r['webscan']:<{col3}} | {tool_col:<{col4}}"
        )
    print("=" * (col1 + col2 + col3 + col4 + 7))

    # ── Aggregate metrics ──────────────────────────────────────────────────────
    ws_all   = aggregate(ws_metrics["python"] + ws_metrics["javascript"] + ws_metrics["php"])
    ban_all  = aggregate(bandit_m)
    esl_all  = aggregate(eslint_m)
    php_all  = aggregate(phpcs_m)

    print("\n")
    mc1, mc2, mc3, mc4, mc5 = 16, 10, 10, 10, 10
    print("=" * (mc1 + mc2 + mc3 + mc4 + mc5 + 9))
    print(
        f"{'Metric':<{mc1}} | {'WEBSCAN':>{mc2}} | {'Bandit':>{mc3}} | {'ESLint':>{mc4}} | {'PHPCS':>{mc5}}"
    )
    print("=" * (mc1 + mc2 + mc3 + mc4 + mc5 + 9))
    for label, key in [("Precision (%)", "precision"), ("Recall (%)", "recall"), ("F1 Score (%)", "f1")]:
        print(
            f"{label:<{mc1}} | {ws_all[key]:>{mc2}} | {ban_all[key]:>{mc3}} | {esl_all[key]:>{mc4}} | {php_all[key]:>{mc5}}"
        )
    print("=" * (mc1 + mc2 + mc3 + mc4 + mc5 + 9))

    # ── Save JSON ──────────────────────────────────────────────────────────────
    output = {
        "rows": [
            {k: v for k, v in r.items() if k not in ("ws_result", "tool_findings")}
            for r in rows
        ],
        "metrics": {
            "webscan": ws_all,
            "bandit": ban_all,
            "eslint": esl_all,
            "phpcs": php_all,
        },
        "per_language": {
            lang: {
                "webscan": aggregate(ws_metrics[lang]),
                "tool": aggregate(tool_metrics[lang]),
            }
            for lang in ("python", "javascript", "php")
        },
        "detailed_results": [
            {
                "filepath": r["ws_result"]["filepath"],
                "language": r["language"],
                "vuln_type": r["vuln_type"],
                "webscan_findings": r["ws_result"]["findings"],
                "tool_findings": r["tool_findings"],
                "model": r["ws_result"]["model"],
                "total_tokens": r["ws_result"]["total_tokens"],
            }
            for r in rows
        ],
    }

    out_path = Path(__file__).parent / "results" / "eval_results.json"
    out_path.parent.mkdir(exist_ok=True)
    out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False))
    print(f"\nResults saved to: {out_path}")


if __name__ == "__main__":
    run_evaluation()
