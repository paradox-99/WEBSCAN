import os
import json
import subprocess
from analyzer import analyze_file

DVWA_FILES = [
    "dvwa_python/sqli.py",
    "dvwa_python/xss_reflected.py",
    "dvwa_python/xss_stored.py",
    "dvwa_python/csrf.py",
    "dvwa_python/command_injection.py",
]

# Known vulnerabilities in each file
GROUND_TRUTH = {
    "dvwa_python/sqli.py": [
        {"function": "get_user",     "vuln_type": "SQL Injection"}
    ],
    "dvwa_python/xss_reflected.py": [
        {"function": "render_hello", "vuln_type": "XSS"}
    ],
    "dvwa_python/xss_stored.py": [
        {"function": "display_comments", "vuln_type": "XSS"},
        {"function": "store_comment",    "vuln_type": "SQL Injection"}
    ],
    "dvwa_python/csrf.py": [
        {"function": "change_password", "vuln_type": "CSRF"}
    ],
    "dvwa_python/command_injection.py": [
        {"function": "ping_host", "vuln_type": "Command Injection"}
    ],
}


def run_bandit_on_file(filepath):
    try:
        result = subprocess.run(
            ["bandit", "-r", filepath, "-f", "json"],
            capture_output=True, text=True
        )
        data = json.loads(result.stdout)
        return data.get("results", [])
    except Exception:
        return []


def evaluate_webscan(filepath, ground_truth):
    result   = analyze_file(filepath)
    findings = result["findings"]

    detected   = []
    missed     = []
    fp_list    = []

    webscan_vulns = [f for f in findings if f.get("vulnerable")]

    for truth in ground_truth:
        found = any(
            truth["function"].lower() in f.get("function_name", "").lower()
            for f in webscan_vulns
        )
        if found:
            detected.append(truth)
        else:
            missed.append(truth)

    # false positives — flagged but not in ground truth
    truth_functions = [t["function"] for t in ground_truth]
    for f in webscan_vulns:
        if not any(t.lower() in f.get("function_name","").lower()
                   for t in truth_functions):
            fp_list.append(f)

    return {
        "total_ground_truth": len(ground_truth),
        "detected":           len(detected),
        "missed":             len(missed),
        "false_positives":    len(fp_list),
        "detected_list":      detected,
        "missed_list":        missed,
        "fp_list":            fp_list
    }


def evaluate_bandit(filepath, ground_truth):
    bandit_results = run_bandit_on_file(filepath)

    detected = 0
    missed   = 0

    vuln_keyword_map = {
        "SQL Injection":      ["sql", "B608"],
        "XSS":                ["xss", "B703", "B704"],
        "CSRF":               ["csrf"],
        "Command Injection":  ["B602", "B603", "subprocess"],
    }

    for truth in ground_truth:
        found = False
        keywords = vuln_keyword_map.get(truth["vuln_type"], [])
        for b in bandit_results:
            test_id   = b.get("test_id", "").lower()
            test_name = b.get("test_name", "").lower()
            if any(k.lower() in test_id or k.lower() in test_name
                   for k in keywords):
                found = True
                break
        if found:
            detected += 1
        else:
            missed += 1

    return {
        "total_ground_truth": len(ground_truth),
        "detected":           detected,
        "missed":             missed,
        "false_positives":    max(0, len(bandit_results) - detected)
    }


def calculate_metrics(detected, total, false_positives):
    tp = detected
    fn = total - detected
    fp = false_positives

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0)

    return {
        "precision": round(precision * 100, 1),
        "recall":    round(recall    * 100, 1),
        "f1_score":  round(f1        * 100, 1)
    }


def run_full_evaluation():
    print("\n" + "=" * 60)
    print("       WEBSCAN EVALUATION ON DVWA-EQUIVALENT FILES")
    print("=" * 60)

    ws_total_detected = 0
    ws_total_truth    = 0
    ws_total_fp       = 0

    bd_total_detected = 0
    bd_total_truth    = 0
    bd_total_fp       = 0

    file_results = []

    for filepath in DVWA_FILES:
        if not os.path.exists(filepath):
            print(f"[SKIP] {filepath} not found")
            continue

        print(f"\n[EVAL] Evaluating: {filepath}")
        truth = GROUND_TRUTH.get(filepath, [])

        # WEBSCAN evaluation
        ws = evaluate_webscan(filepath, truth)
        ws_total_detected += ws["detected"]
        ws_total_truth    += ws["total_ground_truth"]
        ws_total_fp       += ws["false_positives"]

        # Bandit evaluation
        bd = evaluate_bandit(filepath, truth)
        bd_total_detected += bd["detected"]
        bd_total_truth    += bd["total_ground_truth"]
        bd_total_fp       += bd["false_positives"]

        print(f"  WEBSCAN : {ws['detected']}/{ws['total_ground_truth']} detected, "
              f"{ws['false_positives']} false positives")
        print(f"  Bandit  : {bd['detected']}/{bd['total_ground_truth']} detected, "
              f"{bd['false_positives']} false positives")

        file_results.append({
            "file":    filepath,
            "webscan": ws,
            "bandit":  bd
        })

    # calculate overall metrics
    ws_metrics = calculate_metrics(
        ws_total_detected, ws_total_truth, ws_total_fp
    )
    bd_metrics = calculate_metrics(
        bd_total_detected, bd_total_truth, bd_total_fp
    )

    print("\n" + "=" * 60)
    print("              OVERALL RESULTS")
    print("=" * 60)
    print(f"\n{'Metric':<20} {'WEBSCAN':>10} {'Bandit':>10}")
    print("-" * 40)
    print(f"{'Total Detected':<20} "
          f"{ws_total_detected:>10} {bd_total_detected:>10}")
    print(f"{'Total Ground Truth':<20} "
          f"{ws_total_truth:>10} {bd_total_truth:>10}")
    print(f"{'False Positives':<20} "
          f"{ws_total_fp:>10} {bd_total_fp:>10}")
    print(f"{'Precision (%)':<20} "
          f"{ws_metrics['precision']:>10} {bd_metrics['precision']:>10}")
    print(f"{'Recall (%)':<20} "
          f"{ws_metrics['recall']:>10} {bd_metrics['recall']:>10}")
    print(f"{'F1 Score (%)':<20} "
          f"{ws_metrics['f1_score']:>10} {bd_metrics['f1_score']:>10}")
    print("=" * 60)

    # save results
    eval_results = {
        "webscan_metrics": ws_metrics,
        "bandit_metrics":  bd_metrics,
        "webscan_totals": {
            "detected":        ws_total_detected,
            "ground_truth":    ws_total_truth,
            "false_positives": ws_total_fp
        },
        "bandit_totals": {
            "detected":        bd_total_detected,
            "ground_truth":    bd_total_truth,
            "false_positives": bd_total_fp
        },
        "file_results": file_results
    }

    with open("evaluation/eval_results.json", "w") as f:
        json.dump(eval_results, f, indent=4)

    print("\n[EVAL] Results saved to evaluation/eval_results.json")
    return eval_results


if __name__ == "__main__":
    os.makedirs("evaluation", exist_ok=True)
    run_full_evaluation()