from groq import Groq
from dotenv import load_dotenv
import os
import json
import time
from chunker import chunk_file

load_dotenv()

client = Groq(api_key=os.getenv("GROQ_API_KEY"))
MODEL = "openai/gpt-oss-120b"

def analyze_chunk(chunk, retries=3, wait=10):
    prompt = f"""
You are an expert web application security researcher.
Analyze the following Python function for security vulnerabilities.

Look specifically for:
- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Server-Side Request Forgery (SSRF)
- Command Injection
- Insecure Deserialization
- Hardcoded credentials
- Insecure file handling

Function name: {chunk['name']}
Starting at line: {chunk['start_line']}

Code:
{chunk['code']}

Respond ONLY in this exact JSON format with no extra text or markdown:
{{
    "vulnerable": true or false,
    "vuln_type": "exact vulnerability name or null",
    "line_number": exact line number as integer or null,
    "severity": "High" or "Medium" or "Low" or null,
    "explanation": "one clear sentence explaining why this is vulnerable",
    "fix": "one concrete sentence describing the fix"
}}
"""

    for attempt in range(1, retries + 1):
        try:
            response = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )
            raw = response.choices[0].message.content.strip()
            raw = raw.replace("```json", "").replace("```", "").strip()
            result = json.loads(raw)
            result["function_name"] = chunk["name"]
            result["start_line"]    = chunk["start_line"]
            result["end_line"]      = chunk["end_line"]

            # ── capture token usage and model info ──
            result["model"] = MODEL
            result["input_tokens"]  = 0
            result["output_tokens"] = 0

            if hasattr(response, "usage") and response.usage:
                result["input_tokens"]  = response.usage.prompt_tokens or 0
                result["output_tokens"] = response.usage.completion_tokens or 0
                result["total_tokens"]  = response.usage.total_tokens      or 0
            else:
                result["input_tokens"]  = 0
                result["output_tokens"] = 0
                result["total_tokens"]  = 0

            return result

        except json.JSONDecodeError:
            return {
                "function_name": chunk["name"],
                "start_line":    chunk["start_line"],
                "end_line":      chunk["end_line"],
                "vulnerable":    False,
                "vuln_type":     None,
                "line_number":   None,
                "severity":      None,
                "explanation":   "Could not parse response",
                "fix":           "N/A",
                "model":         MODEL,
                "input_tokens":  0,
                "output_tokens": 0
            }

        except Exception as e:
            error_msg = str(e)
            if "503" in error_msg or "UNAVAILABLE" in error_msg:
                print(f"  [!] Server unavailable. Attempt {attempt}/{retries}. "
                      f"Retrying in {wait}s...")
                time.sleep(wait)
            elif "429" in error_msg or "RESOURCE_EXHAUSTED" in error_msg:
                print(f"  [!] Rate limit hit. Waiting 30 seconds...")
                time.sleep(30)
            else:
                print(f"  [!] Unexpected error: {error_msg}")
                break

    return {
        "function_name": chunk["name"],
        "start_line":    chunk["start_line"],
        "end_line":      chunk["end_line"],
        "vulnerable":    False,
        "vuln_type":     None,
        "line_number":   None,
        "severity":      None,
        "explanation":   "All retry attempts failed",
        "fix":           "N/A",
        "model":         MODEL,
        "input_tokens":  0,
        "output_tokens": 0
    }


def analyze_file(filepath):
    print(f"\n[WEBSCAN] Starting analysis on: {filepath}")
    print("=" * 50)

    chunks = chunk_file(filepath)
    print(f"[WEBSCAN] Found {len(chunks)} functions to analyze\n")

    findings        = []
    total_input     = 0
    total_output    = 0
    total_all       = 0

    for i, chunk in enumerate(chunks):
        print(f"[{i+1}/{len(chunks)}] Scanning: {chunk['name']}() "
              f"(lines {chunk['start_line']}-{chunk['end_line']})")
        result = analyze_chunk(chunk)
        findings.append(result)

        total_input  += result.get("input_tokens",  0)
        total_output += result.get("output_tokens", 0)
        total_all    += result.get("total_tokens",  0)

        time.sleep(2)

    print(f"\n[WEBSCAN] Token usage summary:")
    print(f"  Model          : {MODEL}")
    print(f"  Input tokens   : {total_input}")
    print(f"  Output tokens  : {total_output}")
    print(f"  Total tokens   : {total_all}")

    return {
        "findings":            findings,
        "model":               MODEL,
        "total_input_tokens":  total_input,
        "total_output_tokens": total_output,
        "total_tokens":        total_all
    }


def print_results(findings):
    print("\n" + "=" * 50)
    print("         WEBSCAN VULNERABILITY REPORT")
    print("=" * 50)

    vulnerable = [f for f in findings if f["vulnerable"]]
    safe = [f for f in findings if not f["vulnerable"]]

    print(f"\nTotal functions scanned : {len(findings)}")
    print(f"Vulnerabilities found   : {len(vulnerable)}")
    print(f"Clean functions         : {len(safe)}")

    if not vulnerable:
        print("\n[✓] No vulnerabilities detected.")
        return

    print("\n--- VULNERABILITIES ---\n")
    for f in vulnerable:
        severity = f.get("severity", "Unknown")

        # severity color indicator
        if severity == "High":
            tag = "[HIGH]"
        elif severity == "Medium":
            tag = "[MED] "
        else:
            tag = "[LOW] "

        print(f"{tag} {f['vuln_type']} in {f['function_name']}()")
        print(f"         Line      : {f['line_number']}")
        print(f"         Problem   : {f['explanation']}")
        print(f"         Fix       : {f['fix']}")
        print()

    print("--- CLEAN FUNCTIONS ---\n")
    for f in safe:
        print(f"  [✓] {f['function_name']}()")


def save_results(findings, output_path="results2.json"):
    with open(output_path, "w") as f:
        json.dump(findings, f, indent=4)
    print(f"\n[WEBSCAN] Results saved to {output_path}")


if __name__ == "__main__":
    import sys

    # allow passing a file path as argument
    # example: python analyzer.py test_files/vulnerable_sample.py
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
    else:
        filepath = "test_files/vulnerable_sample.py"

    if not os.path.exists(filepath):
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)

    result   = analyze_file(filepath)
    findings = result["findings"]
    print_results(findings)
    save_results(findings)