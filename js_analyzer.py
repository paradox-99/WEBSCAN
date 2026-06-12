from google import genai
from dotenv import load_dotenv
import os
import json
import time
from js_chunker import chunk_js_file

load_dotenv()

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
MODEL  = "gemini-3.1-flash-lite"

# Express.js specific taint sources
JS_TAINT_SOURCES = [
    "req.body",
    "req.query",
    "req.params",
    "req.headers",
    "req.cookies",
    "req.files",
    "process.env",
    "document.cookie",
    "localStorage",
    "sessionStorage",
    "window.location",
    "location.href",
    "location.search",
]

# Express.js specific dangerous sinks
JS_TAINT_SINKS = {
    "db.query":           "SQL Injection",
    "connection.query":   "SQL Injection",
    "pool.query":         "SQL Injection",
    "sequelize.query":    "SQL Injection",
    "mongoose.find":      "NoSQL Injection",
    "collection.find":    "NoSQL Injection",
    "eval(":              "Code Injection",
    "exec(":              "Command Injection",
    "spawn(":             "Command Injection",
    "innerHTML":          "XSS",
    "outerHTML":          "XSS",
    "document.write":     "XSS",
    "dangerouslySetInnerHTML": "XSS",
    "res.send":           "XSS",
    "res.render":         "XSS",
    "fetch(":             "SSRF",
    "axios.get":          "SSRF",
    "axios.post":         "SSRF",
    "http.request":       "SSRF",
    "fs.readFile":        "Path Traversal",
    "fs.writeFile":       "Path Traversal",
    "fs.unlink":          "Path Traversal",
    "readFileSync":       "Path Traversal",
    "jwt.sign":           "Weak JWT",
    "md5(":               "Weak Hashing",
    "Math.random":        "Insecure Randomness",
}


def analyze_js_chunk(chunk, retries=3, wait=10):
    """Send a JS function chunk to LLM for security analysis."""

    # detect if this is a route handler
    code = chunk["code"]
    is_route = any(x in code for x in [
        "router.", "app.get", "app.post",
        "app.put", "app.delete", "app.patch",
        "req,", "req,res", "req, res"
    ])

    # detect if frontend React component
    is_react = any(x in code for x in [
        "useState", "useEffect", "JSX",
        "return (", "return(<", "className",
        "dangerouslySetInnerHTML"
    ])

    context = ""
    if is_route:
        context = "This is an Express.js route handler."
    elif is_react:
        context = "This is a React component."

    # check for taint sources
    found_sources = [s for s in JS_TAINT_SOURCES if s in code]
    found_sinks   = [s for s in JS_TAINT_SINKS   if s in code]

    taint_hint = ""
    if found_sources:
        taint_hint += f"\nUser input sources detected: {', '.join(found_sources)}"
    if found_sinks:
        taint_hint += f"\nDangerous operations detected: {', '.join(found_sinks)}"

    prompt = f"""
You are an expert web application security researcher specializing in
Node.js, Express.js, and React security vulnerabilities.

{context}
Analyze the following JavaScript function for security vulnerabilities.

Look specifically for:
- SQL Injection / NoSQL Injection
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Server-Side Request Forgery (SSRF)
- Command Injection
- Path Traversal
- Insecure Direct Object Reference (IDOR)
- Broken Authentication / JWT issues
- Sensitive Data Exposure
- Hardcoded secrets or API keys
- Missing input validation
- Insecure dependencies usage
{taint_hint}

Function name: {chunk['name']}
File: {chunk['file']}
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
    "fix": "one concrete sentence describing the JavaScript/Node.js fix",
    "owasp_category": "OWASP Top 10 category or null"
}}
"""

    for attempt in range(1, retries + 1):
        try:
            response = client.models.generate_content(
                model=MODEL,
                contents=prompt
            )

            raw = response.text.strip()
            raw = raw.replace("```json", "").replace("```", "").strip()
            result = json.loads(raw)

            result["function_name"] = chunk["name"]
            result["start_line"]    = chunk["start_line"]
            result["end_line"]      = chunk["end_line"]
            result["source_file"]   = chunk["file"]
            result["model"]         = MODEL
            result["is_route"]      = is_route
            result["is_react"]      = is_react

            # token usage
            result["input_tokens"]  = 0
            result["output_tokens"] = 0
            if hasattr(response, "usage_metadata") and response.usage_metadata:
                result["input_tokens"]  = (
                    response.usage_metadata.prompt_token_count or 0
                )
                result["output_tokens"] = (
                    response.usage_metadata.candidates_token_count or 0
                )

            return result

        except json.JSONDecodeError:
            return {
                "function_name": chunk["name"],
                "start_line":    chunk["start_line"],
                "end_line":      chunk["end_line"],
                "source_file":   chunk["file"],
                "vulnerable":    False,
                "vuln_type":     None,
                "line_number":   None,
                "severity":      None,
                "explanation":   "Could not parse LLM response",
                "fix":           "N/A",
                "owasp_category":None,
                "model":         MODEL,
                "input_tokens":  0,
                "output_tokens": 0
            }

        except Exception as e:
            error_msg = str(e)
            if "503" in error_msg or "UNAVAILABLE" in error_msg:
                print(f"  [!] Server unavailable. "
                      f"Attempt {attempt}/{retries}. Retrying in {wait}s...")
                time.sleep(wait)
            elif "429" in error_msg or "RESOURCE_EXHAUSTED" in error_msg:
                print(f"  [!] Rate limit. Waiting 30s...")
                time.sleep(30)
            else:
                print(f"  [!] Error: {error_msg}")
                break

    return {
        "function_name": chunk["name"],
        "start_line":    chunk["start_line"],
        "end_line":      chunk["end_line"],
        "source_file":   chunk["file"],
        "vulnerable":    False,
        "vuln_type":     None,
        "line_number":   None,
        "severity":      None,
        "explanation":   "All retry attempts failed",
        "fix":           "N/A",
        "owasp_category":None,
        "model":         MODEL,
        "input_tokens":  0,
        "output_tokens": 0
    }


def analyze_js_file(filepath):
    """Analyze a single JavaScript file."""
    print(f"\n[WEBSCAN] Analyzing: {filepath}")
    print("=" * 50)

    chunks = chunk_js_file(filepath)
    if not chunks:
        print(f"  [!] No functions found in {filepath}")
        return {
            "findings":            [],
            "model":               MODEL,
            "total_input_tokens":  0,
            "total_output_tokens": 0,
            "total_tokens":        0
        }

    print(f"[WEBSCAN] Found {len(chunks)} functions\n")

    findings     = []
    total_input  = 0
    total_output = 0
    total_all    = 0

    for i, chunk in enumerate(chunks):
        print(f"[{i+1}/{len(chunks)}] Scanning: {chunk['name']}() "
              f"(lines {chunk['start_line']}-{chunk['end_line']})")
        result = analyze_js_chunk(chunk)
        findings.append(result)

        total_input  += result.get("input_tokens",  0)
        total_output += result.get("output_tokens", 0)
        total_all    += result.get("input_tokens", 0) + \
                        result.get("output_tokens", 0)

        time.sleep(2)

    vulnerable = [f for f in findings if f.get("vulnerable")]
    print(f"\n[WEBSCAN] {len(vulnerable)}/{len(findings)} "
          f"functions vulnerable")

    return {
        "findings":            findings,
        "model":               MODEL,
        "total_input_tokens":  total_input,
        "total_output_tokens": total_output,
        "total_tokens":        total_all
    }


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        result   = analyze_js_file(sys.argv[1])
        findings = result["findings"]
        vulns    = [f for f in findings if f.get("vulnerable")]

        print(f"\n{'='*50}")
        print(f"  VULNERABILITIES FOUND: {len(vulns)}")
        print(f"{'='*50}")
        for v in vulns:
            print(f"\n[{v.get('severity')}] {v.get('vuln_type')}")
            print(f"  Function : {v.get('function_name')}()")
            print(f"  File     : {v.get('source_file')}")
            print(f"  Line     : {v.get('line_number')}")
            print(f"  OWASP    : {v.get('owasp_category')}")
            print(f"  Problem  : {v.get('explanation')}")
            print(f"  Fix      : {v.get('fix')}")
    else:
        print("Usage: python js_analyzer.py path/to/file.js")