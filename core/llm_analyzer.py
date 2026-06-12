import json
import os
import time
import re
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from google import genai

# Read model from .env (LLM_MODEL), fall back to gemini-2.5-flash-lite
_MODEL = os.getenv("LLM_MODEL", "gemini-3.1-flash-lite")
_client: genai.Client | None = None


def _get_client() -> genai.Client:
    global _client
    if _client is None:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY not set in environment / .env")
        _client = genai.Client(api_key=api_key)
    return _client


# ── Prompt builder ─────────────────────────────────────────────────────────────


def _build_prompt(chunk: dict, language: str) -> str:
    return f"""You are an expert security code auditor specializing in {language.upper()}.

Carefully read the function below and determine whether it contains ANY security vulnerability.
Do NOT rely on a fixed checklist — reason from first principles about how the code handles
untrusted input, external resources, authentication, authorization, cryptography, and data exposure.

Function to analyse:
```{language}
{chunk["code"]}
```
File: {chunk["file"]}  Function: {chunk["name"]}  Lines: {chunk["start_line"]}–{chunk["end_line"]}

Instructions:
1. If the function is vulnerable, identify the most critical issue.
2. Write a clear, plain-English description of WHY it is vulnerable and WHAT an attacker could do.
3. Provide a concrete, specific fix — show the corrected code pattern or the exact change needed.
4. Assign the matching OWASP Top 10 2021 category if applicable.
5. If no vulnerability exists, set "vulnerable" to false and all other fields to null.

Respond ONLY with a JSON object — no markdown fences, no extra text:
{{
  "vulnerable": true | false,
  "vuln_type": "<concise vulnerability name, e.g. SQL Injection, or null>",
  "line_number": <most relevant line number as integer, or null>,
  "severity": "High" | "Medium" | "Low" | "None",
  "description": "<2-3 sentences explaining what is wrong and what an attacker can do>",
  "fix": "<specific fix: show the corrected code pattern or exact change required>",
  "owasp_category": "<e.g. A03:2021 – Injection, or null>"
}}"""


# ── Core API call ──────────────────────────────────────────────────────────────

def _call_api(prompt: str) -> tuple[dict, int, int]:
    """Returns (parsed_json, input_tokens, output_tokens).  Retries on 503/429."""
    client = _get_client()
    last_exc: Exception | None = None

    for attempt in range(3):
        try:
            response = client.models.generate_content(
                model=_MODEL, contents=prompt
            )
            input_tokens = 0
            output_tokens = 0
            if hasattr(response, "usage_metadata") and response.usage_metadata:
                input_tokens = response.usage_metadata.prompt_token_count or 0
                output_tokens = response.usage_metadata.candidates_token_count or 0

            raw = response.text.strip()
            raw = re.sub(r"^```[a-z]*\n?", "", raw)
            raw = re.sub(r"\n?```$", "", raw)
            return json.loads(raw), input_tokens, output_tokens

        except json.JSONDecodeError as exc:
            # Model returned non-JSON — log and break immediately (no retry)
            last_exc = exc
            print(f"[WEBSCAN] JSON parse error on attempt {attempt+1}: {exc}")
            break

        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            print(f"[WEBSCAN] API error (attempt {attempt+1}/3): {str(exc)[:120]}")

            if "503" in msg or "service unavailable" in msg:
                print(f"[WEBSCAN] 503 – waiting 10s before retry...")
                time.sleep(10)
            elif "429" in msg or "quota" in msg or "resource_exhausted" in msg:
                # Daily quota exhausted — no point retrying
                if "day" in msg or "limit: 500" in msg or "limit: 0" in msg:
                    print(f"[WEBSCAN] Daily quota exhausted for model {_MODEL}. "
                          f"Try again tomorrow or switch model in .env (LLM_MODEL).")
                    break
                print(f"[WEBSCAN] Rate limit – waiting 30s before retry...")
                time.sleep(30)
            else:
                break

    # Surface the error clearly instead of silently returning "not vulnerable"
    error_msg = str(last_exc) if last_exc else "Unknown API error"
    # Shorten quota errors for display
    if "RESOURCE_EXHAUSTED" in error_msg or "quota" in error_msg.lower():
        error_msg = (f"API quota exhausted for model '{_MODEL}'. "
                     f"Daily free-tier limit reached. "
                     f"Please wait until tomorrow or change LLM_MODEL in .env.")

    return (
        {
            "vulnerable": None,          # None = unknown, not False
            "vuln_type": "API_ERROR",
            "line_number": None,
            "severity": "Error",
            "description": f"⚠ {error_msg}",
            "fix": None,
            "owasp_category": None,
        },
        0,
        0,
    )


# ── Public API ─────────────────────────────────────────────────────────────────

def analyze_chunks(chunks: list[dict], language: str) -> dict:
    """Analyze a list of chunks and return aggregated result."""
    findings = []
    total_in = total_out = 0

    for chunk in chunks:
        prompt = _build_prompt(chunk, language)
        result, in_tok, out_tok = _call_api(prompt)
        total_in += in_tok
        total_out += out_tok

        findings.append(
            {
                "function": chunk["name"],
                "start_line": chunk["start_line"],
                "end_line": chunk["end_line"],
                "file": chunk["file"],
                **result,
            }
        )
        time.sleep(4)

    return {
        "language": language,
        "findings": findings,
        "model": _MODEL,
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_tokens": total_in + total_out,
    }


def analyze_file(filepath: str, language: str | None = None) -> dict:
    """Detect language from extension if not provided, chunk, then analyze."""
    ext_map = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".php": "php"}
    if language is None:
        ext = Path(filepath).suffix.lower()
        language = ext_map.get(ext, "python")

    if language == "python":
        from core.py_chunker import extract_chunks
    elif language == "javascript":
        from core.js_chunker import extract_chunks
    elif language == "php":
        from core.php_chunker import extract_chunks
    else:
        raise ValueError(f"Unsupported language: {language}")

    chunks = extract_chunks(filepath)
    result = analyze_chunks(chunks, language)
    result["filepath"] = filepath
    return result


def analyze_project(project_path: str) -> list[dict]:
    """Recursively scan every supported source file under project_path."""
    ext_map = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".php": "php"}
    results = []
    for path in Path(project_path).rglob("*"):
        if path.is_file() and path.suffix.lower() in ext_map:
            language = ext_map[path.suffix.lower()]
            result = analyze_file(str(path), language)
            results.append(result)
    return results
