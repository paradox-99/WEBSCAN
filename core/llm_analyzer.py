import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from google import genai
from google.genai import types as genai_types

from core.paths import TEST_DIRS, is_test_path, leads_outside
from core.ratelimit import RateLimiter, backoff_delay

# LLM_BACKEND = "gemini" (default) | "groq" | "deepseek" | "ollama" (local)
_BACKEND = os.getenv("LLM_BACKEND", "gemini").lower()

# Sampling temperature. Default 0.0 for deterministic, reproducible runs.
_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0"))

# Gemini config
_GEMINI_MODEL = os.getenv("LLM_MODEL", "gemini-3.5-flash-lite")
_gemini_client: genai.Client | None = None
# Seconds to wait for one reply. Without a limit, a model that never answers
# would leave the scan waiting for ever.
_GEMINI_TIMEOUT = float(os.getenv("GEMINI_TIMEOUT", "120"))

# Groq config
_GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
_groq_client = None

# DeepSeek config (OpenAI-compatible API).
_DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-v4-pro")
_DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
_deepseek_client = None
# Reasoning/"thinking" models ignore or reject `temperature`. Auto-detect known
# ones by name, or force with DEEPSEEK_REASONING=true in .env.
def _deepseek_reasons(model: str) -> bool:
    return (os.getenv("DEEPSEEK_REASONING", "").strip().lower() in ("1", "true", "yes")
            or any(k in model.lower()
                   for k in ("reasoner", "v4-pro", "thinking", "-r1", "think")))

# Ollama config (a model running on this machine; no code leaves it).
# The native /api/chat endpoint is used rather than Ollama's OpenAI-compatible
# one because only the native API lets a request set the context window, and
# Ollama's default (2-4K tokens) silently cuts off longer prompts.
_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
_OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "16384"))
# Local generation is slow, and requests queue behind each other on one GPU.
_OLLAMA_TIMEOUT = float(os.getenv("OLLAMA_TIMEOUT", "600"))

# Legacy sequential path only. The concurrent scanner paces itself with a
# RateLimiter instead, so this defaults to 0 (no blind sleeping).
_CHUNK_DELAY = float(os.getenv("WEBSCAN_CHUNK_DELAY", "0"))

_DEFAULT_MODEL_FOR = {
    "gemini": _GEMINI_MODEL,
    "groq": _GROQ_MODEL,
    "deepseek": _DEEPSEEK_MODEL,
    "ollama": _OLLAMA_MODEL,
}

# Active model name (used in result payloads)
_MODEL = _DEFAULT_MODEL_FOR.get(_BACKEND, _GEMINI_MODEL)


def resolve_backend(backend: str | None = None, model: str | None = None) -> tuple[str, str]:
    """Return the (backend, model) pair to use for a call."""
    b = (backend or _BACKEND).lower()
    if b not in _DEFAULT_MODEL_FOR:
        b = "gemini"
    return b, (model or _DEFAULT_MODEL_FOR[b])


# Offered in the Model dropdown besides each backend's default model. Change
# them with GEMINI_MODELS, GROQ_MODELS, ... (comma-separated) in .env.
_MORE_MODELS = {
    "gemini": "gemini-3.1-flash-lite,gemini-3.5-flash",
    "groq": "",
    "deepseek": "deepseek-flash,deepseek-v4-pro",
}


def model_choices(backend: str, installed: list[str] | None = None) -> list[str]:
    """The backend's default model first, then the others on offer. For Ollama
    those are whatever the server has pulled, unless OLLAMA_MODELS says."""
    listed = os.getenv(f"{backend.upper()}_MODELS")
    if listed is None:
        more = installed or [] if backend == "ollama" else _MORE_MODELS[backend].split(",")
    else:
        more = listed.split(",")
    default = _DEFAULT_MODEL_FOR[backend]
    names = [default] + [m.strip() for m in more]
    if backend == "ollama":              # `x` and `x:latest` are one model
        names = [n for n in names if n == default or not _ollama_has(default, [n])]
    return list(dict.fromkeys(n for n in names if n))


def plan_of(backend: str, model: str) -> str:
    """How a model is usually paid for: "local", "free-tier" or "paid".

    A guess for the picker, not a fact about the account: no API says which plan
    a key is on, and providers change their terms. <BACKEND>_PLAN=free|paid in
    .env states it."""
    if backend == "ollama":
        return "local"
    stated = os.getenv(f"{backend.upper()}_PLAN", "").strip().lower()
    if stated in ("free", "paid"):
        return "free-tier" if stated == "free" else "paid"
    if backend == "groq" or (backend == "gemini" and "flash" in model):
        return "free-tier"
    return "paid"


def _list_models(backend: str) -> list[str]:
    """Model names the API key may use. Sends the key and nothing else."""
    if backend == "gemini":
        client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"),
                              http_options=genai_types.HttpOptions(timeout=6000))
        return [m.name.removeprefix("models/") for m in client.models.list()]
    client = _get_groq_client() if backend == "groq" else _get_deepseek_client()
    return [m.id for m in client.with_options(timeout=6, max_retries=0).models.list().data]


_key_checks: dict[str, tuple[float, set[str] | None, str | None]] = {}
_KEY_CHECK_TTL = 10 * 60


def check_key(backend: str) -> tuple[set[str] | None, str | None]:
    """(models the key can use, why it cannot be used). Both are None when the
    provider could not be asked: being offline must not disable a good key."""
    hit = _key_checks.get(backend)
    if hit and time.time() - hit[0] < _KEY_CHECK_TTL:
        return hit[1], hit[2]
    models, problem = None, None
    try:
        models = set(_list_models(backend))
    except Exception as exc:                           # noqa: BLE001
        msg = str(exc).lower()
        if re.search(r"\b40[13]\b|invalid.{0,10}api.?key|api key not valid|expired|"
                     r"unauthenticated|permission_denied", msg):
            problem = "API key expired" if "expired" in msg else "API key rejected"
    _key_checks[backend] = (time.time(), models, problem)
    return models, problem


def available_backends() -> list[dict]:
    """Every model on offer, and whether it can be used, for the model picker.

    Cloud models need an API key the provider accepts. Ollama needs no key, so
    its models count as configured when the server answers and has them."""
    keys = {"gemini": "GEMINI_API_KEY", "groq": "GROQ_API_KEY",
            "deepseek": "DEEPSEEK_API_KEY"}
    with ThreadPoolExecutor(max_workers=len(keys)) as pool:
        checks = {name: pool.submit(check_key, name)
                  for name, env in keys.items() if os.getenv(env)}
    out = []

    def add(backend: str, model: str, reason: str | None) -> None:
        out.append({"backend": backend, "model": model, "configured": reason is None,
                    "plan": plan_of(backend, model),
                    "reason": reason, "local": backend == "ollama",
                    "default": backend == _BACKEND and model == _DEFAULT_MODEL_FOR[backend]})

    for name in keys:
        usable, problem = checks[name].result() if name in checks else (None, "no API key")
        for model in model_choices(name):
            add(name, model, problem or (None if usable is None or model in usable
                                         else "not available for this key"))

    status = ollama_status()
    for model in model_choices("ollama", status["models"]):
        if _ollama_has(model, status["models"]):
            add("ollama", model, None)
        else:
            add("ollama", model, status["reason"] if not status["models"]
                else f"model not pulled — run: ollama pull {model}")
    return out


# ── Ollama ─────────────────────────────────────────────────────────────────────

class OllamaUnavailable(RuntimeError):
    """The Ollama server is not running or does not have the model. Retrying
    will not help, so _classify_error treats it as fatal."""


_ollama_probe: tuple[float, dict] | None = None
_OLLAMA_PROBE_TTL = 15.0


def _ollama_has(model: str, installed: list[str]) -> bool:
    """`qwen2.5-coder` matches an installed `qwen2.5-coder:latest`."""
    want = model if ":" in model else f"{model}:latest"
    return any(m == model or m == want for m in installed)


def ollama_status(refresh: bool = False) -> dict:
    """{"ready": bool, "reason": str | None, "models": [...]}.

    Probes the server's model list with a short timeout and caches the answer
    for a few seconds, since the UI and the cost estimate both ask."""
    global _ollama_probe
    now = time.time()
    if not refresh and _ollama_probe and now - _ollama_probe[0] < _OLLAMA_PROBE_TTL:
        return _ollama_probe[1]
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(f"{_OLLAMA_URL}/api/tags", timeout=0.8) as resp:
            models = [m.get("name", "") for m in json.load(resp).get("models", [])]
        if _ollama_has(_OLLAMA_MODEL, models):
            status = {"ready": True, "reason": None, "models": models}
        else:
            status = {"ready": False, "models": models,
                      "reason": f"model not pulled — run: ollama pull {_OLLAMA_MODEL}"}
    except (urllib.error.URLError, OSError, ValueError):
        status = {"ready": False, "models": [],
                  "reason": f"Ollama not running at {_OLLAMA_URL}"}
    _ollama_probe = (now, status)
    return status


def _ollama_chat(prompt: str, model: str) -> dict:
    """One non-streaming /api/chat call. Returns Ollama's response body."""
    import urllib.error
    import urllib.request

    # Rough count (code runs ~3 characters per token): refuse a prompt that
    # would not fit, rather than let Ollama drop its start without a word.
    if len(prompt) / 3 > _OLLAMA_NUM_CTX - 1500:
        raise OllamaUnavailable(
            f"function too large for the {_OLLAMA_NUM_CTX}-token context window; "
            f"raise OLLAMA_NUM_CTX")
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "format": "json",          # constrained decoding: always parseable
        "options": {"temperature": _TEMPERATURE, "num_ctx": _OLLAMA_NUM_CTX},
    }).encode("utf-8")
    req = urllib.request.Request(f"{_OLLAMA_URL}/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=_OLLAMA_TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        if exc.code == 404:
            raise OllamaUnavailable(
                f"Ollama has no model {model!r} — run: ollama pull {model}") from exc
        raise RuntimeError(f"Ollama HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise TimeoutError(f"Ollama timed out after {_OLLAMA_TIMEOUT:.0f}s") from exc
        raise OllamaUnavailable(
            f"Ollama not running at {_OLLAMA_URL} ({exc.reason}) — start it with "
            f"`ollama serve`") from exc


def _get_gemini_client() -> genai.Client:
    global _gemini_client
    if _gemini_client is None:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY not set in environment / .env")
        _gemini_client = genai.Client(
            api_key=api_key,
            http_options=genai_types.HttpOptions(timeout=int(_GEMINI_TIMEOUT * 1000)))
    return _gemini_client


def _get_groq_client():
    global _groq_client
    if _groq_client is None:
        from groq import Groq
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise RuntimeError("GROQ_API_KEY not set in environment / .env")
        _groq_client = Groq(api_key=api_key)
    return _groq_client


def _get_deepseek_client():
    global _deepseek_client
    if _deepseek_client is None:
        from openai import OpenAI
        api_key = os.getenv("DEEPSEEK_API_KEY")
        if not api_key:
            raise RuntimeError("DEEPSEEK_API_KEY not set in environment / .env")
        _deepseek_client = OpenAI(api_key=api_key, base_url=_DEEPSEEK_BASE_URL)
    return _deepseek_client


# ── Prompt builder ─────────────────────────────────────────────────────────────


def _build_prompt(chunk: dict, language: str) -> str:
    entry_hint = ""
    if chunk.get("is_route"):
        if chunk.get("entry_kind") == "superglobal":
            entry_hint = (
                "\nThis function reads request data directly from a PHP superglobal "
                "($_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES/$_SERVER) — that data is "
                "directly attacker-controlled. Weigh that heavily when judging "
                "input-handling, injection and authorization issues.\n"
            )
        else:
            entry_hint = (
                "\nThis function is an HTTP route handler / middleware — its request "
                "parameters (query, body, headers, params, cookies) are directly "
                "attacker-controlled. Weigh that heavily when judging authentication, "
                "authorization and input-handling issues.\n"
            )
    if chunk.get("kind") == "top-level":
        entry_hint += (
            "\nThis is not one function: it is the file's top-level code — module "
            "statements, configuration, class attributes, decorators. Function bodies "
            "are collapsed to '...' and analysed separately, so do not report on what "
            "they might contain. Each line starts with its real line number "
            "('12| code'); use those numbers for line_number, and leave the "
            "'12| ' prefix out of a patch.\n"
        )
    if chunk.get("context"):
        # e.g. class-level guards that protect this method but sit outside it.
        entry_hint += f"\nContext outside the function: {chunk['context']}\n"
    return f"""You are an expert security code auditor specializing in {language.upper()}.

Carefully read the function below and determine whether it contains ANY security vulnerability.
Do NOT rely on a fixed checklist — reason from first principles about how the code handles
untrusted input, external resources, authentication, authorization, cryptography, and data exposure.
{entry_hint}
Function to analyse:
```{language}
{chunk["code"]}
```
File: {chunk["file"]}  Function: {chunk["name"]}  Lines: {chunk["start_line"]}–{chunk["end_line"]}

Instructions:
1. List EVERY distinct security vulnerability in the function, each as its own entry.
   Two different problems are two entries even on the same line (e.g. a SQL injection
   AND a missing authorization check). The same problem occurring several times is ONE
   entry, pointing at the most relevant line.
2. Only real vulnerabilities — no style, performance or robustness notes, and no
   generic hardening advice. Do not pad the list; most functions have zero or one issue.
3. For each: a plain-English description of WHY it is vulnerable and WHAT an attacker
   could do, a short explanation of the fix, and the matching OWASP Top 10 2021
   category if applicable.
4. For each, also a patch: the smallest edit to THIS code that fixes it, as a
   find/replace pair. "find" is one or more whole, consecutive lines copied
   character for character from the code above (same indentation), just enough to
   be unambiguous. "replace" is those lines rewritten with the fix applied, in the
   same style. If the fix needs code outside this function (an import, a config
   file, another function), patch what can be fixed here, or use null when nothing can.
5. Order entries from most to least severe. At most {_MAX_FINDINGS} entries.
6. If the function has no vulnerability, return an empty list.

Respond ONLY with a JSON object — no markdown fences, no extra text:
{{
  "findings": [
    {{
      "vuln_type": "<concise vulnerability name, e.g. SQL Injection>",
      "line_number": <most relevant line number as integer>,
      "severity": "High" | "Medium" | "Low",
      "description": "<2-3 sentences explaining what is wrong and what an attacker can do>",
      "fix": "<1-2 sentences: what to change and why it closes the hole>",
      "patch": {{"find": "<exact lines from the code above>", "replace": "<the fixed lines>"}} | null,
      "owasp_category": "<e.g. A03:2021 – Injection, or null>"
    }}
  ]
}}"""


# Upper bound on findings kept per function, so a confused reply cannot flood
# the report (and the verification pass, which costs one call per finding).
_MAX_FINDINGS = max(1, int(os.getenv("WEBSCAN_MAX_FINDINGS_PER_FUNCTION", "5")))

_SEVERITY_RANK = {"High": 0, "Medium": 1, "Low": 2}


def _normalize_findings(result) -> list[dict]:
    """Turn a model reply into a clean list of findings.

    Accepts the current `{"findings": [...]}` shape, a bare list, and the
    older single-finding `{"vulnerable": true, ...}` shape, since models
    occasionally fall back to it. Drops empty / "not vulnerable" entries,
    merges duplicates (same issue on the same line) and caps the count."""
    if isinstance(result, list):
        items = result
    elif isinstance(result, dict) and isinstance(result.get("findings"), list):
        items = result["findings"]
    elif isinstance(result, dict) and result.get("vulnerable"):
        items = [result]
    else:
        items = []

    out: list[dict] = []
    seen: set[tuple[str, object]] = set()
    for item in items:
        if not isinstance(item, dict) or item.get("vulnerable") is False:
            continue
        vuln = str(item.get("vuln_type") or "").strip()
        if not vuln or vuln.lower() in ("none", "null", "n/a"):
            continue
        severity = item.get("severity")
        if severity == "None":
            continue
        line = item.get("line_number")
        if not isinstance(line, int):
            try:
                line = int(line)
            except (TypeError, ValueError):
                line = None
        key = (re.sub(r"[^a-z0-9]", "", vuln.lower()), line)
        if key in seen:
            continue
        seen.add(key)
        patch = item.get("patch")
        if not (isinstance(patch, dict) and isinstance(patch.get("find"), str)
                and isinstance(patch.get("replace"), str) and patch["find"].strip()):
            patch = None
        out.append({
            "vuln_type": vuln,
            "line_number": line,
            "severity": severity if severity in _SEVERITY_RANK else "Medium",
            "description": item.get("description") or "",
            "fix": item.get("fix") or "",
            # Raw edit; core.patches turns it into a diff against the real file.
            "patch": {"find": patch["find"], "replace": patch["replace"]} if patch else None,
            "owasp_category": item.get("owasp_category"),
        })

    out.sort(key=lambda f: _SEVERITY_RANK[f["severity"]])
    return out[:_MAX_FINDINGS]


# ── JSON repair ────────────────────────────────────────────────────────────────

_VALID_JSON_ESCAPES = set('"\\/bfnrtu')


def _sanitize_json_strings(raw: str) -> str:
    """Repair JSON string values the model emits with bare control characters or
    invalid backslash escapes (e.g. \\d, \\', Windows paths), which json.loads
    rejects. Valid escapes (\\n, \\", \\uXXXX, ...) are left intact."""
    out = []
    in_string = False
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if not in_string:
            if ch == '"':
                in_string = True
            out.append(ch)
            i += 1
        elif ch == '"':
            in_string = False
            out.append(ch)
            i += 1
        elif ch == "\\":
            nxt = raw[i + 1] if i + 1 < n else ""
            if nxt in _VALID_JSON_ESCAPES:
                out.append(ch)      # keep valid escape (incl. \\ and \uXXXX)
                out.append(nxt)
                i += 2
            else:
                out.append("\\\\")  # escape a lone/invalid backslash
                i += 1
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_raw(raw: str) -> dict:
    raw = (raw or "").strip()
    raw = re.sub(r"^```[a-z]*\n?", "", raw)
    raw = re.sub(r"\n?```$", "", raw)
    # Some models prefix a sentence before the object; take the outermost braces.
    if not raw.startswith("{"):
        start, end = raw.find("{"), raw.rfind("}")
        if start >= 0 and end > start:
            raw = raw[start:end + 1]
    raw = _sanitize_json_strings(raw)
    return json.loads(raw)


def _error_payload(model: str, exc: Exception | None) -> tuple[dict, int, int]:
    error_msg = str(exc) if exc else "Unknown API error"
    if "RESOURCE_EXHAUSTED" in error_msg or "quota" in error_msg.lower():
        error_msg = (f"API quota exhausted for model '{model}'. "
                     f"Daily free-tier limit reached.")
    return (
        {
            "vulnerable": None,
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


# ── Retry / dispatch ───────────────────────────────────────────────────────────

_ATTEMPTS = int(os.getenv("WEBSCAN_ATTEMPTS", "4"))


def _classify_error(exc: Exception) -> str:
    if isinstance(exc, OllamaUnavailable):
        return "fatal"
    msg = str(exc).lower()
    if re.search(r"\b429\b|rate.?limit|too many requests|quota|resource_exhausted", msg):
        # A daily cap will not clear by retrying in a few seconds.
        if "day" in msg or "limit: 500" in msg or "limit: 0" in msg:
            return "fatal"
        return "rate_limit"
    if any(k in msg for k in ("503", "502", "504", "unavailable", "overloaded",
                              "timeout", "timed out", "deadline", "connection")):
        return "transient"
    return "fatal"


def _invoke(fn, model: str, limiter: RateLimiter | None) -> tuple[dict, int, int]:
    """Run a provider call with shared retry, backoff and rate-limit handling."""
    last_exc: Exception | None = None

    for attempt in range(_ATTEMPTS):
        if limiter is not None:
            limiter.acquire()
        try:
            result = fn()
            if limiter is not None:
                limiter.relax()
            return result

        except json.JSONDecodeError as exc:
            # The model replied but not with usable JSON. One retry can help;
            # more rarely does, so give it a single extra shot.
            last_exc = exc
            print(f"[WEBSCAN] JSON parse error (attempt {attempt + 1}): {exc}")
            if attempt >= 1:
                break
            time.sleep(1)

        except Exception as exc:
            last_exc = exc
            kind = _classify_error(exc)
            print(f"[WEBSCAN] {model} error (attempt {attempt + 1}/{_ATTEMPTS}, "
                  f"{kind}): {str(exc)[:140]}")
            # A timeout costs the whole limit each time: retry it only once.
            timed_out = re.search(r"timeout|timed out|deadline", str(exc), re.I)
            if kind == "fatal" or (timed_out and attempt >= 1):
                break
            if kind == "rate_limit" and limiter is not None:
                limiter.penalize()
            if attempt < _ATTEMPTS - 1:
                time.sleep(backoff_delay(attempt))

    return _error_payload(model, last_exc)


def _call_gemini(prompt: str, model: str, limiter=None) -> tuple[dict, int, int]:
    client = _get_gemini_client()

    def once():
        response = client.models.generate_content(
            model=model,
            contents=prompt,
            config=genai_types.GenerateContentConfig(temperature=_TEMPERATURE),
        )
        in_tok = out_tok = 0
        usage = getattr(response, "usage_metadata", None)
        if usage:
            in_tok = usage.prompt_token_count or 0
            # Thinking tokens are billed as output but reported separately.
            out_tok = (usage.candidates_token_count or 0) + (
                getattr(usage, "thoughts_token_count", None) or 0)
        return _parse_raw(response.text), in_tok, out_tok

    return _invoke(once, model, limiter)


def _call_openai_compatible(prompt: str, model: str, client, send_temperature: bool,
                            limiter=None) -> tuple[dict, int, int]:
    kwargs = {"temperature": _TEMPERATURE} if send_temperature else {}

    def once():
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            **kwargs,
        )
        raw = response.choices[0].message.content
        in_tok = out_tok = 0
        if getattr(response, "usage", None):
            in_tok = response.usage.prompt_tokens or 0
            out_tok = response.usage.completion_tokens or 0
        return _parse_raw(raw), in_tok, out_tok

    return _invoke(once, model, limiter)


def _call_ollama(prompt: str, model: str, limiter=None) -> tuple[dict, int, int]:
    def once():
        body = _ollama_chat(prompt, model)
        raw = (body.get("message") or {}).get("content", "")
        return (_parse_raw(raw), body.get("prompt_eval_count") or 0,
                body.get("eval_count") or 0)

    return _invoke(once, model, limiter)


def call_model(prompt: str, backend: str | None = None, model: str | None = None,
               limiter: RateLimiter | None = None) -> tuple[dict, int, int]:
    """Send a prompt to the selected backend and return (parsed, in_tok, out_tok)."""
    b, m = resolve_backend(backend, model)
    if b == "groq":
        return _call_openai_compatible(prompt, m, _get_groq_client(),
                                       send_temperature=True, limiter=limiter)
    if b == "deepseek":
        return _call_openai_compatible(prompt, m, _get_deepseek_client(),
                                       send_temperature=not _deepseek_reasons(m),
                                       limiter=limiter)
    if b == "ollama":
        return _call_ollama(prompt, m, limiter=limiter)
    return _call_gemini(prompt, m, limiter=limiter)


def _call_api(prompt: str) -> tuple[dict, int, int]:
    """Backwards-compatible dispatch using the configured backend."""
    return call_model(prompt)


# ── Public API ─────────────────────────────────────────────────────────────────

def analyze_function(chunk: dict, language: str, backend: str | None = None,
                     model: str | None = None, limiter: RateLimiter | None = None
                     ) -> tuple[list[dict], int, int, str | None]:
    """Analyse one function for every vulnerability it contains.

    Returns (findings, input_tokens, output_tokens, error). `findings` is empty
    for a clean function; `error` is set (and findings empty) when the model
    call failed, so callers can tell "safe" apart from "unknown"."""
    prompt = _build_prompt(chunk, language)
    result, in_tok, out_tok = call_model(prompt, backend, model, limiter)
    if isinstance(result, dict) and result.get("vuln_type") == "API_ERROR":
        return [], in_tok, out_tok, (result.get("description") or "API error")
    return _normalize_findings(result), in_tok, out_tok, None


def analyze_chunk(chunk: dict, language: str, backend: str | None = None,
                  model: str | None = None,
                  limiter: RateLimiter | None = None) -> tuple[dict, int, int]:
    """Analyse a single chunk in the legacy single-finding shape.

    Returns (finding, input_tokens, output_tokens). The top-level fields
    describe the most severe issue; `findings` holds all of them."""
    findings, in_tok, out_tok, error = analyze_function(
        chunk, language, backend, model, limiter)
    base = {
        "function": chunk["name"],
        "start_line": chunk["start_line"],
        "end_line": chunk["end_line"],
        "file": chunk["file"],
    }
    if error:
        return ({**base, **_error_payload(model or "", RuntimeError(error.lstrip("⚠ ")))[0]},
                in_tok, out_tok)
    if not findings:
        return {**base, "vulnerable": False, "vuln_type": None, "line_number": None,
                "severity": "None", "description": None, "fix": None,
                "owasp_category": None, "findings": []}, in_tok, out_tok
    return {**base, "vulnerable": True, **findings[0], "findings": findings}, in_tok, out_tok


def analyze_chunks(chunks: list[dict], language: str) -> dict:
    """Analyze a list of chunks sequentially and return an aggregated result.

    A simple scripting entry point. The web app goes through core.scanner
    instead, which runs the same per-chunk analysis concurrently and adds
    caching, corroboration and the verification pass.
    """
    findings = []
    total_in = total_out = 0

    for chunk in chunks:
        finding, in_tok, out_tok = analyze_chunk(chunk, language)
        total_in += in_tok
        total_out += out_tok
        findings.append(finding)
        if _CHUNK_DELAY > 0:
            time.sleep(_CHUNK_DELAY)

    return {
        "language": language,
        "findings": findings,
        "model": _MODEL,
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_tokens": total_in + total_out,
    }


EXT_MAP = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    # Components: only their <script> blocks are analysed (core.components).
    ".vue": "typescript", ".svelte": "typescript",
    ".php": "php",
}


def get_chunker(language: str):
    if language == "python":
        from core.py_chunker import extract_chunks
    elif language == "javascript":
        from core.js_chunker import extract_chunks
    elif language == "typescript":
        from core.ts_chunker import extract_chunks
    elif language == "php":
        from core.php_chunker import extract_chunks
    else:
        raise ValueError(f"Unsupported language: {language}")
    return extract_chunks


def analyze_file(filepath: str, language: str | None = None) -> dict:
    """Detect language from extension if not provided, chunk, then analyze."""
    if language is None:
        language = EXT_MAP.get(Path(filepath).suffix.lower(), "python")
    extract_chunks = get_chunker(language)
    chunks = extract_chunks(filepath)
    result = analyze_chunks(chunks, language)
    result["filepath"] = filepath
    return result


# Directories never worth auditing (dependencies, build output, vendored code).
# Skipping these avoids feeding huge minified bundles to the LLM — a single
# dependency file can be hundreds of KB / >100K tokens.
_SKIP_DIRS = {
    "node_modules", ".git", "dist", "build", "out", ".next", "coverage",
    "vendor", "bower_components", ".svelte-kit", ".nuxt", ".venv", "venv", "__pycache__", ".cache",
    ".webscan_cache", "site-packages", ".tox", ".mypy_cache", ".pytest_cache",
}
# Skip minified / bundled files even outside the dirs above.
# Type declaration files (.d.ts) hold no executable code.
_SKIP_SUFFIXES = (".min.js", ".bundle.js", ".min.jsx", ".min.mjs", ".min.cjs", ".d.ts", ".d.mts", ".d.cts")
# Hard ceiling: never send a file larger than this to the LLM (bytes).
_MAX_FILE_BYTES = int(os.getenv("WEBSCAN_MAX_FILE_BYTES", "200000"))


def collect_source_files(root: str, include_tests: bool = False
                         ) -> tuple[list[Path], int, int]:
    """Return (eligible source files, number skipped, test files skipped)
    under root.

    Accepts a single file as well as a directory; a file named directly is
    scanned even if it is a test.
    """
    root_path = Path(root)
    if root_path.is_file():
        if root_path.suffix.lower() in EXT_MAP:
            return [root_path], 0, 0
        return [], 1, 0

    # Pointing a scan at a tests folder means scanning its tests.
    include_tests = include_tests or root_path.resolve().name in TEST_DIRS
    files: list[Path] = []
    skipped = tests = 0
    for path in root_path.rglob("*"):
        if not (path.is_file() and path.suffix.lower() in EXT_MAP):
            continue
        # Only the part below the root: a project kept under ~/build/ or
        # ~/tests/ must not have every file skipped.
        rel = path.relative_to(root_path)
        if any(part in _SKIP_DIRS for part in rel.parts) or leads_outside(path, root_path):
            skipped += 1
            continue
        if not include_tests and is_test_path(rel):
            tests += 1
            continue
        try:
            too_big = path.stat().st_size > _MAX_FILE_BYTES
        except OSError:
            skipped += 1
            continue
        if path.name.endswith(_SKIP_SUFFIXES) or too_big:
            skipped += 1
            continue
        files.append(path)
    return sorted(files), skipped, tests


def analyze_project(project_path: str) -> list[dict]:
    """Recursively scan supported source files under project_path, skipping
    dependency/build/vendor directories, minified bundles, and oversized files."""
    files, skipped, _ = collect_source_files(project_path, include_tests=True)
    results = [analyze_file(str(p), EXT_MAP[p.suffix.lower()]) for p in files]
    if skipped:
        print(f"[WEBSCAN] Skipped {skipped} dependency/build/minified/oversized files")
    return results
