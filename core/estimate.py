"""Pre-scan cost and time estimate.

Runs everything a scan does before the first model call — collect files,
split them into functions, check the cache — and turns that into an
estimate per model backend:

  * scan calls   = functions not already in the cache (exact);
  * input tokens = the real prompts' length / characters-per-token;
  * output, verification calls, seconds per call = calibrated from recent
    scans with the same model when there are any, otherwise per-backend
    defaults (marked as uncalibrated — treat those as rough).

Prices are list prices per million tokens and change over time. Override
them with WEBSCAN_PRICE_<BACKEND>="<input>,<output>" (USD per 1M tokens),
e.g. WEBSCAN_PRICE_GEMINI="0.30,2.50". A free-tier key is not billed at
all; it is limited by requests per day instead.
"""
import os

from core import cache, coverage, history
from core.llm_analyzer import _build_prompt as build_scan_prompt
from core.llm_analyzer import available_backends, plan_of, resolve_backend
from core.diff import changed_lines
from core.frameworks import summary as framework_summary
from core.scanner import gather, scan_cache_key

# USD per 1M tokens (input, output), matched by substring of the model name.
# Third-party-reported list prices, last checked 2026-11; verify against the
# provider's pricing page. DeepSeek is its peak-hours rate (off-peak is half).
_PRICES: list[tuple[str, float, float]] = [
    ("gemini-3.5-flash-lite", 0.30, 2.50),
    ("gpt-oss-120b", 0.15, 0.60),
    ("deepseek-v4-pro", 1.32, 3.96),
]
PRICES_CHECKED = "2026-11"

# Used until a scan with the model has been recorded. Reasoning models write
# far more output (their hidden reasoning is billed as output tokens).
_DEFAULTS = {
    "gemini":   {"chars_per_token": 3.6, "out_scan": 350, "out_verify": 200,
                 "verify_per_call": 0.5, "latency": 2.5},
    "groq":     {"chars_per_token": 3.6, "out_scan": 800, "out_verify": 450,
                 "verify_per_call": 0.5, "latency": 1.5},
    "deepseek": {"chars_per_token": 3.6, "out_scan": 1800, "out_verify": 900,
                 "verify_per_call": 0.5, "latency": 20.0},
    # Depends entirely on the machine; a 7B model on a mid-range GPU.
    "ollama":   {"chars_per_token": 3.6, "out_scan": 450, "out_verify": 250,
                 "verify_per_call": 0.5, "latency": 12.0},
}
# The verification prompt wraps the function in ~450 tokens of instructions,
# plus up to ~1,500 of related code (core.callgraph) when there is some.
_VERIFY_OVERHEAD_TOKENS = 900


def price_for(backend: str, model: str) -> dict | None:
    if backend == "ollama":
        return {"input": 0.0, "output": 0.0, "source": "local model"}
    # The .env price is for the backend's default model; the others cost
    # something else.
    env = (os.getenv(f"WEBSCAN_PRICE_{backend.upper()}")
           if model == resolve_backend(backend)[1] else None)
    if env:
        try:
            pin, pout = (float(x) for x in env.split(","))
            return {"input": pin, "output": pout, "source": "your .env"}
        except ValueError:
            pass
    for needle, pin, pout in _PRICES:
        if needle in model:
            return {"input": pin, "output": pout,
                    "source": f"list price, checked {PRICES_CHECKED}"}
    return None


def _calibration(backend: str, model: str) -> dict:
    """Per-call figures from recent scans with this model, else defaults."""
    d = dict(_DEFAULTS.get(backend, _DEFAULTS["gemini"]))
    d["calibrated_from"] = 0
    metas = [m for m in history.recent_meta(model)
             if (m.get("usage") or {}).get("scan", {}).get("calls")
             # A capped scan verifies less than usual; it would skew the ratio.
             and not (m.get("coverage") or {}).get("max_calls")]
    if not metas:
        return d
    s = {k: sum(m["usage"]["scan"][k] for m in metas)
         for k in ("calls", "tokens_in", "tokens_out", "prompt_chars")}
    v = {k: sum(m["usage"]["verify"][k] for m in metas)
         for k in ("calls", "tokens_in", "tokens_out")}
    if s["tokens_in"]:
        d["chars_per_token"] = s["prompt_chars"] / s["tokens_in"]
    d["out_scan"] = s["tokens_out"] / s["calls"]
    d["verify_per_call"] = v["calls"] / s["calls"]
    if v["calls"]:
        d["out_verify"] = v["tokens_out"] / v["calls"]
        d["in_verify"] = v["tokens_in"] / v["calls"]
    calls = s["calls"] + v["calls"]
    secs = sum(m.get("duration_seconds") or 0 for m in metas)
    if calls >= 5 and secs:
        d["sec_per_call"] = secs / calls        # wall time, rate limits included
    d["calibrated_from"] = len(metas)
    return d


def _one(backend: str, model: str, chunks: list[dict], verify: bool,
         use_cache: bool, concurrency: int, rpm: int, max_calls: int | None = None) -> dict:
    def cached(c: dict) -> bool:
        return use_cache and cache.get(scan_cache_key(c, model)) is not None

    chunks, left, _ = coverage.within_budget(chunks, max_calls, verify, cached)
    billable = [c for c in chunks if not cached(c)]
    cal = _calibration(backend, model)

    prompt_chars = sum(len(build_scan_prompt(c, c["language"])) for c in billable)
    in_scan = prompt_chars / cal["chars_per_token"]
    code_tokens = sum(len(c["code"]) for c in billable) / cal["chars_per_token"]

    scan_calls = len(billable)
    verify_calls = round(scan_calls * cal["verify_per_call"]) if verify else 0
    if max_calls is not None:
        verify_calls = min(verify_calls, max_calls - scan_calls)
    avg_code = code_tokens / scan_calls if scan_calls else 0
    in_verify = verify_calls * cal.get("in_verify", avg_code + _VERIFY_OVERHEAD_TOKENS)

    tokens_in = round(in_scan + in_verify)
    tokens_out = round(scan_calls * cal["out_scan"] + verify_calls * cal["out_verify"])

    calls = scan_calls + verify_calls
    if "sec_per_call" in cal:
        seconds = calls * cal["sec_per_call"]
    elif backend == "ollama":
        # No request quota, and one GPU works through requests about one at a time.
        seconds = calls * cal["latency"]
    else:
        # Bounded by the request budget or by latency over parallel workers.
        seconds = max(calls * 60 / max(rpm, 1),
                      calls * cal["latency"] / max(concurrency, 1))

    price = price_for(backend, model)
    cost = None
    if price:
        cost = (tokens_in * price["input"] + tokens_out * price["output"]) / 1_000_000

    return {
        "backend": backend, "model": model, "plan": plan_of(backend, model),
        "functions": len(chunks), "cached": len(chunks) - scan_calls,
        "over_budget": len(left),
        "scan_calls": scan_calls, "verify_calls": verify_calls,
        "tokens_in": tokens_in, "tokens_out": tokens_out,
        "tokens_total": tokens_in + tokens_out,
        "cost_usd": None if cost is None else round(cost, 4),
        "price": price,
        "seconds": round(seconds),
        "calibrated_from": cal["calibrated_from"],
    }


def estimate(paths: list[str], verify: bool = True, use_cache: bool = True,
             concurrency: int = 6, rpm: int = 30, diff_base: str | None = None,
             include_tests: bool = False, folders: list[str] | None = None,
             max_calls: int | None = None) -> dict:
    """Estimate for every backend that has an API key configured.

    With `diff_base`, only functions changed since that git ref are counted,
    exactly as a `--diff` scan would select them."""
    changes = changed_lines(paths, diff_base) if diff_base else None
    g = gather(paths, only=changes["lines"] if changes else None,
               include_tests=include_tests)
    chosen, outside = coverage.in_folders(g["chunks"], g["source_files"], folders)
    per_backend = [
        _one(b["backend"], b["model"], chosen, verify, use_cache, concurrency, rpm, max_calls)
        for b in available_backends() if b["configured"]
    ]
    return {
        "files": len(g["source_files"]),
        "frameworks": framework_summary(g["layouts"]),
        "files_skipped": g["skipped"],
        "tests_skipped": g["tests_skipped"],
        "functions": len(g["chunks"]),
        "outside_folders": len(outside),
        "folders": coverage.folders(g["chunks"], g["source_files"]),
        "parse_errors": g["parse_errors"][:5],
        "verify": verify,
        "diff": None if not changes else {
            "base": diff_base,
            "files_in_scope": g["files_in_scope"],
            "functions_in_changed_files": g["functions_in_changed_files"],
        },
        "backends": per_backend,
    }
