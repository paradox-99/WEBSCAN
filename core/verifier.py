"""Second-pass exploitability confirmation.

The first pass is tuned for recall: it flags anything that looks wrong, which on
real code means a large share of the findings are noise. This pass re-reads each
flagged function together with the claim made about it and asks the model to
argue the other side — is this actually reachable and exploitable, or is it a
false alarm?

Findings are not silently deleted. A dismissed finding keeps its reasoning and
stays available behind a toggle in the UI, because a confident model is still
sometimes wrong in both directions.
"""
from core.chunk_select import TOP_LEVEL
from core.llm_analyzer import call_model
from core.ratelimit import RateLimiter

# Confidence buckets a finding can end up in.
CONFIRMED = "confirmed"   # verified exploitable AND corroborated by a baseline tool
LIKELY = "likely"         # verified exploitable
UNCERTAIN = "uncertain"   # verification unavailable or inconclusive
DISMISSED = "dismissed"   # verification judged it not exploitable

_ORDER = {CONFIRMED: 0, LIKELY: 1, UNCERTAIN: 2, DISMISSED: 3}


def confidence_rank(conf: str) -> int:
    return _ORDER.get(conf, 9)


def build_prompt(finding: dict, code: str, language: str, context: str = "",
                 setup: str = "") -> str:
    what = f"{language.upper()} function"
    if finding.get("function") == TOP_LEVEL:
        what = (f"{language.upper()} file's top-level code (function bodies are collapsed "
                "to '...' and were reviewed separately; each line starts with its line number)")
    if context:
        related = f"""
Related code from the same project, found by name: the project functions the flagged
code calls, and the places that call it. Use it to settle what the flagged code depends
on — whether a helper really sanitises, whether a caller passes user input. A function
of the same name may occasionally be the wrong one; trust what the code shows.

{context}
"""
        scope = """Judge the flagged code, using the related code above where it settles a
question. If its safety still depends on code you cannot see (a caller or middleware
not shown), say so in the reason and set confidence to "low" rather than rejecting it
outright."""
    else:
        related = ""
        scope = """Judge ONLY the code shown. If the function's safety depends on a caller or a
middleware you cannot see, say so in the reason and set confidence to "low"
rather than rejecting it outright."""
    return f"""You are a senior application security engineer reviewing a junior auditor's report.
Be skeptical. Your job is to reject findings that would waste a developer's time.

{f"About the project:{chr(10)}{setup}{chr(10)}{chr(10)}" if setup else ""}The auditor flagged this {what}:

```{language}
{code}
```

Their claim:
- Vulnerability: {finding.get('vuln_type') or 'unspecified'}
- Line: {finding.get('line') or 'unspecified'} (the function spans lines {finding.get('start_line', '?')}–{finding.get('end_line', '?')})
- Severity: {finding.get('severity') or 'unspecified'}
- Reasoning: {finding.get('description') or 'none given'}
{related}
Decide whether THIS specific claim is a REAL, actionable vulnerability in the code as
written. The function may have other problems; ignore them and judge only this claim.

Reject the finding (exploitable=false) if:
- the dangerous value cannot actually be controlled by an attacker
- an existing check, escape, allowlist, or parameterisation already neutralises it
- it describes a theoretical weakness with no practical attack in this code
- it is a style, performance, or robustness issue rather than a security one
- the claim misreads what the code does

Keep the finding (exploitable=true) if a concrete attack exists, even when the
severity was overstated — correct the severity instead of rejecting it.

{scope}

Respond ONLY with a JSON object — no markdown fences, no extra text:
{{
  "exploitable": true | false,
  "confidence": "high" | "medium" | "low",
  "reason": "<1-2 sentences: the concrete attack, or why the claim does not hold>",
  "corrected_severity": "High" | "Medium" | "Low" | null,
  "attack_scenario": "<one sentence on how an attacker triggers it, or null if not exploitable>"
}}"""


def verify_finding(finding: dict, code: str, language: str,
                   backend: str | None = None, model: str | None = None,
                   limiter: RateLimiter | None = None,
                   context: str = "", setup: str = "") -> tuple[dict, int, int]:
    """Return (verdict, in_tokens, out_tokens).

    `context` is related code (core.callgraph.context_for), shown to the model
    alongside the flagged function.

    The verdict dict always has an `exploitable` key; on failure it is None so
    the caller can fall back to UNCERTAIN rather than dropping a real finding.
    """
    prompt = build_prompt(finding, code, language, context, setup)
    result, in_tok, out_tok = call_model(prompt, backend, model, limiter)

    if not isinstance(result, dict) or result.get("vuln_type") == "API_ERROR":
        return ({"exploitable": None, "confidence": "low",
                 "reason": "Verification pass unavailable.",
                 "corrected_severity": None, "attack_scenario": None,
                 "error": (result.get("description") if isinstance(result, dict)
                           else None) or "The model returned no usable verdict."},
                in_tok, out_tok)

    exploitable = result.get("exploitable")
    if not isinstance(exploitable, bool):
        exploitable = None

    return ({
        "exploitable": exploitable,
        "confidence": (result.get("confidence") or "medium"),
        "reason": result.get("reason") or "",
        "corrected_severity": result.get("corrected_severity"),
        "attack_scenario": result.get("attack_scenario"),
    }, in_tok, out_tok)


def apply_verdict(finding: dict, verdict: dict, corroborated: bool,
                  related: list[dict] | None = None) -> dict:
    """Fold a verdict into a finding: set confidence and adjust severity.
    `related` lists the functions the verifier was shown besides this one."""
    exploitable = verdict.get("exploitable")

    if exploitable is True:
        finding["confidence"] = CONFIRMED if corroborated else LIKELY
    elif exploitable is False:
        # A baseline tool independently flagging the same lines outranks the
        # model's own second opinion — those are rarely phantom findings.
        finding["confidence"] = UNCERTAIN if corroborated else DISMISSED
    else:
        finding["confidence"] = UNCERTAIN

    corrected = verdict.get("corrected_severity")
    if exploitable is True and corrected in ("High", "Medium", "Low"):
        if corrected != finding.get("severity"):
            finding["original_severity"] = finding.get("severity")
            finding["severity"] = corrected

    finding["verification"] = {
        "exploitable": exploitable,
        "confidence": verdict.get("confidence"),
        "reason": verdict.get("reason"),
        "attack_scenario": verdict.get("attack_scenario"),
        "related": related or [],
    }
    return finding
