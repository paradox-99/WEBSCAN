"""Machine- and human-readable renderings of a scan result: SARIF 2.1.0 for
GitHub code scanning and other SARIF consumers, Markdown for CI job
summaries, and plain text for the terminal.

All three agree on which findings count, via `select()`: actionable ones
(not dismissed by verification, not marked as false positives) at or above
a minimum confidence.
"""
import hashlib
import os
import re
from pathlib import Path

from core import __version__
from core.estimate import price_for
from core.suppress import kind_of

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
CONFIDENCE_ORDER = {"confirmed": 0, "likely": 1, "uncertain": 2, "dismissed": 3}
CONF_LABEL = {"confirmed": "Confirmed", "likely": "Likely", "uncertain": "Needs review",
              "dismissed": "Dismissed"}

# SARIF levels, and GitHub's 0–10 `security-severity` (>=7 high, >=4 medium).
_LEVEL = {"High": "error", "Medium": "warning", "Low": "note"}
_SECURITY_SEVERITY = {"High": "8.0", "Medium": "5.5", "Low": "3.0"}

TOOL_URI = "https://github.com/paradox-99/WEBSCAN"


def select(result: dict, min_confidence: str = "uncertain",
           include_dismissed: bool = False, include_suppressed: bool = False) -> list[dict]:
    """Findings worth reporting, most severe first."""
    limit = CONFIDENCE_ORDER.get(min_confidence, 2)
    out = []
    for f in result.get("findings", []):
        conf = f.get("confidence", "uncertain")
        if f.get("suppressed") and not include_suppressed:
            continue
        if conf == "dismissed":
            if not include_dismissed:
                continue
        elif CONFIDENCE_ORDER.get(conf, 2) > limit:
            continue
        out.append(f)
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 3),
                            CONFIDENCE_ORDER.get(f.get("confidence"), 3),
                            f.get("file", ""), f.get("line") or 0))
    return out


def at_or_above(findings: list[dict], severity: str) -> list[dict]:
    """Actionable findings at or above a severity ("none" matches nothing)."""
    if severity == "none":
        return []
    cut = SEVERITY_ORDER[severity.capitalize()]
    return [f for f in findings
            if SEVERITY_ORDER.get(f.get("severity"), 3) <= cut
            and f.get("confidence") != "dismissed" and not f.get("suppressed")]


def scope_line(meta: dict) -> str:
    """'Changed code only since main: 7 of 52 functions in 3 changed files'."""
    s = meta.get("scope")
    if not s:
        return ""
    if not s.get("functions_selected"):
        return f"Changed code only since {s.get('base')}: no changed functions to scan."
    return (f"Changed code only since {s.get('base')}: {s['functions_selected']} of "
            f"{s.get('functions_in_changed_files', 0)} functions in "
            f"{s.get('files_changed', 0)} changed file{'s' if s.get('files_changed') != 1 else ''}")


def actual_cost(meta: dict) -> float | None:
    price = price_for(meta.get("backend", ""), meta.get("model", ""))
    if not price:
        return None
    return (meta.get("tokens_in", 0) * price["input"]
            + meta.get("tokens_out", 0) * price["output"]) / 1_000_000


# ── SARIF ──────────────────────────────────────────────────────────────────────

def _uri(f: dict, repo_root: Path) -> str:
    """Path relative to the repository root, as code scanning expects."""
    abs_file = f.get("abs_file")
    if abs_file:
        try:
            return Path(os.path.relpath(abs_file, repo_root)).as_posix()
        except ValueError:
            pass
    return Path(f.get("file", "")).as_posix()


def display_path(f: dict, root: str | Path | None = None) -> str:
    """For people: relative to `root` (default cwd) when the file is inside
    it, else the path relative to the scanned folder."""
    abs_file = f.get("abs_file")
    if abs_file:
        try:
            rel = os.path.relpath(abs_file, Path(root or ".").resolve())
            if not rel.startswith(".."):
                return Path(rel).as_posix()
        except ValueError:
            pass
    return f.get("file", "")


def _rule_id(f: dict) -> str:
    if f.get("source", "webscan") == "webscan":
        return f"webscan/{kind_of(f)}"
    if f.get("rule"):                       # secrets rule, OSV advisory id
        return f"{f['source']}/{f['rule']}"
    rule = (f.get("corroborated_by") or [f.get("vuln_type", "")])[0]
    return f"{f.get('source')}/{rule.split()[-1] if rule else 'finding'}"


def _rule_name(rule_id: str) -> str:
    tail = rule_id.split("/", 1)[-1]
    return "".join(p.capitalize() for p in re.split(r"[^A-Za-z0-9]+", tail) if p) or "Finding"


def _fingerprint(f: dict, uri: str, rule_id: str, occurrence: int) -> str:
    """Line-independent identity, so an alert survives edits elsewhere in the
    file (GitHub keys alerts on this across runs)."""
    anchor = f.get("function") or (f.get("line_text") or "").strip()
    raw = f"{uri}|{rule_id}|{anchor}|{occurrence}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


def _sarif_fix(f: dict, uri: str) -> dict | None:
    """SARIF `fix`: replace the patched lines, newline included, with the new text."""
    patch = f.get("patch") or {}
    if not patch.get("diff"):
        return None
    s, e, original = patch["start_line"], patch["end_line"], patch["original"]
    if original.endswith("\n"):
        # Up to the start of the next line, so the old newline goes too.
        region = {"startLine": s, "startColumn": 1, "endLine": e + 1, "endColumn": 1}
    else:                                   # last line of a file without a newline
        last = original.splitlines()[-1] if original else ""
        region = {"startLine": s, "startColumn": 1, "endLine": e, "endColumn": len(last) + 1}
    return {
        "description": {"text": f.get("fix") or f"Fix {f.get('vuln_type') or 'issue'}"},
        "artifactChanges": [{
            "artifactLocation": {"uri": uri},
            "replacements": [{"deletedRegion": region,
                              "insertedContent": {"text": patch["replacement"]}}],
        }],
    }


def to_patch(findings: list[dict], repo_root: str | Path = ".") -> str:
    """All suggested patches as one file for `git apply` (core.patches.combined)."""
    from core.patches import combined
    return combined(findings, repo_root)


def to_sarif(result: dict, findings: list[dict], repo_root: str | Path = ".") -> dict:
    repo_root = Path(repo_root).resolve()
    meta = result.get("meta", {})
    rules: dict[str, dict] = {}
    results = []
    seen: dict[tuple, int] = {}

    for f in sorted(findings, key=lambda f: (f.get("file", ""), f.get("line") or 0)):
        sev = f.get("severity") if f.get("severity") in _LEVEL else "Medium"
        rid = _rule_id(f)
        rule = rules.get(rid)
        if rule is None:
            rule = rules[rid] = {
                "id": rid,
                "name": _rule_name(rid),
                "shortDescription": {"text": f.get("vuln_type") or rid},
                "helpUri": TOOL_URI,
                "properties": {"tags": ["security"], "security-severity": _SECURITY_SEVERITY[sev]},
            }
            if f.get("owasp"):
                rule["properties"]["tags"].append(f["owasp"].split()[0])
        # A rule is as severe as the worst finding under it.
        if float(_SECURITY_SEVERITY[sev]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = _SECURITY_SEVERITY[sev]

        uri = _uri(f, repo_root)
        key = (uri, rid, f.get("function") or f.get("line_text") or "")
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1

        text = f"{f.get('vuln_type') or 'Security issue'}: {f.get('description') or ''}".strip()
        if f.get("fix"):
            text += f"\n\nSuggested fix: {f['fix']}"
        ver = f.get("verification") or {}
        if ver.get("attack_scenario"):
            text += f"\n\nAttack: {ver['attack_scenario']}"

        region = {"startLine": max(1, int(f.get("line") or f.get("start_line") or 1))}
        location = {"physicalLocation": {"artifactLocation": {"uri": uri},
                                         "region": region}}
        if f.get("function") and f.get("start_line") and f.get("end_line"):
            location["physicalLocation"]["contextRegion"] = {
                "startLine": f["start_line"], "endLine": f["end_line"]}
            location["logicalLocations"] = [{"name": f["function"], "kind": "function"}]

        res = {
            "ruleId": rid,
            "ruleIndex": list(rules).index(rid),
            "level": _LEVEL[sev],
            "message": {"text": text},
            "locations": [location],
            "partialFingerprints": {"webscanFingerprint/v1": _fingerprint(f, uri, rid, occurrence)},
            "properties": {
                "severity": sev,
                "confidence": f.get("confidence"),
                "owasp": f.get("owasp") or None,
                "corroboratedBy": f.get("corroborated_by") or [],
                "entryPoint": bool(f.get("entry_point")),
            },
        }
        fix = _sarif_fix(f, uri)
        if fix:
            res["fixes"] = [fix]
        sup = f.get("suppressed")
        if sup:
            res["suppressions"] = [{
                "kind": "inSource" if sup.get("by") == "comment" else "external",
                "justification": sup.get("reason") or "Marked as a false positive.",
            }]
        elif f.get("confidence") == "dismissed":
            res["suppressions"] = [{
                "kind": "external",
                "justification": ver.get("reason") or "Judged not exploitable by verification.",
            }]
        results.append(res)

    problems = result.get("problems", {})
    notifications = [{"level": "error", "message": {"text": e}}
                     for e in problems.get("api_errors", [])]
    notifications += [{"level": "warning", "message": {"text": e}}
                      for e in (problems.get("baseline_errors") or {}).values()]
    notifications += [{"level": "warning", "message": {"text": f"Could not parse {e}"}}
                      for e in problems.get("parse_errors", [])]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "WEBSCAN",
                "version": __version__,
                "informationUri": TOOL_URI,
                "rules": list(rules.values()),
            }},
            "invocations": [{
                "executionSuccessful": not meta.get("functions_failed"),
                "toolExecutionNotifications": notifications,
            }],
            "properties": {
                "model": meta.get("model"),
                "backend": meta.get("backend"),
                "functionsAnalysed": meta.get("functions_analysed"),
                "functionsFailed": meta.get("functions_failed", 0),
                # Present for --diff scans: results cover changed code only.
                "scope": ({k: v for k, v in meta["scope"].items() if k != "functions"}
                          if meta.get("scope") else None),
            },
            "results": results,
        }],
    }


# ── Markdown (CI job summaries) ────────────────────────────────────────────────

def _md(s) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def tests_note(meta: dict) -> str:
    """' (12 test files skipped)', or '' when none were."""
    n = meta.get("tests_skipped") or 0
    return f" ({n} test file{'s' if n != 1 else ''} skipped)" if n else ""


def to_markdown(result: dict, findings: list[dict], fail_on: str = "high",
                limit: int = 50, repo_root: str | Path | None = None) -> str:
    meta, stats = result.get("meta", {}), result.get("stats", {})
    sev = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER}
    blocking = at_or_above(findings, fail_on)
    head = "❌" if blocking else "✅"
    lines = [
        f"## {head} WEBSCAN: {len(findings)} finding{'s' if len(findings) != 1 else ''}",
        "",
        f"**{sev['High']}** high · **{sev['Medium']}** medium · **{sev['Low']}** low"
        + (f" · {stats.get('dismissed', 0)} dismissed by verification" if stats.get("dismissed") else "")
        + (f" · {stats.get('suppressed', 0)} marked false positive" if stats.get("suppressed") else ""),
        "",
        f"{meta.get('functions_analysed', 0)} functions in {meta.get('files_scanned', 0)} files"
        f"{tests_note(meta)} · `{meta.get('model', '')}` · {meta.get('duration_seconds', 0)}s · "
        f"{meta.get('tokens_total', 0):,} tokens"
        + (f" · {meta.get('cache_hits')} from cache" if meta.get("cache_hits") else ""),
    ]
    if meta.get("scope"):
        lines += ["", f"_{scope_line(meta)}._"]
    if checks_note(meta):
        lines += ["", f"_{checks_note(meta)}._"]
    if meta.get("functions_failed"):
        lines += ["", f"> ⚠️ **{meta['functions_failed']} function(s) could not be analysed** "
                      "— this scan is incomplete."]
    if blocking:
        lines += ["", f"**{len(blocking)}** finding(s) at or above **{fail_on}** severity."]
    if findings:
        lines += ["", "| Severity | Confidence | Location | Issue |", "|---|---|---|---|"]
        for f in findings[:limit]:
            loc = f"`{_md(display_path(f, repo_root))}:{f.get('line')}`"
            if f.get("function"):
                loc += f" › `{_md(f['function'])}`"
            lines.append(f"| {_md(f.get('severity'))} | {CONF_LABEL.get(f.get('confidence'), '')} "
                         f"| {loc} | {_md(f.get('vuln_type'))} |")
        if len(findings) > limit:
            lines.append(f"\n…and {len(findings) - limit} more.")
    return "\n".join(lines) + "\n"


# ── Terminal text ──────────────────────────────────────────────────────────────

_COLOR = {"High": "31", "Medium": "33", "Low": "36", "dim": "2", "bold": "1", "green": "32"}


def to_text(result: dict, findings: list[dict], color: bool = False,
            verbose: bool = False, root: str | Path | None = None) -> str:
    c = (lambda s, k: f"\033[{_COLOR[k]}m{s}\033[0m") if color else (lambda s, k: s)
    meta, stats = result.get("meta", {}), result.get("stats", {})
    out = []
    cost = actual_cost(meta)
    out.append(c("WEBSCAN", "bold") + c(
        f"  {meta.get('functions_analysed', 0)} functions in {meta.get('files_scanned', 0)} files"
        f"{tests_note(meta)} · {meta.get('model', '')} · {meta.get('duration_seconds', 0)}s · "
        f"{meta.get('tokens_total', 0):,} tokens"
        + (f" (~${cost:.3f})" if cost else "")
        + (f" · {meta.get('cache_hits')} cached" if meta.get("cache_hits") else ""), "dim"))
    if meta.get("scope"):
        out.append(c(scope_line(meta), "dim"))
    out.append("")

    current = None
    for f in sorted(findings, key=lambda f: (display_path(f, root), f.get("line") or 0)):
        if display_path(f, root) != current:
            current = display_path(f, root)
            out.append(c(current, "bold"))
        sev = f.get("severity", "Medium")
        where = f"L{f.get('line')}" + (f"  {f['function']}()" if f.get("function") else "")
        tag = CONF_LABEL.get(f.get("confidence"), "")
        if f.get("corroborated_by"):
            tag += " · " + ", ".join(f["corroborated_by"])
        out.append(f"  {c(sev.upper().ljust(6), sev)} {where}  {f.get('vuln_type')}  "
                   + c(f"[{tag}]", "dim"))
        if verbose:
            if f.get("description"):
                out.append(c(f"         {f['description']}", "dim"))
            if f.get("fix"):
                out.append(c(f"         fix: {f['fix']}", "dim"))
            diff = (f.get("patch") or {}).get("diff")
            if diff:
                for ln in diff.splitlines():
                    if ln.startswith(("--- ", "+++ ")):
                        continue
                    kind = "green" if ln.startswith("+") else "High" if ln.startswith("-") else "dim"
                    out.append("         " + c(ln, kind))
        elif (f.get("patch") or {}).get("diff"):
            out[-1] += c("  [patch]", "dim")
    if findings:
        out.append("")

    sev = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER}
    extra = []
    if stats.get("dismissed"):
        extra.append(f"{stats['dismissed']} dismissed by verification")
    if stats.get("suppressed"):
        extra.append(f"{stats['suppressed']} marked false positive")
    summary = (f"{len(findings)} finding{'s' if len(findings) != 1 else ''}: "
               f"{sev['High']} high, {sev['Medium']} medium, {sev['Low']} low")
    out.append((c(summary, "bold") if findings else c("No findings.", "green"))
               + (c(f"  ({'; '.join(extra)})", "dim") if extra else ""))

    problems = result.get("problems", {})
    if meta.get("functions_failed"):
        out.append(c(f"! {meta['functions_failed']} function(s) could not be analysed — "
                     "the scan is incomplete.", "High"))
    for e in problems.get("api_errors", [])[:3]:
        out.append(c(f"! {e}", "High"))
    for tool_err in (problems.get("baseline_errors") or {}).values():
        out.append(c(f"  note: {tool_err}", "dim"))
    note = checks_note(meta, problems)
    if note:
        out.append(c(f"  {note}", "dim"))
    return "\n".join(out) + "\n"


def checks_note(meta: dict, problems: dict | None = None) -> str:
    """What the secrets and dependency checks covered, in one line."""
    bits = []
    s = meta.get("secrets")
    if s:
        bits.append(f"secrets: {s.get('files', 0)} files read")
    d = meta.get("deps")
    if d:
        if d.get("error"):
            bits.append(f"dependencies NOT checked: {d['error']}")
        else:
            bits.append(f"dependencies: {d.get('packages', 0)} packages in "
                        f"{d.get('manifests', 0)} lockfile(s) checked against OSV")
        if d.get("unpinned"):
            bits.append(f"{len(d['unpinned'])} manifest(s) without a lockfile not checked "
                        f"({', '.join(d['unpinned'][:3])})")
    return " · ".join(bits)
