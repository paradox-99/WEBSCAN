"""False-positive suppression.

Two ways to tell WEBSCAN a finding is not a real problem:

  * Mark it in the UI. The mark is stored in the history database for that
    target and applies to every later scan of it (and, because it is applied
    when results are read, to earlier scans too — unmarking is instant).
  * Put a comment in the code:

        # webscan-ignore                          everything on this line
        # webscan-ignore[sql-injection]           only that kind of issue
        // webscan-ignore[xss]: escaped by the template engine

    on the flagged line or the line above it, or on the function's first
    line to cover the whole function. The bracketed kind is a vulnerability
    family (see core.compare) or any word in the vulnerability's name.

A mark matches a finding on file + function + vulnerability family, not line
number, so it survives edits elsewhere in the file. Rule-based-only findings
(no function) also match on the text of the flagged line. If the function's
code has changed since it was marked, the finding stays suppressed but says
so, so the call can be re-checked.
"""
import hashlib
import re
import time

from core import history
from core.chunk_select import TOP_LEVEL, numbered_lines
from core.compare import vuln_family

BY_USER, BY_COMMENT = "user", "comment"

_COMMENT_RE = re.compile(
    r"webscan-ignore(?:\[([^\]]*)\])?(?:\s*[:\-]*\s*(.*?))?\s*(?:\*/|-->)?\s*$",
    re.IGNORECASE)


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def kind_of(finding: dict) -> str:
    """What a suppression matches on: the family, else the normalised name."""
    name = finding.get("vuln_type") or ""
    return vuln_family(name) or _norm(name)


def code_hash(code: str) -> str:
    return hashlib.sha1((code or "").encode("utf-8", "replace")).hexdigest()[:16]


def anchor_of(finding: dict) -> str:
    """Rule-based-only findings have no function to key on, so they also key
    on the flagged line's text (stable when lines above it move)."""
    if finding.get("function"):
        return ""
    return (finding.get("line_text") or "").strip()


def _same_file(a: str, b: str) -> bool:
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


# ── Stored marks ───────────────────────────────────────────────────────────────

def mark(target: str, finding: dict, reason: str, scan_id: str) -> dict:
    with history._db() as conn:
        cur = conn.execute(
            "INSERT INTO suppressions (created, target, file, function, kind, vuln_type,"
            " anchor, code_hash, reason, scan_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (time.time(), target, finding.get("file", ""), finding.get("function") or "",
             kind_of(finding), finding.get("vuln_type") or "", anchor_of(finding),
             code_hash(finding.get("code", "")), reason or "", scan_id))
        sid = cur.lastrowid
    return get(sid)


def unmark(sid: int) -> dict | None:
    s = get(sid)
    if s is None:
        return None
    with history._db() as conn:
        conn.execute("DELETE FROM suppressions WHERE id=?", (sid,))
    return s


def get(sid: int) -> dict | None:
    with history._db() as conn:
        row = conn.execute("SELECT * FROM suppressions WHERE id=?", (sid,)).fetchone()
    return dict(row) if row else None


def for_target(target: str) -> list[dict]:
    with history._db() as conn:
        rows = conn.execute("SELECT * FROM suppressions WHERE target=? ORDER BY created DESC",
                            (target,)).fetchall()
    return [dict(r) for r in rows]


def list_all() -> list[dict]:
    with history._db() as conn:
        rows = conn.execute("SELECT * FROM suppressions ORDER BY created DESC").fetchall()
    return [dict(r) for r in rows]


def _matches(s: dict, f: dict) -> bool:
    return (_same_file(s["file"], f.get("file", ""))
            and s["function"] == (f.get("function") or "")
            and s["kind"] == kind_of(f)
            and (not s["anchor"] or s["anchor"] == anchor_of(f)))


# ── Inline comments ────────────────────────────────────────────────────────────

def _comment_kinds_match(kinds: str | None, finding: dict) -> bool:
    if not kinds or not kinds.strip():
        return True
    fam, name = kind_of(finding), _norm(finding.get("vuln_type"))
    for k in kinds.split(","):
        k = k.strip().lower()
        if k and (k == fam or (_norm(k) and _norm(k) in name)):
            return True
    return False


def comment_suppression(finding: dict) -> dict | None:
    """A `webscan-ignore` comment covering this finding, if there is one.

    Looks at the finding's line and the line above it, and at the first line
    of the function (its signature or first decorator) for function-wide
    ignores. Only applies to model findings, whose `code` is the function."""
    if finding.get("source") != "webscan" or not finding.get("code"):
        return None
    if finding.get("function") == TOP_LEVEL:
        # Numbered, with gaps: look lines up by number. No function-wide form.
        by_no = numbered_lines(finding["code"])
        line = finding.get("line")
        for n in (line, (line or 0) - 1):
            m = _COMMENT_RE.search(by_no.get(n, ""))
            if m and _comment_kinds_match(m.group(1), finding):
                return {"by": BY_COMMENT, "reason": (m.group(2) or "").strip(), "line": n}
        return None
    lines = finding["code"].splitlines()
    start = finding.get("start_line") or 1
    rel = (finding.get("line") or start) - start
    candidates = {0, rel, rel - 1}
    for i in sorted(candidates):
        if not 0 <= i < len(lines):
            continue
        m = _COMMENT_RE.search(lines[i])
        if m and _comment_kinds_match(m.group(1), finding):
            return {"by": BY_COMMENT, "reason": (m.group(2) or "").strip(),
                    "line": start + i}
    return None


# ── Applying ───────────────────────────────────────────────────────────────────

def apply(result: dict, marks: list[dict]) -> dict:
    """Set `suppressed` on every finding covered by a mark or a comment, and
    recompute the stats so suppressed findings are not counted as actionable.

    Idempotent: stale user marks from an earlier application are cleared
    first, so this is safe to run on stored results at read time."""
    for f in result.get("findings", []):
        if (f.get("suppressed") or {}).get("by") == BY_USER:
            f.pop("suppressed", None)
        if f.get("suppressed"):
            continue                     # comment-based: part of the code
        hit = comment_suppression(f)
        if hit is None:
            for s in marks:
                if _matches(s, f):
                    hit = {"by": BY_USER, "id": s["id"], "reason": s["reason"],
                           "marked_at": s["created"],
                           "code_changed": bool(f.get("function"))
                           and s["code_hash"] != code_hash(f.get("code", ""))}
                    break
        if hit:
            f["suppressed"] = hit
    recompute_stats(result)
    return result


def is_active(f: dict) -> bool:
    return f.get("confidence") != "dismissed" and not f.get("suppressed")


def recompute_stats(result: dict) -> dict:
    findings = result.get("findings", [])
    stats = result.setdefault("stats", {})
    active = [f for f in findings if is_active(f)]
    by_sev = {"High": 0, "Medium": 0, "Low": 0}
    for f in active:
        if f.get("severity") in by_sev:
            by_sev[f["severity"]] += 1
    by_conf: dict[str, int] = {}
    for f in findings:
        if not f.get("suppressed"):
            c = f.get("confidence", "uncertain")
            by_conf[c] = by_conf.get(c, 0) + 1
    stats.update({
        "total": len(findings),
        "actionable": len(active),
        "dismissed": sum(1 for f in findings
                         if f.get("confidence") == "dismissed" and not f.get("suppressed")),
        "suppressed": sum(1 for f in findings if f.get("suppressed")),
        "by_severity": by_sev,
        "by_confidence": by_conf,
    })
    return result
