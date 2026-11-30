"""Compare two scan results: what is new, what was fixed, what persists.

Finding ids include line numbers, so they cannot be used to match findings
across scans — adding one import at the top of a file would make every
finding below it look new. Findings are matched instead on where they live
(file + function) and what they are (vulnerability type), in two passes:

  1. exact:  same file, function and normalised vulnerability name;
  2. family: same file, function and vulnerability *family*, because the
             model may name one issue "SQL Injection" in one scan and
             "SQLi via string concatenation" in the next.

Within a pass, several candidates are resolved by the closest line.
Unchanged functions are served from the cache, so their findings come back
word-for-word identical and match in the first pass.
"""
import re

from core.paths import is_test_path

DISMISSED = "dismissed"

# Ordered: the first family whose keywords appear in the name wins, so more
# specific families come before generic ones (NoSQL before SQL, JWT and
# authorization before authentication, ...).
_FAMILIES: list[tuple[str, tuple[str, ...]]] = [
    ("nosql-injection", ("nosql",)),
    ("sql-injection", ("sql",)),
    ("template-injection", ("template injection", "ssti")),
    ("xss", ("xss", "cross-site scripting", "cross site scripting")),
    ("csrf", ("csrf", "cross-site request", "cross site request")),
    ("command-injection", ("command", "shell", "os injection")),
    ("code-injection", ("eval", "code injection", "code execution", "rce")),
    ("deserialization", ("deserializ", "object injection", "pickle")),
    ("path-traversal", ("path traversal", "directory traversal", "file inclusion",
                        "lfi", "zip slip", "arbitrary file")),
    ("ssrf", ("ssrf", "server-side request", "server side request")),
    ("xxe", ("xxe", "xml external")),
    ("open-redirect", ("redirect",)),
    ("prototype-pollution", ("prototype",)),
    ("redos", ("redos", "regular expression", "regex")),
    ("mass-assignment", ("mass assignment", "over-posting", "overposting")),
    ("jwt", ("jwt",)),
    ("authorization", ("authoriz", "access control", "idor", "direct object",
                       "object level", "privilege")),
    ("authentication", ("authenticat", "login", "password", "credential", "session")),
    ("secrets", ("secret", "hardcoded", "hard-coded", "api key")),
    ("tls", ("tls", "ssl", "certificate")),
    ("crypto", ("crypto", "hash", "md5", "sha1", "random", "cipher", "encrypt")),
    ("header-injection", ("response splitting", "crlf", "header injection")),
    ("file-upload", ("upload",)),
    ("type-juggling", ("type juggling",)),
    ("info-exposure", ("information disclosure", "information exposure", "leak",
                       "stack trace", "verbose error", "sensitive data")),
]


def vuln_family(name: str) -> str | None:
    low = (name or "").lower()
    for family, keywords in _FAMILIES:
        if any(k in low for k in keywords):
            return family
    return None


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _align_files(base_files: set[str], head_files: set[str]) -> dict[str, str]:
    """Map head file paths onto base file paths.

    Identical paths map directly. Otherwise a path that is a suffix of
    exactly one path on the other side maps to it, which lines up a folder
    upload (`myapp/src/x.ts`) with a path scan of that folder (`src/x.ts`)."""
    mapping: dict[str, str] = {}
    for h in head_files:
        if h in base_files:
            mapping[h] = h
            continue
        candidates = [b for b in base_files
                      if b.endswith("/" + h) or h.endswith("/" + b)]
        if len(candidates) == 1:
            mapping[h] = candidates[0]
    return mapping


def _same_file(a: str, b: str) -> bool:
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _in_scope(f: dict, scope: dict) -> bool:
    """Was this finding's code covered by a partial (diff) scan?"""
    fn = f.get("function") or ""
    if fn:
        return any(fn == sfn and _same_file(f.get("file", ""), sfile)
                   for sfile, sfn in scope.get("functions", []))
    return any(_same_file(f.get("file", ""), sfile) for sfile in scope.get("files", []))


def _unanalysed(f: dict, coverage: dict) -> bool:
    """Is this finding in code a limited scan never sent to the model?"""
    fn, line = f.get("function") or "", f.get("line") or 0
    return any(_same_file(f.get("file", ""), file)
               and ((fn and fn == name) or (start is not None and start <= line <= end))
               for file, name, start, end in coverage.get("functions", []))


def _active(f: dict) -> bool:
    """Actionable: not dismissed by verification, not marked a false positive."""
    return f.get("confidence") != DISMISSED and not f.get("suppressed")


def compare(base: dict, head: dict) -> dict:
    """Diff two scan result documents (`base` = earlier, `head` = later).

    Returns {"items": [...], "summary": {...}}. Every item is a finding with
    a `diff` of "new", "fixed" or "unchanged". Fixed items are the earlier
    scan's finding; the others are the later scan's, and unchanged items
    carry `previous` (the earlier severity/confidence/line) and `changes`.

    Status is judged on *actionable* findings: one that the verification pass
    dismissed in the later scan counts as fixed, and one it had dismissed in
    the earlier scan counts as new when it comes back."""
    base_f = list(base.get("findings", []))
    head_f = list(head.get("findings", []))

    # A diff scan only looked at changed functions. Everything it didn't
    # cover would otherwise look "fixed" (or "new"), so both sides are
    # limited to the code the partial scan(s) actually covered.
    scopes = [s for s in ((base.get("meta") or {}).get("scope"),
                          (head.get("meta") or {}).get("scope")) if s]
    for scope in scopes:
        base_f = [f for f in base_f if _in_scope(f, scope)]
        head_f = [f for f in head_f if _in_scope(f, scope)]

    # Likewise for folder and call limits: compare only code both scans saw.
    limits = [x for x in ((r.get("meta") or {}).get("coverage") for r in (base, head)) if x]
    for limit in limits:
        base_f = [f for f in base_f if not _unanalysed(f, limit)]
        head_f = [f for f in head_f if not _unanalysed(f, limit)]

    # Same for test files: if either scan skipped them, their findings in the
    # other are "not scanned", not fixed or new. Scans made before tests were
    # skipped by default have no flag, and included them.
    tests_excluded = not all((r.get("meta") or {}).get("include_tests", True)
                             for r in (base, head))
    if tests_excluded:
        base_f = [f for f in base_f if not is_test_path(f.get("file", ""))]
        head_f = [f for f in head_f if not is_test_path(f.get("file", ""))]

    file_map = _align_files({f["file"] for f in base_f}, {f["file"] for f in head_f})

    def head_key_file(f):
        return file_map.get(f["file"], f["file"])

    matched_base: set[int] = set()
    pairs: dict[int, int] = {}          # head index -> base index

    passes = (
        lambda f: _norm(f.get("vuln_type")),
        lambda f: vuln_family(f.get("vuln_type") or ""),
    )
    for key_of in passes:
        index: dict[tuple, list[int]] = {}
        for i, f in enumerate(base_f):
            if i in matched_base:
                continue
            k = key_of(f)
            if k:
                index.setdefault((f["file"], f.get("function") or "", k), []).append(i)
        for j, f in enumerate(head_f):
            if j in pairs:
                continue
            k = key_of(f)
            if not k:
                continue
            cands = [i for i in index.get((head_key_file(f), f.get("function") or "", k), [])
                     if i not in matched_base]
            if not cands:
                continue
            line = f.get("line") or 0
            best = min(cands, key=lambda i: abs((base_f[i].get("line") or 0) - line))
            pairs[j] = best
            matched_base.add(best)

    items: list[dict] = []
    for j, f in enumerate(head_f):
        if j not in pairs:
            items.append({**f, "diff": "new"})
            continue
        old = base_f[pairs[j]]
        if _active(old) and not _active(f):
            note = ("Still flagged, but marked as a false positive." if f.get("suppressed")
                    else "Still flagged, but the verification pass dismissed it "
                         "in the later scan.")
            items.append({**old, "diff": "fixed", "diff_note": note})
        elif not _active(old) and _active(f):
            note = ("Was marked as a false positive in the earlier scan." if old.get("suppressed")
                    else "Dismissed by verification in the earlier scan.")
            items.append({**f, "diff": "new", "diff_note": note})
        else:
            changes = [k for k in ("severity", "confidence")
                       if old.get(k) != f.get(k)]
            items.append({**f, "diff": "unchanged", "changes": changes,
                          "previous": {"severity": old.get("severity"),
                                       "confidence": old.get("confidence"),
                                       "line": old.get("line")}})
    for i, f in enumerate(base_f):
        if i not in matched_base:
            items.append({**f, "diff": "fixed"})

    def count(kind: str) -> int:
        return sum(1 for it in items if it["diff"] == kind and _active(it))

    summary = {
        "new": count("new"),
        "fixed": count("fixed"),
        "unchanged": count("unchanged"),
        "changed": sum(1 for it in items
                       if it["diff"] == "unchanged" and it.get("changes") and _active(it)),
        "new_high": sum(1 for it in items if it["diff"] == "new" and _active(it)
                        and it.get("severity") == "High"),
    }
    summary["partial"] = bool(scopes or limits)
    summary["tests_excluded"] = tests_excluded
    return {"items": items, "summary": summary}
