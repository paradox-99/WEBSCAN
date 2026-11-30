"""Which functions a scan sends to the model, when it does not send them all.

Two things narrow it: the folders the user picked, and a cap on model calls.
Both apply to the model only. The secrets, dependency and rule-based checks run
locally and still cover the whole project.

Functions are taken in risk order, and cached ones cost nothing, so scanning
the same project again with the same cap gets further into it each time.
"""
import os
import re
from pathlib import Path

# Code that touches what an attacker is after.
_RISKY = re.compile(
    r"""\b(?:select|insert|update|delete)\b[^\n]*\b(?:from|into|set|where)\b
      | \b(?:raw|execute|exec|eval|system|popen|subprocess|shell_exec|passthru|proc_open
          |unserialize|pickle|yaml\.load|child_process|spawn|query|whereRaw|selectRaw
          |DB::raw|\$queryRaw|\$queryRawUnsafe|\$executeRawUnsafe)\b
      | \b(?:open|fopen|readFile|readFileSync|writeFile|writeFileSync|file_get_contents
          |file_put_contents|sendFile|unlink|move_uploaded_file)\s*\(
      | \b(?:fetch|axios|requests\.\w+|urlopen|curl_exec|redirect)\b
      | \b(?:password|token|secret|jwt|session|cookie|csrf)
      | request\.(?:GET|POST|body|args|form|files)|req\.(?:body|query|params)|\$_(?:GET|POST|REQUEST|FILES|COOKIE)
      | dangerouslySetInnerHTML|innerHTML|mark_safe""",
    re.IGNORECASE | re.VERBOSE,
)

# The share of a call cap kept back so findings can be verified.
_VERIFY_SHARE = 4
_FOLDER_DEPTH = 2
ROOT = "."


def risk(chunk: dict, priority: set[str]) -> int:
    """Lower goes first. Request handlers before other code, and in each group
    those touching a database, file, shell or credential before the rest."""
    handler = chunk.get("is_route") or str(chunk["file"]) in priority
    risky = _RISKY.search(chunk["code"])
    return (0 if handler else 2) + (0 if risky else 1)


def in_risk_order(chunks: list[dict], priority: set[str]) -> list[dict]:
    """By risk, then one function per file in turn, so a call cap is not spent
    entirely on whichever file sorts first."""
    taken: dict[tuple, int] = {}
    keyed = []
    for i, c in enumerate(chunks):
        level = risk(c, priority)
        turn = taken.get((level, str(c["file"])), 0)
        taken[(level, str(c["file"]))] = turn + 1
        keyed.append(((level, turn, i), c))
    return [c for _, c in sorted(keyed, key=lambda k: k[0])]


def folder_map(files: list[Path]) -> dict[str, str]:
    """{file: folder label}: up to two levels below what all files share, so an
    upload wrapped in `project/` still lists `app`, `routes` and so on."""
    if not files:
        return {}
    parents = [Path(f).resolve().parent for f in files]
    base = Path(os.path.commonpath([str(p) for p in parents]))
    out = {}
    for f, parent in zip(files, parents):
        parts = parent.relative_to(base).parts[:_FOLDER_DEPTH]
        out[str(f)] = "/".join(parts) or ROOT
    return out


def folders(chunks: list[dict], files: list[Path]) -> list[dict]:
    """[{folder, files, functions}] for the picker."""
    labels = folder_map(files)
    rows: dict[str, dict] = {}
    for f in files:
        row = rows.setdefault(labels[str(f)], {"folder": labels[str(f)], "files": 0,
                                               "functions": 0})
        row["files"] += 1
    for c in chunks:
        label = labels.get(str(c["file"]))
        if label in rows:
            rows[label]["functions"] += 1
    return sorted(rows.values(), key=lambda r: r["folder"])


def in_folders(chunks: list[dict], files: list[Path], chosen: list[str] | None
               ) -> tuple[list[dict], list[dict]]:
    """(inside the chosen folders, outside). None chooses everything."""
    if chosen is None:
        return list(chunks), []
    labels, wanted = folder_map(files), set(chosen)
    inside, outside = [], []
    for c in chunks:
        (inside if labels.get(str(c["file"])) in wanted else outside).append(c)
    return inside, outside


def within_budget(chunks: list[dict], max_calls: int | None, verify: bool, is_cached
                  ) -> tuple[list[dict], list[dict], int]:
    """(analyse, left over, billed analysis calls) from risk-ordered chunks."""
    limit = None
    if max_calls is not None:
        limit = max_calls - (max_calls // _VERIFY_SHARE if verify else 0)
    take, left, billed = [], [], 0
    for c in chunks:
        if is_cached(c):
            take.append(c)
        elif limit is None or billed < limit:
            take.append(c)
            billed += 1
        else:
            left.append(c)
    return take, left, billed
