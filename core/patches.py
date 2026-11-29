"""Turn a model's suggested edit into a patch against the real file, and apply it.

The model is asked for a find/replace pair rather than a unified diff: models
copy lines well but get hunk headers and line counts wrong. The diff is built
here, against the file on disk:

  * ``find`` is located among the lines of the flagged function, first exactly,
    then ignoring indentation (Python chunks are dedented before they reach the
    model, and top-level chunks carry "12| " line-number prefixes);
  * ``replace`` is re-indented to match where ``find`` was found;
  * the result is a unified diff (``a/`` and ``b/`` paths, for ``git apply``)
    plus the exact old and new text, so a patch can be applied later only if
    the code it was made for is still there.

A suggestion that cannot be located is dropped: the prose fix still stands.
"""
import difflib
import os
import re
from pathlib import Path

_NUMBER_PREFIX = re.compile(r"^\s*\d+\| ?")
# A collapsed function body in a top-level chunk: not real code.
_COLLAPSED = re.compile(r"^\s*\.\.\. (?:line|lines) \d+(?:-\d+)?: function body")


def _read_lines(path: str) -> list[str] | None:
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            return fh.read().splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return None


def _strip_eol(line: str) -> str:
    return line.rstrip("\r\n")


def _clean(text: str, numbered: bool) -> list[str] | None:
    lines = text.replace("\r\n", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if numbered:
        if any(_COLLAPSED.match(_NUMBER_PREFIX.sub("", ln)) for ln in lines):
            return None
        lines = [_NUMBER_PREFIX.sub("", ln) for ln in lines]
    return [ln.rstrip() for ln in lines]


def _indent(line: str) -> str:
    return line[:len(line) - len(line.lstrip())]


def _locate(file_lines: list[str], find: list[str], lo: int, hi: int,
            near: int | None) -> tuple[int, bool] | None:
    """0-based index of ``find`` within file_lines[lo:hi], and whether it matched
    exactly (False: only after ignoring indentation). Nearest to ``near`` wins."""
    n = len(find)
    stripped = [f.strip() for f in find]
    for exact in (True, False):
        hits = []
        for i in range(max(lo, 0), min(hi, len(file_lines)) - n + 1):
            window = [_strip_eol(file_lines[i + k]).rstrip() for k in range(n)]
            if exact and window == find:
                hits.append(i)
            elif not exact and [w.strip() for w in window] == stripped:
                hits.append(i)
        if hits:
            target = (near - 1) if near else hits[0]
            return min(hits, key=lambda i: abs(i - target)), exact
    return None


def _reindent(replace: list[str], find_first: str, file_first: str) -> list[str]:
    """Shift ``replace`` by the indentation difference between where the model
    thought the code was and where it is."""
    want, have = _indent(file_first), _indent(find_first)
    if want == have:
        return replace
    out = []
    for line in replace:
        if not line.strip():
            out.append("")
        elif want.endswith(have) and line.startswith(have):
            out.append(want[:len(want) - len(have)] + line)
        elif have.endswith(want) and line.startswith(have):
            out.append(line[len(have) - len(want):])
        elif line.startswith(have):
            out.append(want + line[len(have):])
        else:
            out.append(line)
    return out


def unified_diff(old: list[str], new: list[str], rel: str) -> str:
    rel = Path(rel).as_posix()
    out = []
    for line in difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}", n=3):
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def build(suggestion: dict | None, abs_file: str, rel: str, start_line: int,
          end_line: int, near: int | None = None, numbered: bool = False) -> dict | None:
    """A patch for one finding, or None when the edit cannot be placed.

    ``start_line``..``end_line`` is the flagged function (1-based, inclusive);
    the edit must fall inside it."""
    if not suggestion:
        return None
    find = _clean(suggestion.get("find") or "", numbered)
    replace = _clean(suggestion.get("replace") or "", numbered)
    if not find or replace is None:
        return None
    file_lines = _read_lines(abs_file)
    if not file_lines:
        return None
    found = _locate(file_lines, find, start_line - 1, end_line, near)
    if found is None:
        return None
    at, exact = found
    old = file_lines[at:at + len(find)]
    if not exact:
        replace = _reindent(replace, find[0], _strip_eol(old[0]))
    eol = "\r\n" if old[0].endswith("\r\n") else "\n"
    new = [ln + eol for ln in replace]
    if new and not old[-1].endswith("\n"):
        new[-1] = new[-1][:-len(eol)]       # the file ends without a newline
    if [_strip_eol(x).rstrip() for x in old] == [_strip_eol(x).rstrip() for x in new]:
        return None                          # the "fix" changes nothing
    patched = file_lines[:at] + new + file_lines[at + len(find):]
    return {
        "start_line": at + 1,
        "end_line": at + len(find),
        "original": "".join(old),
        "replacement": "".join(new),
        "diff": unified_diff(file_lines, patched, rel),
    }


# ── Applying ───────────────────────────────────────────────────────────────────

APPLIED, ALREADY, CONFLICT = "applied", "already_applied", "conflict"


def _place(text: str, patch: dict) -> tuple[str, int | None]:
    """Where the patch's original text is in ``text``: (state, char offset)."""
    original, replacement = patch["original"], patch["replacement"]
    lines = text.splitlines(keepends=True)
    offset = sum(len(ln) for ln in lines[:patch["start_line"] - 1])
    # Replacement first: a fix that only adds lines still starts with the
    # original text, and must not be applied twice.
    if replacement and text.startswith(replacement, offset):
        return ALREADY, None
    if text.startswith(original, offset):
        return APPLIED, offset              # still exactly where it was
    if replacement and replacement in text and (original in replacement
                                                or original not in text):
        return ALREADY, None
    if text.count(original) == 1:
        return APPLIED, text.index(original)  # moved, but unambiguous
    return CONFLICT, None


def check(abs_file: str, patch: dict) -> str:
    try:
        with open(abs_file, encoding="utf-8", newline="") as fh:
            return _place(fh.read(), patch)[0]
    except (OSError, UnicodeDecodeError):
        return CONFLICT


def apply(abs_file: str, patch: dict) -> str:
    """Apply one patch in place. Returns APPLIED, ALREADY or CONFLICT (the code
    it was made for is gone; nothing is written)."""
    try:
        with open(abs_file, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return CONFLICT
    state, at = _place(text, patch)
    if state != APPLIED:
        return state
    text = text[:at] + patch["replacement"] + text[at + len(patch["original"]):]
    tmp = f"{abs_file}.webscan-tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    try:
        os.chmod(tmp, os.stat(abs_file).st_mode)
    except OSError:
        pass
    os.replace(tmp, abs_file)
    return APPLIED


def combined(findings: list[dict], repo_root: str | Path = ".") -> str:
    """One patch file for many findings, paths relative to ``repo_root``, for
    ``git apply``. Findings whose edits overlap an earlier (more severe) one in
    the same file are left out, as are ones whose code has changed since."""
    root = Path(repo_root).resolve()
    by_file: dict[str, list[dict]] = {}
    for f in findings:
        if f.get("patch") and f.get("abs_file"):
            by_file.setdefault(f["abs_file"], []).append(f["patch"])
    out = []
    for abs_file in sorted(by_file):
        lines = _read_lines(abs_file)
        if lines is None:
            continue
        taken: list[tuple[int, int]] = []
        edits = []
        for p in by_file[abs_file]:
            s, e = p["start_line"], p["end_line"]
            if any(s <= te and ts <= e for ts, te in taken):
                continue
            if "".join(lines[s - 1:e]) != p["original"]:
                continue
            taken.append((s, e))
            edits.append(p)
        if not edits:
            continue
        new = list(lines)
        for p in sorted(edits, key=lambda p: p["start_line"], reverse=True):
            new[p["start_line"] - 1:p["end_line"]] = p["replacement"].splitlines(keepends=True)
        try:
            rel = os.path.relpath(abs_file, root)
        except ValueError:
            rel = Path(abs_file).name
        out.append(unified_diff(lines, new, rel))
    return "".join(out)
