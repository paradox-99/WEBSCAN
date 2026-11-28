"""Which lines changed since a git ref — for scanning only changed code.

`changed_lines(paths, base)` diffs the working tree (committed and
uncommitted changes) against the merge-base of `base` and HEAD, the same
range a pull request shows. Brand-new untracked files count as entirely
changed. The scanner then analyses only functions that overlap a changed
line — including lines *removed* from a function, since deleting a check is
exactly the kind of change worth a second look.

If the merge-base can't be found (e.g. a shallow CI clone), the diff is taken
against `base` directly. That can include extra, unrelated changes from the
base branch, so it may scan more than strictly needed, but never less.
"""
import os
import re
import subprocess
from pathlib import Path

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class DiffError(Exception):
    pass


def _git(cwd: Path, *args: str) -> str:
    try:
        proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                              text=True, timeout=120)
    except FileNotFoundError:
        raise DiffError("git is not installed")
    except subprocess.TimeoutExpired:
        raise DiffError(f"git {args[0]} timed out")
    if proc.returncode != 0:
        raise DiffError(proc.stderr.strip() or f"git {args[0]} failed")
    return proc.stdout


def repo_root(path: str | Path) -> Path:
    p = Path(path).resolve()
    try:
        return Path(_git(p if p.is_dir() else p.parent,
                         "rev-parse", "--show-toplevel").strip()).resolve()
    except DiffError:
        raise DiffError(f"{p} is not inside a git repository")


def _unquote(path: str) -> str:
    # git quotes unusual paths: "b/caf\303\251.py"
    if path.startswith('"') and path.endswith('"'):
        raw = path[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        return raw.encode("latin-1").decode("utf-8", "replace")
    return path


def changed_lines(paths: list[str], base: str) -> dict:
    """Map each changed file (absolute path) to the set of its changed line
    numbers in the working tree, or None for a wholly new file.

    Returns {"lines": {...}, "root", "base", "base_sha", "merge_base"}."""
    if not paths:
        raise DiffError("nothing to diff")
    root = repo_root(paths[0])
    try:
        base_sha = _git(root, "rev-parse", "--verify", "--quiet",
                        f"{base}^{{commit}}").strip()
    except DiffError:
        base_sha = ""
    if not base_sha:
        raise DiffError(f"unknown git ref {base!r} — is it fetched? "
                        f"(e.g. git fetch origin {base})")
    try:
        merge_base = _git(root, "merge-base", base_sha, "HEAD").strip() or None
    except DiffError:
        merge_base = None
    against = merge_base or base_sha

    pathspec = []
    for p in paths:
        rel = os.path.relpath(Path(p).resolve(), root)
        if rel.startswith(".."):
            raise DiffError(f"{p} is outside the repository at {root}")
        pathspec.append(rel)

    out = _git(root, "-c", "core.quotepath=off", "diff", "--no-color", "--no-ext-diff",
               "-U0", "-M", "--src-prefix=a/", "--dst-prefix=b/", against, "--", *pathspec)

    lines: dict[str, set[int] | None] = {}
    current: str | None = None
    for line in out.splitlines():
        if line.startswith("+++ "):
            target = _unquote(line[4:].strip())
            current = None if target == "/dev/null" else str((root / target[2:]).resolve())
        elif current and line.startswith("@@"):
            m = _HUNK.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            touched = lines.setdefault(current, set())
            if touched is None:
                continue
            if count == 0:
                # Pure deletion after line `start`: the lines either side.
                touched.update({start, start + 1})
            else:
                touched.update(range(start, start + count))

    untracked = _git(root, "-c", "core.quotepath=off", "ls-files", "--others",
                     "--exclude-standard", "--", *pathspec)
    for rel in untracked.splitlines():
        if rel.strip():
            lines[str((root / rel.strip()).resolve())] = None

    return {"lines": lines, "root": str(root), "base": base,
            "base_sha": base_sha, "merge_base": merge_base}


def touches(chunk_start: int, chunk_end: int, changed: set[int] | None) -> bool:
    """Does a function spanning these lines overlap the changed lines?"""
    if changed is None:
        return True
    return any(chunk_start <= n <= chunk_end for n in changed)
