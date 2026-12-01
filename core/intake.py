"""Which files of an uploaded project are worth keeping.

One set of rules for both ways in: the browser asks about a folder before
uploading it (POST /api/files/filter), and zip extraction applies the same
rules on the server.
"""
import os
from pathlib import PurePosixPath

from core import deps, frameworks, secrets
from core.llm_analyzer import _MAX_FILE_BYTES, _SKIP_DIRS, _SKIP_SUFFIXES, EXT_MAP

MAX_FILES = int(os.getenv("WEBSCAN_MAX_FILES", "20000"))
MAX_UNPACKED_BYTES = int(os.getenv("WEBSCAN_MAX_UNPACKED_MB", "256")) * 1024 * 1024
SKIPPED_DIR = "dependency or build folder"


def parts_of(name: str) -> list[str]:
    return [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]


def skipped_root(names: list[str]) -> str | None:
    """The folder every file sits in, when its own name is a skipped one.

    A project kept in a folder called `build` or `vendor` must not be thrown
    away whole, so that component is dropped before the rules apply."""
    split = [parts_of(n) for n in names]
    tops = {p[0] if len(p) > 1 else None for p in split if p}
    if len(tops) == 1:
        top = tops.pop()
        if top in _SKIP_DIRS:
            return top
    return None


def skipped_folder(name: str, root: str | None) -> str:
    """The dependency or build folder a skipped file sits in, as the upload
    names it (`app/node_modules`), so thousands of files read as one line."""
    full = parts_of(name)
    for j in range(1 if root else 0, len(full) - 1):
        if full[j] in _SKIP_DIRS:
            return "/".join(full[:j + 1])
    return "/".join(full[:-1])


def project_rules(names: list[str], root: str | None):
    """A `generated(parts)` check for the frameworks this file list shows."""
    split = [parts_of(n)[1 if root else 0:] for n in names]
    # A picked folder or zip puts everything under one top folder, so
    # frameworks are found wherever their marker file is.
    paths = ["/".join(p) for p in split if p and not any(x in _SKIP_DIRS for x in p[:-1])]
    found = frameworks.detect(paths)
    present = set(paths)

    def generated(parts: list[str]) -> bool:
        return frameworks.is_generated(
            "/".join(parts), found, lambda d: f"{d}/__init__.py" in present)

    return generated


def kept_as(parts: list[str]) -> str | None:
    """What a kept file is read for when it is not code the model analyses:
    "lockfile" (dependency check) or "checks" (never sent to the model; read
    by the secrets check and, where one applies, a framework rule such as
    Django's `|safe` in .html templates)."""
    path = PurePosixPath(*parts)
    if deps.is_manifest(path):
        return "lockfile"
    return None if path.suffix.lower() in EXT_MAP else "checks"


def skip_reason(parts: list[str], size: int) -> str | None:
    """Why a file at this path would never be read, or None to keep it."""
    if not parts:
        return "unsupported"
    if any(p in _SKIP_DIRS for p in parts[:-1]):
        return SKIPPED_DIR
    path = PurePosixPath(*parts)
    if deps.is_manifest(path):
        return None                      # lockfiles are legitimately large
    if path.name.endswith(_SKIP_SUFFIXES):
        return "minified or type stubs"
    if path.suffix.lower() in EXT_MAP:
        return "too large" if size > _MAX_FILE_BYTES else None
    if secrets.is_candidate(path):
        return "too large" if size > secrets._MAX_BYTES else None
    return "unsupported"
