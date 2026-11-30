"""Which web framework a project uses, and what that changes about a scan.

Detection is per folder, so a repository holding `backend/` (Django) and
`frontend/` (Next.js) gets the rules of each inside its own folder. Two things
follow from a match: generated folders only that framework has are left out,
and request-handling code is analysed first, so it is done even if a scan is
cancelled or runs out of quota.
"""
import json
import os
import re
from pathlib import Path, PurePosixPath

DJANGO, LARAVEL, NEXTJS = "Django", "Laravel", "Next.js"
EXPRESS, NESTJS, VITE = "Express", "NestJS", "Vite"

# Generated or user-supplied folders, relative to the framework's own root.
_SKIP = {
    DJANGO: ("staticfiles", "media"),
    LARAVEL: ("storage", "bootstrap/cache", "public/build", "public/vendor"),
    NEXTJS: (".vercel", ".turbo"),
    EXPRESS: (), NESTJS: (), VITE: (),
}

# Where requests arrive and are authorised, relative to the framework's root.
_FIRST = {
    DJANGO: re.compile(r"(^|/)(views|urls|serializers|forms|permissions|middleware|settings)"
                       r"(\.py$|/)"),
    LARAVEL: re.compile(r"^(routes/|app/Http/|app/Models/|app/Policies/|app/Livewire/)"),
    NEXTJS: re.compile(r"^(src/)?(app/(.*/)?route\.[cm]?[jt]sx?$|pages/api/|middleware\.[jt]s$"
                       r"|proxy\.[jt]s$|(.*/)?actions?(\.[jt]sx?$|/))"),
    EXPRESS: re.compile(r"(^|/)(routes?|controllers?|middlewares?)(/|\.[cm]?[jt]s$)"
                        r"|^(src/)?(app|server|index)\.[cm]?[jt]s$"),
    NESTJS: re.compile(r"\.(controller|guard|gateway|resolver|middleware|strategy)\.ts$"
                       r"|^(src/)?main\.ts$"),
    VITE: re.compile(r"(?!)"),            # a front end has no request handlers
}

_NEXT_CONFIG = re.compile(r"^next\.config\.[cm]?[jt]s$")
_VITE_CONFIG = re.compile(r"^vite\.config\.[cm]?[jt]s$")
_MARKERS = ("manage.py", "artisan", "composer.json", "package.json")
# package.json dependencies that name a framework.
_PACKAGES = (("next", NEXTJS), ("@nestjs/core", NESTJS), ("express", EXPRESS), ("vite", VITE))
# How far below the scanned folder a project may start.
_MAX_DEPTH = 3


def _json_requires(text: str | None, name: str, *sections: str) -> bool:
    try:
        data = json.loads(text or "")
        return any(name in (data.get(s) or {}) for s in sections)
    except (ValueError, AttributeError, TypeError):
        return False


def detect(files: list[str], read=None) -> list[tuple[str, str]]:
    """[(folder, framework)] from relative file paths ("" is the top folder).

    With `read(path)` the contents of package.json and composer.json count too.
    Without it only file names do, which is what the upload filter has."""
    found: set[tuple[str, str]] = set()
    for rel in files:
        path = PurePosixPath(rel)
        name = path.name
        folder = "" if str(path.parent) == "." else str(path.parent)
        if name == "manage.py":
            found.add((folder, DJANGO))
        elif name == "artisan":
            found.add((folder, LARAVEL))
        elif _NEXT_CONFIG.match(name):
            found.add((folder, NEXTJS))
        elif read and name == "composer.json" and _json_requires(
                read(rel), "laravel/framework", "require"):
            found.add((folder, LARAVEL))
        elif _VITE_CONFIG.match(name):
            found.add((folder, VITE))
        elif read and name == "package.json":
            text = read(rel)
            found.update((folder, framework) for package, framework in _PACKAGES
                         if _json_requires(text, package, "dependencies", "devDependencies"))
    # NestJS runs on Express, and its own rules are the ones that apply.
    nest = {folder for folder, framework in found if framework == NESTJS}
    return sorted((folder, framework) for folder, framework in found
                  if not (framework in (EXPRESS, VITE) and folder in nest))


def detect_dir(root: Path, skip_dirs: set[str]) -> list[tuple[str, str]]:
    """`detect` for a folder on disk, looking a few levels down."""
    if not root.is_dir():
        return []
    files = []
    for current, dirs, names in os.walk(root):
        rel = Path(current).relative_to(root)
        dirs[:] = [] if len(rel.parts) >= _MAX_DEPTH else [d for d in dirs if d not in skip_dirs]
        files += [(rel / n).as_posix() for n in names
                  if n in _MARKERS or _NEXT_CONFIG.match(n) or _VITE_CONFIG.match(n)]

    def read(path: str) -> str | None:
        try:
            return (root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    return detect(files, read)


def _below(rel: str, folder: str) -> str | None:
    """`rel` relative to `folder`, or None if it is not inside it."""
    if not folder:
        return rel
    return rel[len(folder) + 1:] if rel.startswith(folder + "/") else None


def is_generated(rel: str, found: list[tuple[str, str]], is_package) -> bool:
    """Is this file in a folder its framework fills by itself?

    `is_package(folder)` tells a Python package apart: a Django app that
    happens to be called `media` is source code, not uploaded media."""
    for folder, framework in found:
        inside = _below(rel, folder)
        if inside is None:
            continue
        for skip in _SKIP[framework]:
            if inside.startswith(skip + "/"):
                here = f"{folder}/{skip}" if folder else skip
                if not (framework == DJANGO and is_package(here)):
                    return True
    return False


def comes_first(rel: str, found: list[tuple[str, str]]) -> bool:
    """Is this request-handling code of one of the detected frameworks?"""
    for folder, framework in found:
        inside = _below(rel, folder)
        if inside is not None and _FIRST[framework].search(inside):
            return True
    return False


class Layout:
    """The frameworks of one scanned folder, applied to files on disk."""

    def __init__(self, root: Path, skip_dirs: set[str]):
        self.root = root
        self.found = detect_dir(root, skip_dirs)

    def _rel(self, path: Path) -> str | None:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return None

    def generated(self, path: Path) -> bool:
        rel = self._rel(path)
        return rel is not None and is_generated(
            rel, self.found, lambda d: (self.root / d / "__init__.py").is_file())

    def owner(self, path: Path, language: str, languages: dict
              ) -> tuple[str, str, str] | None:
        """(folder, framework, path inside it) of the innermost project that
        this file of this language belongs to."""
        rel = self._rel(path)
        if rel is None:
            return None
        for folder, framework in sorted(self.found, key=lambda f: -len(f[0])):
            inside = _below(rel, folder)
            if inside is not None and language in languages[framework]:
                return folder, framework, inside
        return None

    def first(self, path: Path) -> bool:
        rel = self._rel(path)
        return rel is not None and comes_first(rel, self.found)


def layouts(paths: list[str], skip_dirs: set[str]) -> list[Layout]:
    return [Layout(Path(p).resolve(), skip_dirs) for p in paths]


def summary(items: list[Layout]) -> list[dict]:
    return [{"name": name, "folder": folder} for it in items for folder, name in it.found]
