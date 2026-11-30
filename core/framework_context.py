"""What a function's framework already does for it, told to the model.

A controller or view often looks unprotected because the login check sits in a
route file or in middleware. The model is shown that setup, taken from the
project's own files. It states only what was found, never that something is
missing.

The text goes into chunk["context"], which is part of the prompt and of the
cache key.
"""
import re
from functools import cached_property
from pathlib import Path

from core.frameworks import DJANGO, EXPRESS, LARAVEL, NESTJS, NEXTJS, VITE, Layout
from core.paths import leads_outside

_MAX_CHARS = 1500
_JS = {"javascript", "typescript"}
_LANGUAGES = {DJANGO: {"python"}, LARAVEL: {"php"}, NEXTJS: _JS, EXPRESS: _JS, NESTJS: _JS,
              VITE: _JS}
_ABOUT = {
    DJANGO: "Django project. The ORM parameterises queries (raw SQL and extra() do not), "
            "and templates escape output unless marked safe.",
    LARAVEL: "Laravel project. Eloquent and the query builder parameterise values (raw "
             "expressions do not), {{ }} escapes output and {!! !!} does not.",
    NEXTJS: "Next.js project. Route handlers, pages/api and server actions ('use server') "
            "can all be called directly by anyone over HTTP.",
    EXPRESS: "Express application. Express itself adds no authentication, CSRF protection "
             "or input validation; only middleware does.",
    NESTJS: "NestJS application. Guards and pipes may be set on a method, its class, or "
            "globally. Without a validation pipe, request data is not checked.",
    VITE: "Front end built with Vite. This code normally runs in the visitor's browser, so "
          "it cannot enforce access control and everything in it is visible to users. "
          "Templates escape output except dangerouslySetInnerHTML, v-html and {@html}.",
}
_APP_WIDE = {
    EXPRESS: ("Middleware and routers mounted in this project", r"\b(?:app|router|server)\.use\("),
    NESTJS: ("Set globally in this project",
             r"useGlobal(?:Guards|Pipes|Interceptors)\(|provide:\s*APP_(?:GUARD|PIPE)"
             r"|\.use\(|enableCors\("),
}


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _python_class(lines: list[str], start: int) -> str | None:
    """The class a line sits in, found by indentation."""
    if not 0 < start <= len(lines):
        return None
    first = lines[start - 1]
    indent = len(first) - len(first.lstrip())
    for line in reversed(lines[:start - 1]):
        stripped = line.lstrip()
        if stripped and len(line) - len(stripped) < indent:
            m = re.match(r"class\s+(\w+)", stripped)
            if m:
                return m.group(1)
            indent = len(line) - len(stripped)
    return None


def laravel_routes(text: str, controller: str) -> list[str]:
    """Route statements naming a controller, each with its enclosing groups."""
    found, groups, statement, depth = [], [], "", 0
    named = re.compile(rf"\b{re.escape(controller)}(?:::class|@)")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("//", "#", "*", "/*", "use ", "<?php", "declare(")):
            continue
        statement = f"{statement} {line}".strip()
        before = depth
        depth += line.count("{") - line.count("}")
        if line.endswith("{") and "group(" in statement:
            groups.append((before, statement.rstrip("{ ")))
            statement = ""
        elif line.endswith((";", "{", "}")):
            inside = " > ".join(g for _, g in groups)
            if (line.endswith(";") and not statement.startswith("}")
                    and (named.search(statement) or named.search(inside))):
                found.append(f"{statement}  [inside: {inside}]" if inside else statement)
            statement = ""
        while groups and depth <= groups[-1][0]:
            groups.pop()
    return found


class _Project:
    """Facts about one framework folder, read when first needed."""

    def __init__(self, root: Path, framework: str, skip_dirs: set[str], nested: list[Path]):
        self.root, self.framework, self.skip = root, framework, skip_dirs
        self.nested = nested             # other projects inside this one

    def _files(self, pattern: str) -> list[Path]:
        return sorted(p for p in self.root.rglob(pattern)
                      if p.is_file() and not self.skip & set(p.relative_to(self.root).parts)
                      and not leads_outside(p, self.root)
                      and not any(p.is_relative_to(n) for n in self.nested))

    @cached_property
    def django_settings(self) -> str:
        out = []
        for p in self._files("settings*.py") + self._files("settings/*.py"):
            text = _read(p)
            for name, pattern in (
                    ("MIDDLEWARE", r"^MIDDLEWARE\s*=\s*\[(.*?)\]"),
                    ("DRF default permissions",
                     r"['\"]DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(](.*?)[\])]")):
                m = re.search(pattern, text, re.S | re.M)
                if m:
                    names = [v.rsplit(".", 1)[-1] for v in re.findall(r"['\"]([\w.]+)['\"]", m.group(1))]
                    out.append(f"{name} in {p.relative_to(self.root).as_posix()}: {', '.join(names)}")
        return "\n".join(out[:4])

    @cached_property
    def django_urls(self) -> list[str]:
        return [line.strip() for p in self._files("urls.py") for line in _read(p).splitlines()
                if "path(" in line or "url(" in line or "register(" in line]

    @cached_property
    def route_files(self) -> list[tuple[str, str]]:
        return [(p.relative_to(self.root).as_posix(), _read(p))
                for p in self._files("routes/*.php")]

    @cached_property
    def next_middleware(self) -> str:
        for folder in ("", "src/"):
            for name in ("middleware.ts", "middleware.js", "proxy.ts", "proxy.js"):
                path = self.root / folder / name
                text = "" if leads_outside(path, self.root) else _read(path)
                if text:
                    return f"{folder}{name} runs before matching requests:\n{text[:900]}"
        return ""

    @cached_property
    def app_wide(self) -> str:
        title, pattern = _APP_WIDE[self.framework]
        found = []
        for p in sorted(self._files("*.[tj]s") + self._files("*.[cm]js")):
            name = p.relative_to(self.root).as_posix()
            if ".min." in name or ".test." in name or ".spec." in name:
                continue
            found += [f"{name}: {line.strip()[:160]}" for line in _read(p).splitlines()
                      if re.search(pattern, line) and not line.lstrip().startswith("//")]
        return f"{title}:\n" + "\n".join(found[:12]) if found else ""

    def facts(self, chunk: dict, rel: str, lines: list[str], handler: bool) -> str:
        out = [_ABOUT[self.framework]]
        if self.framework == DJANGO and handler:
            if self.django_settings:
                out.append(self.django_settings)
            names = {_python_class(lines, chunk["start_line"]),
                     chunk["name"].split(".")[-1]} - {None, "get", "post", "put", "patch",
                                                     "delete", "<top-level>"}
            used = [u for u in self.django_urls
                    if any(re.search(rf"\b{re.escape(n)}\b", u) for n in names)]
            if used:
                out.append("URL patterns for it:\n" + "\n".join(used[:6]))
        elif self.framework == LARAVEL and rel.startswith("app/Http/"):
            controller = Path(rel).stem
            used = [f"{name}: {route}" for name, text in self.route_files
                    for route in laravel_routes(text, controller)]
            if used:
                out.append("Routes to this class:\n" + "\n".join(used[:10]))
        elif self.framework == NEXTJS and handler and self.next_middleware:
            out.append(self.next_middleware)
        elif self.framework in _APP_WIDE and handler and self.app_wide:
            out.append(self.app_wide)
        return "\n".join(out)[:_MAX_CHARS]


def annotate(chunks: list[dict], layouts: list[Layout], skip_dirs: set[str]) -> None:
    """Add framework facts to the context of every chunk of a detected project."""
    projects: dict[tuple, _Project] = {}
    sources: dict[str, list[str]] = {}
    for chunk in chunks:
        path = Path(chunk["file"]).resolve()
        for layout in layouts:
            match = layout.owner(path, chunk["language"], _LANGUAGES)
            if not match:
                continue
            folder, framework, rel = match
            project = projects.get((layout.root, folder, framework))
            if project is None:
                root = layout.root / folder
                nested = [layout.root / other for other, _ in layout.found
                          if (layout.root / other) != root
                          and (layout.root / other).is_relative_to(root)]
                project = projects[(layout.root, folder, framework)] = _Project(
                    root, framework, skip_dirs, nested)
            lines = sources.get(str(path))
            if lines is None:
                lines = sources[str(path)] = _read(path).splitlines()
            facts = project.facts(chunk, rel, lines,
                                  bool(chunk.get("is_route")) or layout.first(path))
            chunk["setup"] = facts
            chunk["context"] = "\n".join(x for x in (chunk.get("context"), facts) if x)
            break
