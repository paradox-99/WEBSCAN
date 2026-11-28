import ast
import re
import textwrap
from pathlib import Path

from core.chunk_select import (
    is_trivial_py,
    py_top_level_is_trivial,
    select,
    top_level_chunk,
)

# Flask/FastAPI/Starlette route registration: @app.route(...), @router.get(...),
# @blueprint.post(...), @app.websocket(...), etc. Decorators are always calls in
# these frameworks, so matching "<dot><verb>(" catches both without needing to
# know the receiver's variable name.
_ROUTE_DECORATOR_RE = re.compile(
    r"\.(?:route|get|post|put|delete|patch|websocket|api_route)\s*\("
)


def _is_route_handler(node, source: str) -> bool:
    for dec in node.decorator_list:
        dec_src = ast.get_source_segment(source, dec) or ""
        if _ROUTE_DECORATOR_RE.search(dec_src):
            return True
    return False


def _function_ranges(body, spans, hidden):
    """Line ranges of the functions directly in ``body`` (module, class, or an
    if/try block at that level), without descending into function bodies."""
    for stmt in body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            spans.append((stmt.lineno, stmt.end_lineno))
            first = stmt.body[0].lineno
            if first > stmt.lineno:          # not a one-liner
                hidden.append((first, stmt.end_lineno))
            continue
        for field in ("body", "orelse", "finalbody", "handlers"):
            inner = getattr(stmt, field, None)
            if isinstance(inner, list):
                _function_ranges(inner, spans, hidden)


def _top_level(tree, lines, filepath) -> dict | None:
    """Module-level code: configuration, app setup, class attributes."""
    if py_top_level_is_trivial(tree):
        return None
    spans, hidden = [], []
    _function_ranges(tree.body, spans, hidden)
    return top_level_chunk(filepath, lines, spans, hidden)


def extract_chunks(filepath: str) -> list[dict]:
    """Extract every function (including nested) from a Python file as a
    chunk, plus one chunk for the top-level code when it does anything."""
    source = Path(filepath).read_text(encoding="utf-8")
    lines = source.splitlines()
    tree = ast.parse(source, filename=filepath)

    chunks = []

    class Visitor(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef):
            self._record(node)
            self.generic_visit(node)

        visit_AsyncFunctionDef = visit_FunctionDef

        def _record(self, node):
            start = node.lineno
            end = node.end_lineno
            code = "\n".join(lines[start - 1 : end])
            code = textwrap.dedent(code)
            is_route = _is_route_handler(node, source)
            chunk = {
                "name": node.name,
                "start_line": start,
                "end_line": end,
                "code": code,
                "file": filepath,
                "is_route": is_route,
                "trivial": is_trivial_py(node),
            }
            if is_route:
                chunk["entry_kind"] = "route"
            chunks.append(chunk)

    Visitor().visit(tree)
    chunks = select(chunks)
    # After select: the top-level chunk spans the whole file, so it would
    # count as "containing" every short function.
    top = _top_level(tree, lines, filepath)
    if top:
        chunks.append(top)
    return chunks
