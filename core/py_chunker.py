import ast
import re
import textwrap
from pathlib import Path

from core.chunk_select import is_trivial_py, select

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


def extract_chunks(filepath: str) -> list[dict]:
    """Extract every function (including nested) from a Python file as a chunk."""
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
    return select(chunks)
