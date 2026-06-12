import ast
import textwrap
from pathlib import Path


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
            if (end - start + 1) < 3:
                return
            code = "\n".join(lines[start - 1 : end])
            code = textwrap.dedent(code)
            chunks.append(
                {
                    "name": node.name,
                    "start_line": start,
                    "end_line": end,
                    "code": code,
                    "file": filepath,
                }
            )

    Visitor().visit(tree)
    return chunks
