"""Decide which extracted functions become chunks for the model.

Every chunker hands over all the functions it found. Functions of three lines
or more are always analysed. Shorter ones used to be dropped outright, which
hid one-line handlers such as ``def wipe(req): return db.drop_all()``. Now a
short function is analysed unless

* it sits inside another chunk, whose code already contains it (inline
  callbacks such as ``users.map(u => u.id)``), or
* its body is trivial: empty, ``pass``/``...``, ``raise NotImplementedError``,
  or a return of a plain name, attribute or non-string literal (getters,
  stubs). A returned string is kept, since it can be a hardcoded secret.

Chunkers mark trivial bodies with ``trivial=True``; ``select`` removes the mark.
"""
import ast
import re

MIN_LINES = 3

# `name`, `this.a.b`, `$this->a`, `obj?.a`, `self.x`
_REF = r"(?:\$?[A-Za-z_]\w*)(?:\s*(?:\.|\?\.|->)\s*\$?[A-Za-z_]\w*)*"
# Non-string literals in JS/TS/PHP. PHP keywords are case-insensitive.
_LITERAL = r"(?:-?\d[\d_]*(?:\.\d+)?|true|false|null|undefined|void\s+0)"
_TRIVIAL_EXPR = re.compile(rf"^(?:{_REF}|{_LITERAL}|\[\s*\]|\{{\s*\}})$", re.IGNORECASE)
_LINE_COMMENT = {"php": re.compile(r"(?://|#)[^\n]*"), None: re.compile(r"//[^\n]*")}
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def is_trivial_body(body: str, language: str | None = None) -> bool:
    """Trivial-body test for brace languages (JS, TS, PHP).

    ``body`` is the text inside the braces, or the expression of an arrow
    function without braces."""
    text = _BLOCK_COMMENT.sub(" ", body)
    text = _LINE_COMMENT.get(language, _LINE_COMMENT[None]).sub(" ", text)
    text = text.strip().rstrip(";").strip()
    if not text:
        return True
    if ";" in text:  # more than one statement
        return False
    if text == "return":
        return True
    if text.startswith("return") and not re.match(r"return\w", text):
        text = text[len("return"):].strip()
    # Parenthesised expression: `() => (x)`
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    return bool(_TRIVIAL_EXPR.match(text))


def _trivial_py_value(node) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return not isinstance(node.value, (str, bytes))
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Attribute):
        return _trivial_py_value(node.value)
    return False


def _trivial_py_stmt(stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return True  # docstring or `...`
    if isinstance(stmt, ast.Return):
        return _trivial_py_value(stmt.value)
    if isinstance(stmt, ast.Raise):
        exc = stmt.exc
        if isinstance(exc, ast.Call):
            if not all(isinstance(a, ast.Constant) for a in exc.args):
                return False
            exc = exc.func
        return isinstance(exc, ast.Name) and exc.id == "NotImplementedError"
    return False


def is_trivial_py(node) -> bool:
    """Trivial-body test for a Python ``FunctionDef``/``AsyncFunctionDef``."""
    return all(_trivial_py_stmt(s) for s in node.body)


def select(candidates: list[dict]) -> list[dict]:
    """Keep long functions, and short non-trivial ones no other chunk contains.

    Order is preserved. Containment is judged on whole lines, as chunk code is
    sliced on whole lines: a short function on a line some kept chunk already
    covers adds nothing."""
    long_, short = [], []
    for c in candidates:
        (long_ if c["end_line"] - c["start_line"] + 1 >= MIN_LINES else short).append(c)

    kept_ids = {id(c) for c in long_}
    spans = [(c["start_line"], c["end_line"]) for c in long_]
    # Larger first, so an outer short function swallows an inner one.
    for c in sorted(short, key=lambda c: (c["start_line"] - c["end_line"], c["start_line"])):
        if c.get("trivial"):
            continue
        if any(s <= c["start_line"] and c["end_line"] <= e for s, e in spans):
            continue
        kept_ids.add(id(c))
        spans.append((c["start_line"], c["end_line"]))

    out = []
    for c in candidates:
        c.pop("trivial", None)
        if id(c) in kept_ids:
            out.append(c)
    return out
