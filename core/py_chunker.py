"""Python chunker, on tree-sitter (core.treesitter).

It used to use Python's own `ast`, which is exact but all-or-nothing: a
file with one syntax error, or syntax newer than the interpreter running
WEBSCAN, yielded no functions at all. tree-sitter still finds every function
it can. Chunks are the same as before: functions named as written (methods
too), spanning the `def` line to their last statement, plus one numbered
`<top-level>` chunk when the module-level code could matter.
"""
import re
import textwrap
from pathlib import Path

from core.chunk_select import (
    _CREDENTIAL_LIKE,
    _FLAG_NAME,
    secret_name,
    select,
    top_level_chunk,
)
from core.treesitter import parse, text

# Flask/FastAPI/Starlette route registration: @app.route(...), @router.get(...),
# @blueprint.post(...), @app.websocket(...), etc. Decorators are always calls in
# these frameworks, so matching "<dot><verb>(" catches both without needing to
# know the receiver's variable name.
_ROUTE_DECORATOR_RE = re.compile(
    r"\.(?:route|get|post|put|delete|patch|websocket|api_route)\s*\("
)

# Statements whose last child may be a trailing comment: their real end is
# their last statement's (as `ast` reports it), not the comment's.
_COMPOUND = {"block", "if_statement", "elif_clause", "else_clause", "for_statement",
             "while_statement", "try_statement", "except_clause", "except_group_clause",
             "finally_clause", "with_statement", "function_definition",
             "class_definition", "decorated_definition", "match_statement", "case_clause"}

_CONSTANTS = {"integer", "float", "true", "false", "none", "ellipsis"}


def _named(node) -> list:
    """Named children, comments left out (`ast` has no comments)."""
    return [c for c in node.named_children if c.type != "comment"]


def _end_row(node) -> int:
    """0-based last row, ignoring trailing comments."""
    while node.type in _COMPOUND:
        kids = _named(node)
        if not kids:
            break
        node = kids[-1]
    return node.end_point.row


def _unwrap(node):
    while node is not None and node.type == "parenthesized_expression":
        kids = _named(node)
        if len(kids) != 1:
            break
        node = kids[0]
    return node


def _strings(node) -> list:
    return [node] if node.type == "string" else [c for c in _named(node) if c.type == "string"]


def _is_fstring(node) -> bool:
    return any(c.type == "interpolation" for s in _strings(node) for c in s.named_children)


def _string_value(node) -> str:
    """The constant text of a string or implicitly concatenated strings."""
    return "".join(text(c) for s in _strings(node) for c in s.named_children
                   if c.type == "string_content")


def _is_string(node) -> bool:
    return node is not None and node.type in ("string", "concatenated_string")


# ── Trivial function bodies ────────────────────────────────────────────────────
# Same rules as before: pass, a docstring or `...`, `raise NotImplementedError`,
# or a return of a plain name, attribute or non-string literal (getters, stubs).

def _trivial_value(node) -> bool:
    node = _unwrap(node)
    if node is None:
        return True
    if node.type in _CONSTANTS or node.type == "identifier":
        return True
    if node.type == "attribute":
        return _trivial_value(node.child_by_field_name("object"))
    return False


def _constant(node) -> bool:
    node = _unwrap(node)
    return node is not None and (node.type in _CONSTANTS
                                 or (_is_string(node) and not _is_fstring(node)))


def _trivial_stmt(stmt) -> bool:
    t = stmt.type
    if t == "pass_statement":
        return True
    if t == "expression_statement":
        kids = _named(stmt)
        return len(kids) == 1 and _constant(kids[0])        # docstring or `...`
    if t == "return_statement":
        kids = _named(stmt)
        return not kids or (len(kids) == 1 and _trivial_value(kids[0]))
    if t == "raise_statement":
        kids = _named(stmt)
        if not kids:
            return False
        exc = _unwrap(kids[0])
        if exc.type == "call":
            args = exc.child_by_field_name("arguments")
            if args is not None and not all(_constant(a) for a in _named(args)):
                return False
            exc = exc.child_by_field_name("function")
        return exc is not None and exc.type == "identifier" and text(exc) == "NotImplementedError"
    return False


def _is_trivial_function(fn) -> bool:
    body = fn.child_by_field_name("body")
    stmts = _named(body) if body is not None else []
    return bool(stmts) and all(_trivial_stmt(s) for s in stmts)


# ── Top-level code: is any module-level statement worth a model call? ──────────
#
# Most module-level code is imports and constants. A statement is worth a call
# when it could carry a hardcoded secret, an insecure setting, or data that is
# not a literal (a call fed with variables, string building, a loop):
#
#   secrets   a string under a secret-like name (SECRET_KEY = "...",
#             config["DB_PASSWORD"] = ...) or a string that looks like a
#             credential (a token, user:pass@ in a URL)
#   settings  a boolean under a security-flag name (DEBUG = True, verify=False)
#   data      a call whose arguments are not all literals, operators on
#             anything but literals and names, loops, with-blocks, ...

# Calls that only build typing helpers or loggers, whatever their arguments.
_BENIGN_CALLS = {"getLogger", "TypeVar", "NewType", "ParamSpec", "TypeVarTuple",
                 "namedtuple", "NamedTuple", "field"}
_CONSTANT_NAME = re.compile(r"_*[A-Z][A-Z0-9_]*")
_OPERATORS = {"binary_operator", "boolean_operator", "not_operator", "unary_operator",
              "comparison_operator"}


def _call_name(call) -> str:
    fn = call.child_by_field_name("function")
    if fn is not None and fn.type == "identifier":
        return text(fn)
    if fn is not None and fn.type == "attribute":
        return text(fn.child_by_field_name("attribute"))
    return ""


def _target_name(node) -> str:
    """`X`, `app.secret_key`, `app.config["SECRET_KEY"]` -> the name that says
    what is being set."""
    node = _unwrap(node)
    if node is None:
        return ""
    if node.type == "identifier":
        return text(node)
    if node.type == "attribute":
        return text(node.child_by_field_name("attribute"))
    if node.type == "subscript":
        subs = [c for i, c in enumerate(node.children)
                if node.field_name_for_child(i) == "subscript"]
        if len(subs) == 1 and _is_string(subs[0]) and not _is_fstring(subs[0]):
            return _string_value(subs[0])
        return _target_name(node.child_by_field_name("value"))
    return ""


def _plain(node, name: str = "") -> bool:
    """Nothing to audit in this value, given the name it is assigned to."""
    node = _unwrap(node)
    if node is None:
        return True
    t = node.type
    if t in ("true", "false"):
        return not _FLAG_NAME.search(name)
    if _is_string(node):
        if _is_fstring(node):
            for s in _strings(node):
                for c in s.named_children:
                    if c.type == "interpolation" and not _plain(c.child_by_field_name("expression")):
                        return False
                    if c.type == "string_content" and not _plain_text(text(c), name):
                        return False
            return True
        return _plain_text(_string_value(node), name)
    if t in _CONSTANTS or t == "identifier":
        return True
    if t == "attribute":
        return _plain(node.child_by_field_name("object"))
    if t in ("tuple", "list", "set", "expression_list"):
        return all(_plain(e, name) for e in _named(node))
    if t == "subscript":                    # `os.environ["SECRET_KEY"]`
        subs = [c for i, c in enumerate(node.children)
                if node.field_name_for_child(i) == "subscript"]
        return _plain(node.child_by_field_name("value")) and all(_plain(s) for s in subs)
    if t == "dictionary":
        for item in _named(node):
            if item.type == "pair":
                k, v = item.child_by_field_name("key"), item.child_by_field_name("value")
                key = (_string_value(k) if _is_string(k) and not _is_fstring(k) else name)
                if not _plain(k) or not _plain(v, key):
                    return False
            elif item.type == "dictionary_splat":
                if not all(_plain(c, name) for c in _named(item)):
                    return False
            else:
                return False
        return True
    if t in _OPERATORS:
        return all(_plain(p, name) for p in _named(node))
    if t == "call":
        if _call_name(node) in _BENIGN_CALLS:
            return True
        args = node.child_by_field_name("arguments")
        if args is not None and args.type != "argument_list":
            return False                    # f(x for x in y)
        # Literal arguments only: `re.compile(r"...")`, `Flask(__name__)`,
        # `models.CharField(max_length=80)`. A variable could be tainted.
        if not _plain(node.child_by_field_name("function")):
            return False
        for a in _named(args) if args is not None else []:
            if a.type == "keyword_argument":
                key = text(a.child_by_field_name("name")) or name
                if not _literal_arg(a.child_by_field_name("value"), key):
                    return False
            elif a.type == "dictionary_splat":
                if not all(_literal_arg(c, name) for c in _named(a)):
                    return False
            elif not _literal_arg(a, name):
                return False
        return True
    return False


def _plain_text(value: str, name: str) -> bool:
    return not (secret_name(name) and value) and not _CREDENTIAL_LIKE.search(value)


def _literal_arg(node, name: str) -> bool:
    """A call argument with a fixed value: a literal, `__file__`, a
    CONSTANT_NAME, `re.DOTALL`, or a call on those."""
    node = _unwrap(node)
    if node is None:
        return True
    if node.type == "identifier":
        ident = text(node)
        return ident in ("__name__", "__file__") or bool(_CONSTANT_NAME.fullmatch(ident))
    if node.type == "attribute":
        return (bool(_CONSTANT_NAME.fullmatch(text(node.child_by_field_name("attribute"))))
                or _literal_arg(node.child_by_field_name("object"), name))
    if node.type == "subscript":            # `sys.argv[1]` may be anything
        return False
    if node.type in ("binary_operator", "boolean_operator", "not_operator", "unary_operator"):
        return all(_literal_arg(p, name) for p in _named(node))
    return _plain(node, name)


def _assignment_targets(node) -> tuple[list, object]:
    """`a = b = value` -> ([a, b], value)."""
    targets = []
    while node is not None and node.type == "assignment":
        targets.append(node.child_by_field_name("left"))
        node = node.child_by_field_name("right")
    return targets, node


def _blocks_of(stmt) -> list:
    """The statement lists inside a compound statement (if/try bodies)."""
    out = []
    for c in _named(stmt):
        if c.type == "block":
            out.append(c)
        elif c.type in ("elif_clause", "else_clause", "except_clause",
                        "except_group_clause", "finally_clause"):
            out.extend(_blocks_of(c))
    return out


def _trivial_top_stmt(stmt) -> bool:
    t = stmt.type
    if t in ("import_statement", "import_from_statement", "future_import_statement",
             "pass_statement", "function_definition"):
        return True
    if t == "decorated_definition":
        return _trivial_top_stmt(stmt.child_by_field_name("definition"))
    if t == "class_definition":
        body = stmt.child_by_field_name("body")
        return body is None or all(_trivial_top_stmt(s) for s in _named(body))
    if t in ("if_statement", "try_statement"):
        return all(_trivial_top_stmt(s) for b in _blocks_of(stmt) for s in _named(b))
    if t == "expression_statement":
        kids = _named(stmt)
        if len(kids) != 1:
            return False
        expr = kids[0]
        if expr.type == "assignment":
            targets, value = _assignment_targets(expr)
            if all(_unwrap(x) is not None and _unwrap(x).type == "identifier"
                   and text(x) == "__all__" for x in targets):
                return True
            if not all(_unwrap(x) is not None and _unwrap(x).type in (
                    "identifier", "attribute", "subscript", "pattern_list", "tuple_pattern")
                    for x in targets):
                return False
            return all(_plain(value, _target_name(x)) for x in targets)
        if _constant(expr):
            return True                     # docstring, `...`
        # `main()`, `sys.path.insert(0, BASE)`; not `app.run(debug=True)`
        return _unwrap(expr).type == "call" and _plain(expr)
    return False


def _top_level_is_trivial(root) -> bool:
    return all(_trivial_top_stmt(s) for s in _named(root))


def _function_ranges(stmts, spans, hidden):
    """Line ranges of the functions directly in ``stmts`` (module, class, or an
    if/try/for/with block at that level), without descending into function
    bodies."""
    for stmt in stmts:
        node = stmt.child_by_field_name("definition") if stmt.type == "decorated_definition" else stmt
        if node is not None and node.type == "function_definition":
            start, end = node.start_point.row + 1, _end_row(node) + 1
            spans.append((start, end))
            body = _named(node.child_by_field_name("body"))
            head = body[0] if body else None
            if head is not None and head.type == "decorated_definition":
                head = head.child_by_field_name("definition")   # `ast`: the def line
            first = head.start_point.row + 1 if head is not None else start
            if first > start:                # not a one-liner
                hidden.append((first, end))
            continue
        if node is None:
            continue
        for c in _named(node):
            if c.type == "block":
                _function_ranges(_named(c), spans, hidden)
            elif c.type in ("elif_clause", "else_clause", "except_clause",
                            "except_group_clause", "finally_clause"):
                _function_ranges([c], spans, hidden)


def _is_route_handler(fn) -> bool:
    parent = fn.parent
    if parent is None or parent.type != "decorated_definition":
        return False
    return any(_ROUTE_DECORATOR_RE.search(text(d)) for d in _named(parent)
               if d.type == "decorator")


def _functions(node):
    """Every function definition, nested ones included."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "function_definition":
            yield n
        stack.extend(reversed(n.named_children))


def extract_chunks(filepath: str) -> list[dict]:
    """Extract every function (including nested) from a Python file as a
    chunk, plus one chunk for the top-level code when it does anything."""
    source = Path(filepath).read_text(encoding="utf-8")
    lines = source.splitlines()
    root = parse(source, "python")

    chunks = []
    for fn in _functions(root):
        name = text(fn.child_by_field_name("name"))
        if not name or fn.child_by_field_name("body") is None:
            continue
        start, end = fn.start_point.row + 1, _end_row(fn) + 1
        is_route = _is_route_handler(fn)
        chunk = {
            "name": name,
            "start_line": start,
            "end_line": end,
            "code": textwrap.dedent("\n".join(lines[start - 1:end])),
            "file": filepath,
            "is_route": is_route,
            "trivial": _is_trivial_function(fn),
        }
        if is_route:
            chunk["entry_kind"] = "route"
        chunks.append(chunk)

    chunks = select(chunks)
    # After select: the top-level chunk spans the whole file, so it would
    # count as "containing" every short function.
    if not _top_level_is_trivial(root):
        spans, hidden = [], []
        _function_ranges(_named(root), spans, hidden)
        top = top_level_chunk(filepath, lines, spans, hidden)
        if top:
            chunks.append(top)
    return chunks
