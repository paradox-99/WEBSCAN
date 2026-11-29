"""PHP chunker, on tree-sitter (core.treesitter).

It used to be a regex plus brace counting, which missed methods with a
nullable or union return type (`: ?string`), parameters with parentheses in
their defaults (`array()`), closures and arrow functions, and was fooled by
`function` or braces inside strings and comments. Named functions and
methods come out as before: named as written, spanning their modifiers
(`public static function`) to the closing brace, attributes not included.

Closures are chunks too, named like JavaScript callbacks: after the variable
or array key holding them (`$handler`, `'onSave'`), or after the route they
are registered on (`$app->get('/users', function ...)` -> `GET /users`),
which also marks them as request handlers.
"""
import re
from pathlib import Path

from core.chunk_select import (
    is_trivial_body,
    php_top_level_is_trivial,
    select,
    top_level_chunk,
)
from core.treesitter import parse, text

# PHP has no routing layer to hook a decorator/registration off of, so a
# function that reads a superglobal directly is the entry-point signal: its
# data came straight from the request. $_SERVER is restricted to the request-
# derived keys (headers, URI, query string) since most other $_SERVER entries
# (DOCUMENT_ROOT, SCRIPT_FILENAME, ...) are not attacker-controlled.
_SUPERGLOBAL_RE = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
    r"|\$_SERVER\s*\[\s*['\"]HTTP_"
    r"|\$_SERVER\s*\[\s*['\"](?:REQUEST_URI|QUERY_STRING|PATH_INFO)['\"]"
)

_NAMED = {"function_definition", "method_declaration"}
_CLOSURES = {"anonymous_function", "arrow_function",
             "anonymous_function_creation_expression"}      # older grammar name

# Slim / Lumen-style `$app->get('/x', fn)` and Laravel-style `Route::get(...)`.
_ROUTER_VAR = re.compile(r"^(?:app|router|route|api|server|group|r)\w*$", re.IGNORECASE)
_ROUTER_CLASS = {"Route", "Router"}
_ROUTER_VERBS = {"get", "post", "put", "delete", "patch", "options", "any", "map",
                 "match", "all"}


def _start_row(fn) -> int:
    """First row of the declaration itself: modifiers and `function`, not the
    `#[...]` attributes above it."""
    for c in fn.children:
        if c.type not in ("attribute_list", "comment"):
            return c.start_point.row
    return fn.start_point.row


def _string_value(node) -> str:
    return "".join(text(c) for c in node.named_children if c.type == "string_content") \
        if node.type in ("string", "encapsed_string") else text(node)


def _route_label(call) -> str | None:
    """'GET /users' for `$app->get('/users', ...)` / `Route::get('/users', ...)`."""
    if call.type == "member_call_expression":
        obj = call.child_by_field_name("object")
        receiver = text(obj).lstrip("$") if obj is not None and obj.type == "variable_name" else ""
        if not _ROUTER_VAR.match(receiver):
            return None
    elif call.type == "scoped_call_expression":
        if text(call.child_by_field_name("scope")) not in _ROUTER_CLASS:
            return None
    else:
        return None
    verb = text(call.child_by_field_name("name"))
    if verb.lower() not in _ROUTER_VERBS:
        return None
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args is not None and args.named_children else None
    if first is not None and first.type == "argument" and first.named_children:
        first = first.named_children[0]
    path = _string_value(first) if first is not None and first.type in (
        "string", "encapsed_string") else ""
    return f"{verb.upper()} {path}".strip()


def _closure_name(fn) -> tuple[str, bool]:
    """(name, registered as a route handler) for a closure."""
    parent = fn.parent
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    if parent is None:
        return "<anonymous>", False
    if parent.type == "assignment_expression":
        return text(parent.child_by_field_name("left")) or "<anonymous>", False
    if parent.type == "array_element_initializer":
        kids = parent.named_children
        if len(kids) == 2 and kids[1] == fn:
            return _string_value(kids[0]) or "<anonymous>", False
    if parent.type == "argument":
        call = parent.parent.parent if parent.parent is not None else None
        if call is not None:
            label = _route_label(call)
            if label:
                return label, True
            holder = call.parent
            if holder is not None and holder.type == "assignment_expression":
                return text(holder.child_by_field_name("left")) or "<anonymous>", False
    return "<anonymous>", False


def _functions(root):
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in _NAMED or n.type in _CLOSURES:
            yield n
        stack.extend(reversed(n.named_children))


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")
    lines = source.splitlines()
    root = parse(source, "php")
    chunks: list[dict] = []
    spans: list[tuple[int, int]] = []
    hidden: list[tuple[int, int]] = []

    for fn in _functions(root):
        body = fn.child_by_field_name("body")
        if body is None:
            continue                        # abstract / interface method
        inline_route = False
        if fn.type in _NAMED:
            name = text(fn.child_by_field_name("name"))
            start_line = _start_row(fn) + 1
        else:
            name, inline_route = _closure_name(fn)
            start_line = fn.start_point.row + 1
        end_line = fn.end_point.row + 1
        if body.type == "compound_statement":
            spans.append((start_line, end_line))
            hidden.append((body.start_point.row + 2, end_line - 1))
            body_text = text(body)[1:-1]
        else:                                # `fn($x) => expr`
            spans.append((start_line, end_line))
            if body.start_point.row + 1 < end_line:
                hidden.append((body.start_point.row + 2, end_line))
            body_text = text(body)

        code = "\n".join(lines[start_line - 1:end_line])
        superglobal = bool(_SUPERGLOBAL_RE.search(code))
        chunk = {
            "name": name or "<anonymous>",
            "start_line": start_line,
            "end_line": end_line,
            "code": code,
            "file": filepath,
            "is_route": superglobal or inline_route,
            "trivial": is_trivial_body(body_text, "php"),
        }
        if superglobal:
            chunk["entry_kind"] = "superglobal"
        elif inline_route:
            chunk["entry_kind"] = "route"
        chunks.append(chunk)

    chunks = select(chunks)
    # Plain PHP scripts often have no functions at all: the request handling
    # is the file itself. Added after select, whose containment rule would
    # otherwise let this whole-file chunk swallow short functions.
    top = top_level_chunk(filepath, lines, spans, hidden)
    if top and not php_top_level_is_trivial(lines, top["lines"]):
        covered = "\n".join(lines[i - 1] for i in top["lines"])
        if _SUPERGLOBAL_RE.search(covered):
            top["is_route"] = True
            top["entry_kind"] = "superglobal"
        chunks.append(top)
    return chunks
