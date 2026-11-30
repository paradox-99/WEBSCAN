"""JavaScript and TypeScript chunker built on tree-sitter (core.treesitter).

The same walker reads both: JavaScript (and JSX) with the JavaScript grammar,
TypeScript with the TypeScript or TSX grammar. tree-sitter is error-tolerant,
so a file with a syntax error still yields every function it can recognise.

Besides plain functions this extracts class methods (named `Class.method`),
arrow functions assigned to variables / class fields / object keys, and inline
route callbacks (named after the route, e.g. `POST /login`). Entry points are
detected from Express-style `(req, res)` parameters, route registrations, and
NestJS decorators such as `@Get()` or `@Body()`.
"""
import re
from pathlib import Path

from core import components
from core.chunk_select import is_trivial_body, select
from core.js_chunker import (
    _chunk_with_regex,
    _mark_registered_handlers,
    with_top_level,
)
from core.treesitter import parse

_FUNCTION_TYPES = {
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "function",                 # older grammar name for function expressions
    "generator_function",
    "arrow_function",
    "method_definition",
}
_CLASS_TYPES = {"class_declaration", "abstract_class_declaration", "class"}

_ROUTE_PARAM_NAMES = {"req", "res", "request", "response", "next"}

# A parameter typed as a framework request/response object marks a handler
# even when it is destructured: `({ query, body }: Request) => ...`.
_ROUTE_PARAM_TYPES = re.compile(
    r"\b(?:Request|Response|NextFunction|FastifyRequest|FastifyReply|NextRequest)\b"
)

# Top-level statements that carry no runtime code. A file made only of these
# (interfaces, type aliases, imports) is not worth sending to the model.
_TYPE_ONLY_TYPES = {"interface_declaration", "type_alias_declaration",
                    "import_statement", "comment", "ambient_declaration",
                    "empty_statement"}

# NestJS-style decorators. A method decorator marks an HTTP handler; a
# parameter decorator marks a value taken straight from the request.
_ROUTE_METHOD_DECORATORS = {"Get", "Post", "Put", "Delete", "Patch", "All",
                            "Options", "Head"}
_REQUEST_PARAM_DECORATORS = {"Body", "Query", "Param", "Req", "Request",
                             "Headers", "Cookies", "Session", "Ip",
                             "UploadedFile", "UploadedFiles"}

# Same receiver restriction as the JS chunker: only app/router/server-ish
# objects count as route registrations, not an arbitrary `map.get(...)`.
_ROUTER_RECEIVER = re.compile(r"^(?:app|router|route|api|server)\w*$")
_ROUTER_VERBS = {"get", "post", "put", "delete", "patch", "all", "use", "ws"}


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _is_trivial(fn) -> bool:
    body = fn.child_by_field_name("body")
    text = _text(body)
    if body is not None and body.type == "statement_block":
        text = text[1:-1]
    return is_trivial_body(text)


def _decorator_name(dec) -> str:
    """`@Get(':id')` -> 'Get', `@nest.Get()` -> 'Get', `@Injectable` -> 'Injectable'."""
    expr = dec.named_children[0] if dec.named_children else None
    if expr is not None and expr.type == "call_expression":
        expr = expr.child_by_field_name("function")
    if expr is not None and expr.type == "member_expression":
        expr = expr.child_by_field_name("property")
    return _text(expr)


def _leading_decorators(node) -> list:
    """Decorators written directly above a class member or class.

    In the TypeScript grammar these are preceding siblings, not children."""
    decorators = []
    sib = node.prev_named_sibling
    while sib is not None and sib.type == "decorator":
        decorators.insert(0, sib)
        sib = sib.prev_named_sibling
    # Also accept decorators attached as children (JS grammar / export_statement).
    decorators += [c for c in node.children if c.type == "decorator"]
    return decorators


def _param_info(fn) -> tuple[list[str], bool]:
    """Return (parameter names, has a request-typed or request-decorated param)."""
    names: list[str] = []
    request_param = False
    params = fn.child_by_field_name("parameters")
    if params is None:
        # `req => ...` — a single bare identifier parameter.
        single = fn.child_by_field_name("parameter")
        if single is not None:
            names.append(_text(single))
        return names, False
    for p in params.named_children:
        pattern = p.child_by_field_name("pattern") or p
        if pattern.type == "identifier":
            names.append(_text(pattern))
        type_ann = p.child_by_field_name("type")
        if type_ann is not None and _ROUTE_PARAM_TYPES.search(_text(type_ann)):
            request_param = True
        for c in p.children:
            if c.type == "decorator" and _decorator_name(c) in _REQUEST_PARAM_DECORATORS:
                request_param = True
    return names, request_param


def _route_call_label(call) -> str | None:
    """For `router.post('/login', ...)` return 'POST /login', else None."""
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return None
    receiver = _text(callee.child_by_field_name("object"))
    verb = _text(callee.child_by_field_name("property"))
    if not (_ROUTER_RECEIVER.match(receiver) and verb in _ROUTER_VERBS):
        return None
    args = call.child_by_field_name("arguments")
    path = ""
    if args is not None and args.named_children:
        first = args.named_children[0]
        if first.type in ("string", "template_string"):
            path = _text(first).strip("'\"`")
    return f"{verb.upper()} {path}".strip()


def _function_name(fn, class_name: str | None) -> tuple[str, bool]:
    """Return (display name, registered inline as a route callback)."""
    if fn.type == "method_definition":
        key = fn.child_by_field_name("name")
        name = _text(key)
        if key is not None and key.type == "string":
            name = name[1:-1]                                 # 'get-user'() {}
        # A shorthand method in an object literal (`{ get() {} }`) belongs
        # to no class, even inside one.
        in_class = fn.parent is not None and fn.parent.type == "class_body"
        return (f"{class_name}.{name}" if class_name and in_class else name), False

    own = fn.child_by_field_name("name")
    if own is not None:
        return _text(own), False

    parent = fn.parent
    # `(function () {...})` and `((req, res) => ...)`: the parentheses hold nothing.
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    if parent is None:
        return "<anonymous>", False
    if parent.type in ("variable_declarator", "public_field_definition", "field_definition",
                       "pair"):
        key = (parent.child_by_field_name("name") or parent.child_by_field_name("key")
               or parent.child_by_field_name("property"))     # JS class field
        name = _text(key)
        if key is not None and key.type == "string":
            name = name[1:-1]                                 # { 'get-user': ... }
        name = name or "<anonymous>"
        if parent.type in ("public_field_definition", "field_definition") and class_name:
            name = f"{class_name}.{name}"
        return name, False
    if parent.type == "assignment_expression":
        return _text(parent.child_by_field_name("left")) or "<anonymous>", False
    if parent.type == "arguments" and parent.parent is not None:
        call = parent.parent
        label = _route_call_label(call)
        if label:
            return label, True
        # `const login = asyncHandler(async (req, res) => {...})`
        holder = call.parent
        if holder is not None and holder.type == "variable_declarator":
            return _text(holder.child_by_field_name("name")) or "<anonymous>", False
    return "<anonymous>", False


def _class_context(class_node) -> str:
    """Class-level decorators (e.g. `@UseGuards(AuthGuard)`) — they change
    whether a method is protected, but sit outside the method's own lines."""
    # For `@Controller() export class X` the decorator is a sibling inside the
    # export_statement, so the sibling walk already finds it.
    decs = _leading_decorators(class_node)
    if not decs:
        return ""
    return " ".join(_text(d) for d in decs)


def _class_name(node) -> str:
    """`class Foo {}`, or `const Foo = class {}`."""
    own = _text(node.child_by_field_name("name"))
    if own:
        return own
    parent = node.parent
    if parent is not None and parent.type == "variable_declarator":
        return _text(parent.child_by_field_name("name"))
    return ""


def _walk(node, lines, filepath, chunks, class_name=None, class_ctx=""):
    if node.type in _CLASS_TYPES:
        class_name = _class_name(node) or class_name
        class_ctx = _class_context(node)

    if node.type in _FUNCTION_TYPES and node.child_by_field_name("body") is not None:
        decorators = _leading_decorators(node) if node.type == "method_definition" else []
        start = min([node.start_point.row] + [d.start_point.row for d in decorators]) + 1
        end = node.end_point.row + 1
        name, inline_route = _function_name(node, class_name)
        param_names, request_decorated = _param_info(node)
        is_route = (
            inline_route
            or request_decorated
            or any(n in _ROUTE_PARAM_NAMES for n in param_names)
            or any(_decorator_name(d) in _ROUTE_METHOD_DECORATORS for d in decorators)
        )
        chunk = {
            "name": name,
            "start_line": start,
            "end_line": end,
            "code": "\n".join(lines[start - 1:end]),
            "file": filepath,
            "is_route": is_route,
            "trivial": _is_trivial(node),
        }
        if is_route:
            chunk["entry_kind"] = "route"
        if class_ctx and node.type == "method_definition":
            chunk["context"] = f"Enclosing class {class_name} is decorated with: {class_ctx}"
        chunks.append(chunk)

    for child in node.named_children:
        _walk(child, lines, filepath, chunks, class_name, class_ctx)


def _is_type_only(root) -> bool:
    for stmt in root.named_children:
        if stmt.type == "export_statement":
            inner = stmt.child_by_field_name("declaration")
            if inner is not None and inner.type in _TYPE_ONLY_TYPES:
                continue
            # `export type { X } from './x'` / `export { type X }`
            if inner is None and _text(stmt).startswith("export type"):
                continue
            return False
        if stmt.type not in _TYPE_ONLY_TYPES:
            return False
    return True


def grammar_for(filepath: str) -> str:
    low = filepath.lower()
    if low.endswith((".ts", ".mts", ".cts")):
        return "typescript"
    if low.endswith(".tsx"):
        return "tsx"
    return "javascript"                      # .js, .jsx, .mjs, .cjs: JSX included


def chunk_with_tree_sitter(source: str, filepath: str,
                           grammar: str | None = None) -> tuple[list[dict], bool]:
    """Return (chunks, file holds only type declarations)."""
    root = parse(source, grammar or grammar_for(filepath))
    chunks: list[dict] = []
    _walk(root, source.splitlines(), filepath, chunks)
    return chunks, (not chunks and _is_type_only(root))


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")
    grammar = grammar_for(filepath)
    if components.is_component(filepath):
        source, grammar = components.script_of(source)
        if not source.strip():
            return []
    chunks, type_only = chunk_with_tree_sitter(source, filepath, grammar)
    if type_only:
        return []
    if not chunks:
        # Nothing recognised (badly broken code): best-effort regex pass.
        chunks = _chunk_with_regex(source, filepath)
    chunks = select(chunks)
    _mark_registered_handlers(source, chunks)
    return with_top_level(chunks, source, filepath, grammar)
