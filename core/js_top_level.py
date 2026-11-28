"""Top-level code of JavaScript and TypeScript files.

Express apps are configured at the top level: `app.use(cors())`,
`app.use(session({ secret: 'keyboard cat' }))`, `mongoose.connect(...)`, the
route table with its middleware. Function chunks never see any of it. This
builds the same numbered `<top-level>` chunk as for Python and PHP (see
core.chunk_select), parsing with tree-sitter: the TSX grammar reads plain
JavaScript and JSX too.

A file gets the chunk only when its top level could matter: strings under
secret-like names or shaped like credentials, booleans under security flags,
calls that set up security-relevant things (CORS, sessions, database
connections), route registrations (the route table shows which middleware
guards what), and anything built from `process.argv`-style indexing.

Unlike Python scripts, top-level JavaScript never sees request data, so a
variable passed to a call is not suspicious by itself: a Zod schema built
from other schemas is not worth a model call.
"""
import re

from core.chunk_select import (
    _CREDENTIAL_LIKE,
    _FLAG_NAME,
    secret_name,
    top_level_chunk,
)

try:
    import tree_sitter_typescript as _tst
    from tree_sitter import Language, Parser

    _LANG_TS = Language(_tst.language_typescript())
    _LANG_TSX = Language(_tst.language_tsx())
    AVAILABLE = True
except ImportError:                                   # pragma: no cover
    AVAILABLE = False

_FUNCTION_TYPES = {
    "function_declaration", "generator_function_declaration", "function_expression",
    "function", "generator_function", "arrow_function", "method_definition",
}

# Called at the top level, these configure security whatever their arguments:
# `cors()` with no options allows every origin.
_SECURITY_CALLS = {
    "cors", "session", "cookieSession", "expressSession", "csrf", "csurf",
    "connect", "createConnection", "createPool", "Sequelize", "MongoClient",
    "initializeApp", "sign", "verify", "createCipher", "createCipheriv",
    "setHeader", "eval", "Function", "exec", "execSync", "spawn",
}

# Same receivers and verbs as the chunkers' route detection.
_ROUTER_RECEIVER = re.compile(r"^(?:app|router|route|api|server)\w*$")
_ROUTER_VERBS = {"get", "post", "put", "delete", "patch", "all", "use", "ws", "route"}
_LITERALS = {"number", "null", "undefined", "regex", "this", "super", "identifier",
             "property_identifier", "shorthand_property_identifier", "type_identifier"}
_PASS_THROUGH = {"binary_expression", "unary_expression", "ternary_expression",
                 "parenthesized_expression", "as_expression", "satisfies_expression",
                 "non_null_expression", "type_assertion", "await_expression",
                 "sequence_expression", "spread_element"}


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _is_type(node) -> bool:
    return node.type.endswith("_type") or node.type in (
        "type_identifier", "type_arguments", "type_annotation", "predefined_type")


def _string_value(node) -> str:
    return _text(node)[1:-1]


def _key_name(node) -> str:
    if node is None:
        return ""
    if node.type == "string":
        return _string_value(node)
    if node.type == "member_expression":
        return _text(node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        idx = node.child_by_field_name("index")
        return _string_value(idx) if idx is not None and idx.type == "string" else ""
    return _text(node)


def _callee_name(call) -> str:
    fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    if fn is not None and fn.type == "member_expression":
        fn = fn.child_by_field_name("property")
    return _text(fn)


def _is_route_registration(call) -> bool:
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return False
    receiver = fn.child_by_field_name("object")
    if receiver is not None and receiver.type == "call_expression":
        receiver = receiver.child_by_field_name("function")   # router.route('/x').get(...)
        if receiver is not None and receiver.type == "member_expression":
            receiver = receiver.child_by_field_name("object")
    return (_ROUTER_RECEIVER.match(_text(receiver)) is not None
            and _text(fn.child_by_field_name("property")) in _ROUTER_VERBS)


def _plain(node, name: str = "") -> bool:
    """Nothing to audit in this value, given the name it is assigned to."""
    if node is None:
        return True
    t = node.type
    if t in ("true", "false"):
        return not _FLAG_NAME.search(name)
    if t in ("string", "template_string"):
        for part in node.named_children:
            if part.type == "template_substitution":
                if not all(_plain(c) for c in part.named_children):
                    return False
        text = _string_value(node)
        return not (secret_name(name) and text) and not _CREDENTIAL_LIKE.search(text)
    if t in _LITERALS or t in _FUNCTION_TYPES or t in ("class", "comment") or _is_type(node):
        return True
    if t == "member_expression":
        return _plain(node.child_by_field_name("object"))
    if t == "subscript_expression":
        return (_plain(node.child_by_field_name("object"))
                and _plain(node.child_by_field_name("index")))
    if t == "array":
        return all(_plain(c, name) for c in node.named_children)
    if t == "object":
        for c in node.named_children:
            if c.type == "pair":
                key = c.child_by_field_name("key")
                if not _plain(c.child_by_field_name("value"), _key_name(key)):
                    return False
            elif not _plain(c, name):
                return False
        return True
    if t in _PASS_THROUGH:
        return all(_plain(c, name) for c in node.named_children)
    if t in ("call_expression", "new_expression"):
        if _callee_name(node) in _SECURITY_CALLS or (
                node.type == "call_expression" and _is_route_registration(node)):
            return False
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        args = node.child_by_field_name("arguments")
        return _plain(fn) and all(
            _literal_arg(a, name) for a in (args.named_children if args else []))
    return False


def _literal_arg(node, name: str) -> bool:
    """A call argument with nothing to audit. Indexing (`process.argv[2]`)
    may be anything; module-level names are code's own values."""
    if node.type == "subscript_expression":
        return False
    if node.type == "template_substitution":
        return all(_literal_arg(c, name) for c in node.named_children)
    if node.type in _PASS_THROUGH or node.type == "template_string":
        return all(_literal_arg(c, name) for c in node.named_children
                   if c.type not in ("string_fragment", "escape_sequence")
                   ) and _plain(node, name)
    return _plain(node, name)


def _trivial_stmt(node) -> bool:
    t = node.type
    if t in ("comment", "empty_statement", "import_statement", "hash_bang_line",
             "interface_declaration", "type_alias_declaration", "enum_declaration",
             "ambient_declaration", "function_declaration",
             "generator_function_declaration", "decorator"):
        return True
    if t in ("class_declaration", "abstract_class_declaration", "class"):
        body = node.child_by_field_name("body")
        return body is None or all(_trivial_member(m) for m in body.named_children)
    if t == "export_statement":
        decl = node.child_by_field_name("declaration")
        if decl is not None:
            return _trivial_stmt(decl)
        value = node.child_by_field_name("value")       # export default <expr>
        return value is None or _plain(value)
    if t in ("lexical_declaration", "variable_declaration"):
        for d in node.named_children:
            if d.type == "variable_declarator":
                if not _plain(d.child_by_field_name("value"),
                              _key_name(d.child_by_field_name("name"))):
                    return False
        return True
    if t == "expression_statement":
        expr = node.named_children[0] if node.named_children else None
        if expr is None:
            return True
        if expr.type in ("assignment_expression", "augmented_assignment_expression"):
            left = expr.child_by_field_name("left")
            return _plain(expr.child_by_field_name("right"), _key_name(left))
        return _plain(expr)
    if t in ("internal_module", "module", "statement_block"):
        body = node.child_by_field_name("body") if t != "statement_block" else node
        return body is None or all(_trivial_stmt(s) for s in body.named_children)
    if t == "if_statement":
        parts = [node.child_by_field_name("consequence"), node.child_by_field_name("alternative")]
        return all(p is None or _trivial_stmt(p) for p in parts)
    if t == "else_clause":
        return all(_trivial_stmt(s) for s in node.named_children)
    if t == "try_statement":
        return all(_trivial_stmt(c) for c in node.named_children
                   if c.type in ("statement_block", "catch_clause", "finally_clause"))
    if t in ("catch_clause", "finally_clause"):
        body = node.child_by_field_name("body") or next(
            (c for c in node.named_children if c.type == "statement_block"), None)
        return body is None or _trivial_stmt(body)
    return False


def _trivial_member(node) -> bool:
    t = node.type
    if t in ("public_field_definition", "field_definition"):
        name = node.child_by_field_name("name") or node.child_by_field_name("property")
        return _plain(node.child_by_field_name("value"), _key_name(name))
    if t == "class_static_block":
        return False
    return True       # methods, signatures, decorators, comments


def _function_ranges(node, spans, hidden):
    """Functions' line ranges (1-based) and their body lines to collapse,
    without descending into function bodies."""
    if node.type in _FUNCTION_TYPES and node.child_by_field_name("body") is not None:
        start = node.start_point.row + 1
        sib = node.prev_named_sibling
        while sib is not None and sib.type == "decorator":     # method decorators
            start = sib.start_point.row + 1
            sib = sib.prev_named_sibling
        end = node.end_point.row + 1
        spans.append((start, end))
        body = node.child_by_field_name("body")
        b_start, b_end = body.start_point.row + 1, body.end_point.row + 1
        if body.type == "statement_block":
            hidden.append((b_start + 1, b_end - 1))   # keep `{` and `}` lines
        else:
            hidden.append((b_start + 1, b_end))       # multi-line expression body
        return
    for child in node.named_children:
        _function_ranges(child, spans, hidden)


def build(source: str, filepath: str, tsx: bool = True) -> dict | None:
    """The file's `<top-level>` chunk, or None if its top level is trivial."""
    tree = Parser(_LANG_TSX if tsx else _LANG_TS).parse(source.encode("utf-8"))
    root = tree.root_node
    if all(_trivial_stmt(s) for s in root.named_children):
        return None
    spans, hidden = [], []
    _function_ranges(root, spans, hidden)
    return top_level_chunk(filepath, source.splitlines(), spans, hidden)
