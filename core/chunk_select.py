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


# ── Top-level code ─────────────────────────────────────────────────────────────
#
# Code outside any function (app configuration, module-level queries, class
# attributes) gets one chunk per file. Function bodies are collapsed to a
# marker, since they are analysed on their own. Lines are skipped, so the code
# carries its real line numbers ("12| app.secret_key = ..."); the model reads
# them instead of counting.

TOP_LEVEL = "<top-level>"
_TOP_LEVEL_MAX_LINES = 300
_NUMBERED_RE = re.compile(r"^\s*(\d+)\| ?(.*)$")


def top_level_chunk(filepath: str, lines: list[str], spans: list[tuple[int, int]],
                    hidden: list[tuple[int, int]]) -> dict | None:
    """Numbered view of a file's top-level code.

    ``spans`` are the functions' full line ranges and ``hidden`` the body
    lines to collapse. Signature lines stay visible as context but are not
    claimed as this chunk's lines: they belong to the function's own chunk.
    Returns None when nothing outside the functions is left."""
    merged: list[list[int]] = []
    for a, b in sorted((a, b) for a, b in hidden if a <= b):
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    starts = {a: b for a, b in merged}
    in_function = set()
    for a, b in spans:
        in_function.update(range(a, b + 1))

    n = len(lines)
    width = len(str(n))
    pad = " " * width
    out, covered, shown = [], [], 0
    i = 1
    while i <= n:
        if i in starts:
            b = starts[i]
            indent = re.match(r"\s*", lines[i - 1]).group(0)
            where = f"line {i}" if i == b else f"lines {i}-{b}"
            out.append(f"{pad}| {indent}... {where}: function body, analysed separately")
            i = b + 1
            continue
        text = lines[i - 1]
        if text.strip():
            if shown >= _TOP_LEVEL_MAX_LINES:
                out.append(f"{pad}| ... truncated: the rest of the file is not shown")
                break
            out.append(f"{i:>{width}}| {text}")
            shown += 1
            if i not in in_function:
                covered.append(i)
        i += 1
    if not covered:
        return None
    return {
        "name": TOP_LEVEL,
        "kind": "top-level",
        "start_line": 1,
        "end_line": max(n, 1),
        "code": "\n".join(out),
        "file": filepath,
        "is_route": False,
        "lines": covered,
    }


def numbered_lines(code: str) -> dict[int, str]:
    """Line number -> text for a top-level chunk's code."""
    out = {}
    for raw in code.splitlines():
        m = _NUMBERED_RE.match(raw)
        if m:
            out[int(m.group(1))] = m.group(2)
    return out


def numbered_snippet(code: str, line: int | None, size: int = 24) -> str:
    """The rows of a top-level chunk's code nearest ``line``."""
    rows = code.splitlines()
    if not line:
        return "\n".join(rows[:size])
    at = 0
    for idx, raw in enumerate(rows):
        m = _NUMBERED_RE.match(raw)
        if m and int(m.group(1)) <= line:
            at = idx
    lo = max(0, min(at - size // 3, len(rows) - size))
    return "\n".join(rows[lo:lo + size])


# Python: is any top-level statement worth a model call?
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

# Whole words of a name (`apiKey` -> api, key; `SECRET_KEY` -> secret, key),
# so that `keywords` or `authProvider` do not count as secrets.
_SECRET_WORDS = {"secret", "secrets", "password", "passwords", "passwd", "pwd", "pass",
                 "passphrase", "token", "tokens", "key", "keys", "apikey", "private",
                 "credential", "credentials", "creds", "salt", "pepper", "dsn",
                 "signing", "authorization", "unauthorized", "connstr"}
_STORE_WORDS = {"database", "db", "mongo", "mongodb", "redis", "postgres", "postgresql",
                "mysql", "amqp", "broker"}
# Booleans are rarer than strings, so flags match anywhere in the name.
_FLAG_NAME = re.compile(
    r"debug|verif|ssl|tls|secur|csrf|xsrf|cors|sandbox|escape|strict|allow|reject"
    r"|trust|unsafe|https|cert|httponly|samesite|validat|check", re.IGNORECASE)


def _name_words(name: str) -> set[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return {w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w}


def secret_name(name: str) -> bool:
    """Does a string stored under this name deserve a look?"""
    words = _name_words(name)
    if words & _SECRET_WORDS:
        return True
    # DATABASE_URL, mongoUri, connection_string
    return bool(words & {"url", "uri"} and words & _STORE_WORDS
                or {"connection", "string"} <= words)
_CREDENTIAL_LIKE = re.compile(
    r"://[^/\s:@]+:[^/\s@]+@"                                  # user:pass@host
    r"|^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_\-+/=.]{24,}$")       # token-shaped

# Calls that only build typing helpers or loggers, whatever their arguments.
_BENIGN_CALLS = {"getLogger", "TypeVar", "NewType", "ParamSpec", "TypeVarTuple",
                 "namedtuple", "NamedTuple", "field"}


def _call_name(node) -> str:
    f = node.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


def _target_name(node) -> str:
    """`X`, `app.secret_key`, `app.config["SECRET_KEY"]` -> the name that says
    what is being set."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
        return _target_name(node.value)
    return ""


def _plain_py(node, name: str = "") -> bool:
    """Nothing to audit in this value, given the name it is assigned to."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, bool):
            return not _FLAG_NAME.search(name)
        if isinstance(v, (str, bytes)):
            text = v.decode("latin-1") if isinstance(v, bytes) else v
            return not (secret_name(name) and text) and not _CREDENTIAL_LIKE.search(text)
        return True
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Attribute):
        return _plain_py(node.value)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_plain_py(e, name) for e in node.elts)
    if isinstance(node, ast.Subscript):     # `os.environ["SECRET_KEY"]`
        return _plain_py(node.value) and _plain_py(node.slice)
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            key = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else name
            if (k is not None and not _plain_py(k)) or not _plain_py(v, key):
                return False
        return True
    if isinstance(node, ast.JoinedStr):
        return all(_plain_py(v.value) if isinstance(v, ast.FormattedValue) else _plain_py(v, name)
                   for v in node.values)
    if isinstance(node, (ast.BinOp, ast.BoolOp, ast.UnaryOp, ast.Compare)):
        parts = ([node.left, node.right] if isinstance(node, ast.BinOp)
                 else node.values if isinstance(node, ast.BoolOp)
                 else [node.operand] if isinstance(node, ast.UnaryOp)
                 else [node.left, *node.comparators])
        return all(_plain_py(p, name) for p in parts)
    if isinstance(node, ast.Call):
        if _call_name(node) in _BENIGN_CALLS:
            return True
        # Literal arguments only: `re.compile(r"...")`, `Flask(__name__)`,
        # `models.CharField(max_length=80)`. A variable could be tainted.
        return (_plain_py(node.func)
                and all(_literal_arg(a, name) for a in node.args)
                and all(_literal_arg(k.value, k.arg or name) for k in node.keywords))
    return False


_CONSTANT_NAME = re.compile(r"_*[A-Z][A-Z0-9_]*")


def _literal_arg(node, name: str) -> bool:
    """A call argument with a fixed value: a literal, `__file__`, a
    CONSTANT_NAME, `re.DOTALL`, or a call on those."""
    if isinstance(node, ast.Name):
        return node.id in ("__name__", "__file__") or bool(_CONSTANT_NAME.fullmatch(node.id))
    if isinstance(node, ast.Attribute):
        return bool(_CONSTANT_NAME.fullmatch(node.attr)) or _literal_arg(node.value, name)
    if isinstance(node, ast.Subscript):     # `sys.argv[1]` may be anything
        return False
    if isinstance(node, (ast.BinOp, ast.BoolOp, ast.UnaryOp)):
        parts = ([node.left, node.right] if isinstance(node, ast.BinOp)
                 else node.values if isinstance(node, ast.BoolOp) else [node.operand])
        return all(_literal_arg(p, name) for p in parts)
    return _plain_py(node, name)


def _trivial_top_stmt(stmt) -> bool:
    if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass,
                         ast.FunctionDef, ast.AsyncFunctionDef)):
        return True
    if isinstance(stmt, ast.Expr):
        v = stmt.value
        if isinstance(v, ast.Constant):
            return True                     # docstring, `...`
        # `main()`, `sys.path.insert(0, BASE)`; not `app.run(debug=True)`
        return isinstance(v, ast.Call) and _plain_py(v)
    if isinstance(stmt, ast.ClassDef):
        return all(_trivial_top_stmt(s) for s in stmt.body)
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        if all(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            return True
        if not all(isinstance(t, (ast.Name, ast.Attribute, ast.Subscript, ast.Tuple))
                   for t in targets):
            return False
        return all(_plain_py(stmt.value, _target_name(t)) for t in targets)
    if isinstance(stmt, ast.If):
        return all(_trivial_top_stmt(s) for s in stmt.body + stmt.orelse)
    if isinstance(stmt, ast.Try):
        body = stmt.body + stmt.orelse + stmt.finalbody
        body += [s for h in stmt.handlers for s in h.body]
        return all(_trivial_top_stmt(s) for s in body)
    return False


def py_top_level_is_trivial(tree) -> bool:
    return all(_trivial_top_stmt(s) for s in tree.body)


# PHP: line-based, after the functions' own lines are removed.

_PHP_TRIVIAL_LINE = re.compile(
    r"""^(?:
        [{}]\s*;?
      | (?:namespace|use)\s[^;]*;
      | declare\s*\([^)]*\)\s*;
      | (?:require|include)(?:_once)?\b[^$]*;        # static path, no variables
      | (?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum)\b[^;]*
      | (?:extends|implements)\b[^;{]*\{?
      | (?:(?:public|protected|private|static|readonly|var)\s+)+
        (?:const\s+\w+|(?:\??[\w\\|]+\s+)?\$\w+)
        (?:\s*=\s*(?:-?\d[\d_.]*|null|\[\s*\]|array\(\s*\)))?\s*;
      | const\s+\w+\s*=\s*(?:-?\d[\d_.]*|null)\s*;
      | (?:(?:abstract|public|protected|private|static|final)\s+)*
        function\s+&?\w+\s*\([^)]*\)[^;{]*;           # abstract / interface method
    )$""",
    re.IGNORECASE | re.VERBOSE,
)


def php_line_is_trivial(text: str) -> bool:
    t = text.strip()
    t = re.sub(r"^<\?(?:php)?", "", t, flags=re.IGNORECASE).strip()
    t = re.sub(r"\?>$", "", t).strip()
    return not t or bool(_PHP_TRIVIAL_LINE.match(t))


def php_top_level_is_trivial(lines: list[str], covered: list[int]) -> bool:
    """``covered`` are the 1-based lines outside every function."""
    in_comment = False
    for i in covered:
        text = lines[i - 1]
        if in_comment:
            if "*/" not in text:
                continue
            text = text.split("*/", 1)[1]
            in_comment = False
        text = _BLOCK_COMMENT.sub(" ", text)
        if "/*" in text:
            text, in_comment = text.split("/*", 1)[0], True
        # Comments, and `#[Route(...)]` attributes: context, not code to audit.
        text = re.sub(r"(?<!:)//.*$|^\s*#.*$", "", text)
        if not php_line_is_trivial(text):
            return False
    return True
