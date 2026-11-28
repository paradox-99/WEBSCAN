import re
from pathlib import Path

from core.chunk_select import is_trivial_body, select

try:
    import esprima
    _ESPRIMA = True
except ImportError:
    _ESPRIMA = False


def _lines_from_source(source: str) -> list[str]:
    return source.splitlines()


def _code_slice(lines: list[str], start: int, end: int) -> str:
    return "\n".join(lines[start - 1 : end])


def _is_route_handler(params: list) -> bool:
    names = [p.get("name", "") if isinstance(p, dict) else "" for p in params]
    return any(n in ("req", "res", "request", "response", "next") for n in names)


# Catches handlers registered by reference — `router.get('/x', someHandler)` —
# where someHandler's own signature may not literally say req/res (e.g. it's
# destructured, or wrapped). Restricted to app/router/route/api/server-ish
# receivers so an unrelated `someMap.get(x)` call doesn't get mistaken for a
# route registration.
_REGISTER_PATTERN = re.compile(
    r"\b(?:app|router|route|api|server)\w*\s*\."
    r"(?:get|post|put|delete|patch|all|use|ws)\s*\(\s*"
    r"(?:['\"][^'\"]*['\"]\s*,\s*)?([\w$.,\s]+?)\)"
)


def _short_name(name: str) -> str:
    """`UserController.getUser` / `exports.getUser` -> `getUser`."""
    return name.rsplit(".", 1)[-1]


def _mark_registered_handlers(source: str, chunks: list[dict]) -> None:
    by_name: dict[str, list[dict]] = {}
    by_method: dict[str, list[dict]] = {}
    for c in chunks:
        if c["name"] == "<anonymous>":
            continue
        by_name.setdefault(c["name"], []).append(c)
        if "." in c["name"]:
            by_method.setdefault(_short_name(c["name"]), []).append(c)
    if not by_name:
        return
    for match in _REGISTER_PATTERN.finditer(source):
        for ident in re.split(r"[,\s]+", match.group(1)):
            ident = ident.strip()
            if "." in ident:
                # `router.get('/u', ctrl.getUser)` names a method or export
                # (`Class.getUser`, `exports.getUser`), never a bare function.
                targets = by_name.get(ident) or by_method.get(_short_name(ident), [])
            else:
                targets = by_name.get(ident, [])
            for c in targets:
                c["is_route"] = True
                c.setdefault("entry_kind", "route")


def _esprima_trivial(node, source: str) -> bool:
    body = node.get("body") or {}
    rng = body.get("range")
    if not rng:
        return False
    text = source[rng[0]:rng[1]]
    if body.get("type") == "BlockStatement":
        text = text[1:-1]
    return is_trivial_body(text)


# Same receivers and verbs as _REGISTER_PATTERN and the TypeScript chunker.
_ROUTER_RECEIVER = re.compile(r"^(?:app|router|route|api|server)\w*$")
_ROUTER_VERBS = {"get", "post", "put", "delete", "patch", "all", "use", "ws"}


def _src(node, source: str) -> str:
    """Source text of a node, on one line: it ends up in a chunk name."""
    rng = (node or {}).get("range")
    return " ".join(source[rng[0]:rng[1]].split()) if rng else ""


def _key_name(key, computed: bool, source: str) -> str:
    """Property / method key: `getUser`, `'get-user'`, `[Symbol.iterator]`."""
    key = key or {}
    if not computed and key.get("type") == "Identifier":
        return key.get("name", "")
    if key.get("type") == "Literal":
        return str(key.get("value", ""))
    text = _src(key, source)
    return f"[{text}]" if text else ""


def _route_call_label(call: dict, source: str) -> str | None:
    """For `router.post('/login', ...)` return 'POST /login', else None."""
    callee = call.get("callee") or {}
    if callee.get("type") != "MemberExpression" or callee.get("computed"):
        return None
    receiver = (callee.get("object") or {}).get("name") or ""
    verb = (callee.get("property") or {}).get("name") or ""
    if not (_ROUTER_RECEIVER.match(receiver) and verb in _ROUTER_VERBS):
        return None
    args = call.get("arguments") or []
    path = ""
    if args and args[0].get("type") in ("Literal", "TemplateLiteral"):
        path = _src(args[0], source).strip("'\"`")
    return f"{verb.upper()} {path}".strip()


def _function_name(fn: dict, ancestors: list[dict], source: str) -> tuple[str, bool]:
    """Return (display name, registered inline as a route callback).

    Arrow functions and function expressions have no name of their own, so
    they take the name of what holds them, as in the TypeScript chunker."""
    own = (fn.get("id") or {}).get("name")
    if own:
        return own, False
    parent = ancestors[-1] if ancestors else {}
    ptype = parent.get("type")

    if ptype == "VariableDeclarator" and parent.get("init") is fn:
        return (parent.get("id") or {}).get("name") or "<anonymous>", False
    if ptype == "Property" and parent.get("value") is fn:
        return _key_name(parent.get("key"), parent.get("computed"), source) or "<anonymous>", False
    if ptype == "MethodDefinition":
        method = _key_name(parent.get("key"), parent.get("computed"), source)
        cls = next((a for a in reversed(ancestors)
                    if a.get("type") in ("ClassDeclaration", "ClassExpression")), {})
        cls_name = (cls.get("id") or {}).get("name")
        if not cls_name and len(ancestors) > 3:
            # `const Foo = class { ... }`: Class > ClassBody > MethodDefinition
            holder = ancestors[-4]
            if holder.get("type") == "VariableDeclarator":
                cls_name = (holder.get("id") or {}).get("name")
        name = f"{cls_name}.{method}" if cls_name and method else method
        return name or "<anonymous>", False
    if ptype == "AssignmentExpression" and parent.get("right") is fn:
        # `exports.getUser = ...`, `module.exports.login = ...`
        return _src(parent.get("left"), source) or "<anonymous>", False
    if ptype in ("CallExpression", "NewExpression") and any(
            a is fn for a in parent.get("arguments") or []):
        label = _route_call_label(parent, source)
        if label:
            return label, True
        # `const login = asyncHandler(async (req, res) => {...})`
        holder = ancestors[-2] if len(ancestors) > 1 else {}
        if holder.get("type") == "VariableDeclarator" and holder.get("init") is parent:
            return (holder.get("id") or {}).get("name") or "<anonymous>", False
    return "<anonymous>", False


def _walk_esprima(node, lines: list[str], filepath: str, chunks: list[dict], source: str,
                  ancestors: list[dict] | None = None):
    if node is None:
        return
    if ancestors is None:
        ancestors = []
    if isinstance(node, dict):
        ntype = node.get("type", "")
        if ntype in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            loc = node.get("loc")
            if loc:
                start = loc["start"]["line"]
                end = loc["end"]["line"]
                params = [
                    p if isinstance(p, dict) else {}
                    for p in node.get("params", [])
                ]
                param_names = []
                for p in params:
                    if p.get("type") == "Identifier":
                        param_names.append({"name": p.get("name", "")})
                name, inline_route = _function_name(node, ancestors, source)
                is_route = inline_route or _is_route_handler(param_names)
                chunk = {
                    "name": name,
                    "start_line": start,
                    "end_line": end,
                    "code": _code_slice(lines, start, end),
                    "file": filepath,
                    "is_route": is_route,
                    "trivial": _esprima_trivial(node, source),
                }
                if is_route:
                    chunk["entry_kind"] = "route"
                chunks.append(chunk)
        ancestors.append(node)
        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk_esprima(v, lines, filepath, chunks, source, ancestors)
        ancestors.pop()
    elif isinstance(node, list):
        for item in node:
            _walk_esprima(item, lines, filepath, chunks, source, ancestors)


def _chunk_with_esprima(source: str, filepath: str) -> list[dict]:
    lines = _lines_from_source(source)
    chunks: list[dict] = []
    for parse_fn in (esprima.parseScript, esprima.parseModule):
        try:
            tree = parse_fn(source, {"loc": True, "range": True, "tolerant": True})
            _walk_esprima(tree.toDict(), lines, filepath, chunks, source)
            return chunks
        except Exception:
            continue
    return chunks


def _chunk_with_regex(source: str, filepath: str) -> list[dict]:
    """Fallback: regex-based function extractor."""
    lines = source.splitlines()
    chunks: list[dict] = []
    # Second alternative also accepts a wrapper call before the handler so
    # `const x = asyncHandler(async (req, res) => { ... })` is captured.
    func_pattern = re.compile(
        r"(?:(?:async\s+)?function\s+(\w+)\s*\(|"
        r"(?:const|let|var)\s+(\w+)\s*=\s*(?:[\w.]+\()?\s*(?:async\s+)?\()"
    )
    for i, line in enumerate(lines):
        m = func_pattern.search(line)
        if m:
            name = m.group(1) or m.group(2) or "<anonymous>"
            start = i + 1
            rest = line[m.start():]
            depth = rest.count("{") - rest.count("}")
            end = start
            if "{" in rest and depth <= 0:
                pass  # one-line body: `function f(x) { return g(x); }`
            elif ("{" not in rest and "=>" in rest
                  and rest.split("=>", 1)[1].strip()
                  and rest.count("(") == rest.count(")")):
                pass  # one-line expression arrow: `const f = (x) => g(x);`
            else:
                for j in range(i + 1, len(lines)):
                    depth += lines[j].count("{") - lines[j].count("}")
                    end = j + 1
                    if depth <= 0:
                        break
            code = "\n".join(lines[start - 1 : end])
            if m.group(2) and "=>" not in code and "function" not in code:
                continue  # `const x = (a + b) * c;` is not a function
            is_route = any(p in rest for p in ("req,", "res,", "req)", "res)"))
            chunk = {
                "name": name,
                "start_line": start,
                "end_line": end,
                "code": code,
                "file": filepath,
                "is_route": is_route,
                "trivial": _regex_trivial(code[m.start():]),
            }
            if is_route:
                chunk["entry_kind"] = "route"
            chunks.append(chunk)
    return chunks


def _regex_trivial(code: str) -> bool:
    """Body of a function found by the regex fallback, from its header on."""
    brace = code.find("{")
    arrow = code.find("=>")
    if arrow != -1 and (brace == -1 or arrow < brace) and not code[arrow + 2:].lstrip().startswith("{"):
        return is_trivial_body(code[arrow + 2:])
    if brace == -1:
        return False
    close = code.rfind("}")
    return close > brace and is_trivial_body(code[brace + 1:close])


_MODULE_CHUNK_MAX_LINES = 300


def _module_chunk(source: str, filepath: str) -> dict:
    """Whole-file chunk for files with no extractable functions (e.g. config
    modules), so top-level / config-level vulnerabilities are still analyzed.
    Capped to bound token usage on large files."""
    lines = source.splitlines()
    end = min(len(lines), _MODULE_CHUNK_MAX_LINES)
    return {
        "name": "<module>",
        "start_line": 1,
        "end_line": max(end, 1),
        "code": "\n".join(lines[:end]),
        "file": filepath,
        "is_route": False,
    }


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")

    chunks: list[dict] = []
    if _ESPRIMA:
        chunks = _chunk_with_esprima(source, filepath)
    # esprima absent, failed to parse (e.g. optional chaining), or found nothing
    if not chunks:
        chunks = _chunk_with_regex(source, filepath)
    chunks = select(chunks)
    _mark_registered_handlers(source, chunks)
    return with_top_level(chunks, source, filepath)


def with_top_level(chunks: list[dict], source: str, filepath: str,
                   tsx: bool = True) -> list[dict]:
    """Add the file's top-level code (app setup, middleware, config) as one
    more chunk. Without tree-sitter, fall back to analysing a function-less
    file whole, as before top-level chunks existed."""
    from core import js_top_level          # imports tree-sitter; lazy
    if js_top_level.AVAILABLE:
        top = js_top_level.build(source, filepath, tsx=tsx)
        return chunks + [top] if top else chunks
    if not chunks and source.strip():
        return [_module_chunk(source, filepath)]
    return chunks
