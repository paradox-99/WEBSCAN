"""JavaScript chunker.

Functions are found by the tree-sitter walker shared with TypeScript
(core.ts_chunker), using the JavaScript grammar, which reads JSX too. This
module keeps what both languages share: matching handlers registered by
reference (`router.get('/x', handler)`), the regex fallback for code too
broken to parse, and the top-level chunk.
"""
import re
from pathlib import Path

from core.chunk_select import is_trivial_body, select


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


def extract_chunks(filepath: str) -> list[dict]:
    from core.ts_chunker import chunk_with_tree_sitter   # it imports this module
    source = Path(filepath).read_text(encoding="utf-8")
    chunks, _ = chunk_with_tree_sitter(source, filepath, "javascript")
    if not chunks:
        # Nothing recognised (badly broken code): best-effort regex pass.
        chunks = _chunk_with_regex(source, filepath)
    chunks = select(chunks)
    _mark_registered_handlers(source, chunks)
    return with_top_level(chunks, source, filepath, "javascript")


def with_top_level(chunks: list[dict], source: str, filepath: str,
                   grammar: str = "javascript") -> list[dict]:
    """Add the file's top-level code (app setup, middleware, config) as one
    more chunk, when it does anything worth a look."""
    from core import js_top_level
    top = js_top_level.build(source, filepath, grammar)
    return chunks + [top] if top else chunks
