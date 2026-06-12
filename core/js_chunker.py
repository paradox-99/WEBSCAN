import re
from pathlib import Path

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


def _walk_esprima(node, lines: list[str], filepath: str, chunks: list[dict]):
    if node is None:
        return
    if isinstance(node, dict):
        ntype = node.get("type", "")
        if ntype in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            loc = node.get("loc")
            if loc:
                start = loc["start"]["line"]
                end = loc["end"]["line"]
                if (end - start + 1) >= 3:
                    params = [
                        p if isinstance(p, dict) else {}
                        for p in node.get("params", [])
                    ]
                    param_names = []
                    for p in params:
                        if p.get("type") == "Identifier":
                            param_names.append({"name": p.get("name", "")})
                    name = (node.get("id") or {}).get("name") or "<anonymous>"
                    chunks.append(
                        {
                            "name": name,
                            "start_line": start,
                            "end_line": end,
                            "code": _code_slice(lines, start, end),
                            "file": filepath,
                            "is_route": _is_route_handler(param_names),
                        }
                    )
        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk_esprima(v, lines, filepath, chunks)
    elif isinstance(node, list):
        for item in node:
            _walk_esprima(item, lines, filepath, chunks)


def _chunk_with_esprima(source: str, filepath: str) -> list[dict]:
    lines = _lines_from_source(source)
    chunks: list[dict] = []
    for parse_fn in (esprima.parseScript, esprima.parseModule):
        try:
            tree = parse_fn(source, {"loc": True, "tolerant": True})
            _walk_esprima(tree.toDict(), lines, filepath, chunks)
            return chunks
        except Exception:
            continue
    return chunks


def _chunk_with_regex(source: str, filepath: str) -> list[dict]:
    """Fallback: regex-based function extractor."""
    lines = source.splitlines()
    chunks: list[dict] = []
    func_pattern = re.compile(
        r"(?:(?:async\s+)?function\s+(\w+)\s*\(|"
        r"(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\()"
    )
    for i, line in enumerate(lines):
        m = func_pattern.search(line)
        if m:
            name = m.group(1) or m.group(2) or "<anonymous>"
            start = i + 1
            depth = line.count("{") - line.count("}")
            end = start
            for j in range(i + 1, len(lines)):
                depth += lines[j].count("{") - lines[j].count("}")
                end = j + 1
                if depth <= 0:
                    break
            if (end - start + 1) >= 3:
                code = "\n".join(lines[start - 1 : end])
                params_text = line
                is_route = any(p in params_text for p in ("req,", "res,", "req)", "res)"))
                chunks.append(
                    {
                        "name": name,
                        "start_line": start,
                        "end_line": end,
                        "code": code,
                        "file": filepath,
                        "is_route": is_route,
                    }
                )
    return chunks


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")
    if _ESPRIMA:
        return _chunk_with_esprima(source, filepath)
    return _chunk_with_regex(source, filepath)
