import re
from pathlib import Path

from core.chunk_select import (
    is_trivial_body,
    php_top_level_is_trivial,
    select,
    top_level_chunk,
)


_FUNC_PATTERN = re.compile(
    r"(?:(?:public|protected|private|static|abstract|final)\s+)*"
    r"function\s+(\w+)\s*\(([^)]*)\)\s*(?::\s*\w+\s*)?\{",
    re.MULTILINE,
)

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


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")
    lines = source.splitlines()
    chunks: list[dict] = []
    spans: list[tuple[int, int]] = []
    hidden: list[tuple[int, int]] = []

    for match in _FUNC_PATTERN.finditer(source):
        name = match.group(1)
        func_start_pos = match.start()
        brace_pos = source.index("{", match.start())

        # count lines up to brace open
        start_line = source[:func_start_pos].count("\n") + 1

        # walk forward tracking brace depth
        depth = 0
        end_pos = brace_pos
        for i in range(brace_pos, len(source)):
            ch = source[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_pos = i
                    break

        end_line = source[:end_pos].count("\n") + 1
        spans.append((start_line, end_line))
        hidden.append((source[:brace_pos].count("\n") + 2, end_line - 1))

        code = "\n".join(lines[start_line - 1 : end_line])
        is_route = bool(_SUPERGLOBAL_RE.search(code))
        chunk = {
            "name": name,
            "start_line": start_line,
            "end_line": end_line,
            "code": code,
            "file": filepath,
            "is_route": is_route,
            "trivial": is_trivial_body(source[brace_pos + 1:end_pos], "php"),
        }
        if is_route:
            chunk["entry_kind"] = "superglobal"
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
