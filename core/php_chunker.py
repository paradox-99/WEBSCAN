import re
from pathlib import Path


_FUNC_PATTERN = re.compile(
    r"(?:(?:public|protected|private|static|abstract|final)\s+)*"
    r"function\s+(\w+)\s*\(([^)]*)\)\s*(?::\s*\w+\s*)?\{",
    re.MULTILINE,
)


def extract_chunks(filepath: str) -> list[dict]:
    source = Path(filepath).read_text(encoding="utf-8")
    lines = source.splitlines()
    chunks: list[dict] = []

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
        if (end_line - start_line + 1) < 3:
            continue

        code = "\n".join(lines[start_line - 1 : end_line])
        chunks.append(
            {
                "name": name,
                "start_line": start_line,
                "end_line": end_line,
                "code": code,
                "file": filepath,
            }
        )

    return chunks
