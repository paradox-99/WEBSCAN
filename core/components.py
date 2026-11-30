"""The script inside a Vue or Svelte component.

Everything outside the <script> blocks is blanked rather than cut, so line
numbers (and therefore findings and patches) still match the real file. The
markup itself is not sent to the model; core.framework_rules matches the
raw-HTML directives in it.
"""
import re

SUFFIXES = (".vue", ".svelte")

_SCRIPT = re.compile(r"(<script\b[^>]*>)(.*?)</script\b[^>]*>", re.S | re.I)
_LANG = re.compile(r"""\blang\s*=\s*["']?(tsx|jsx|ts|typescript)\b""", re.I)


def is_component(path) -> bool:
    return str(path).lower().endswith(SUFFIXES)


def script_of(source: str) -> tuple[str, str]:
    """(source with only script code left, grammar to parse it with)."""
    kept, grammar, last = [], "javascript", 0

    def blank(text: str) -> str:
        return re.sub(r"[^\n]", "", text)

    for m in _SCRIPT.finditer(source):
        lang = _LANG.search(m.group(1))
        if lang:
            name = lang.group(1).lower()
            grammar = "tsx" if name in ("tsx", "jsx") else "typescript"
        kept.append(blank(source[last:m.start(2)]))
        kept.append(m.group(2))
        last = m.end(2)
    kept.append(blank(source[last:]))
    return "".join(kept), grammar
