"""One parser for every language: tree-sitter.

Each language used to have its own: Python's `ast`, esprima for JavaScript,
tree-sitter for TypeScript and a regex with brace counting for PHP. They
disagreed on what a function is, failed differently on syntax they did not
know (esprima on optional chaining, `ast` on anything newer than the running
interpreter, the regex on braces in strings), and every new language meant a
new parser. tree-sitter reads all of them through one API, and it is error
tolerant: a file with a syntax error still yields every function it can
recognise.

This module only loads grammars and parses; the chunkers decide what a
function is in each language.
"""
from functools import lru_cache

from tree_sitter import Language, Parser


@lru_cache(maxsize=None)
def language(name: str) -> Language:
    if name == "python":
        import tree_sitter_python as mod
        return Language(mod.language())
    if name == "javascript":
        import tree_sitter_javascript as mod
        return Language(mod.language())
    if name in ("typescript", "tsx"):
        import tree_sitter_typescript as mod
        return Language(mod.language_typescript() if name == "typescript"
                        else mod.language_tsx())
    if name == "php":
        import tree_sitter_php as mod
        # The full grammar: PHP inside HTML, as most PHP files are.
        return Language(mod.language_php())
    raise ValueError(f"no tree-sitter grammar for {name!r}")


def parse(source: str, name: str):
    """Parse `source` (text) with the named grammar; returns the root node."""
    return Parser(language(name)).parse(source.encode("utf-8")).root_node


def text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def line(node) -> int:
    """1-based first line."""
    return node.start_point.row + 1


def end_line(node) -> int:
    """1-based last line."""
    return node.end_point.row + 1
