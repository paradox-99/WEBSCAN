"""Which project functions a function calls, and which call it — by name.

The verification pass used to judge a flagged function on its own, so a
finding whose safety depended on a helper (`escape(x)`: does it escape?) or
on the caller (`run(cmd)`: is `cmd` ever user input?) usually came back as
"depends on code I can't see". This builds a light call index over the
scanned functions so the verifier can be shown both sides.

It is deliberately simple: calls are found by regex and resolved by name,
not by types or imports. To keep wrong guesses out:

  * a bare call `foo()` resolves to a function `foo` in the same file, else to
    `foo` elsewhere in the project only if at most two files define one;
  * `self.foo()` / `this.foo()` / `$this->foo()` resolve within the same file
    (preferring the same class);
  * `X.foo()` / `X::foo()` resolve to `X.foo`, to `foo` in a file named `X`
    (`utils.clean()` -> utils.py), or to a method of a class named like `X`
    (`this.userService.find()` -> `UserService.find`);
  * a call on anything else (`db.query()`, `foo().bar()`) is not resolved.
"""
import re
from pathlib import Path

from core.chunk_select import TOP_LEVEL

_CALL = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")
_RECEIVER = re.compile(r"(\$?[A-Za-z_$][\w$]*)\s*(?:\?\.|\.|->|::)\s*$")
_SELF = {"self", "this", "$this", "cls", "static", "parent", "super"}
_NOT_CALLS = {
    "if", "elif", "for", "foreach", "while", "switch", "catch", "return", "function",
    "def", "class", "with", "lambda", "await", "async", "yield", "not", "and", "or",
    "in", "is", "typeof", "instanceof", "new", "delete", "void", "sizeof", "isset",
    "empty", "array", "list", "echo", "print", "require", "require_once", "include",
    "include_once", "unset", "fn", "match", "assert", "del", "raise", "throw", "except",
    "constructor", "__init__", "super",
}
_SKIP_NAMES = {TOP_LEVEL, "<module>", "<anonymous>"}

# What the verifier is shown: a few functions, each cut to a sane size.
MAX_CALLEES = 4
MAX_CALLERS = 3
CALLEE_LINES = 60
CALLER_LINES = 40
CALLER_WINDOW = 12


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _class_of(name: str) -> str | None:
    head, dot, _ = name.rpartition(".")
    if not dot or head in ("exports", "module.exports") or " " in head:
        return None
    return head.rsplit(".", 1)[-1]


def _key(chunk: dict) -> tuple[str, str, int]:
    return (str(Path(chunk["file"]).resolve()), chunk["name"], chunk["start_line"])


def _calls(code: str):
    """(receiver or None, name, 0-based line within code) for each call."""
    for m in _CALL.finditer(code):
        name = m.group(1)
        if name in _NOT_CALLS:
            continue
        before = code[max(0, m.start() - 80):m.start()]
        # The definition itself: `def name(`, `function name(`.
        if re.search(r"(?:\bdef|\bfunction|\bfn)\s+&?$", before):
            continue
        r = _RECEIVER.search(before)
        if r:
            recv = r.group(1)
        elif before.rstrip().endswith((".", "->", "::", "?.")):
            recv = "?"                       # `foo().bar(`: unknown receiver
        else:
            recv = None
        yield recv, name, code.count("\n", 0, m.start())


class CallGraph:
    def __init__(self, chunks: list[dict]):
        self.chunks = [c for c in chunks if c.get("name") not in _SKIP_NAMES]
        self.by_short: dict[str, list[dict]] = {}
        for c in self.chunks:
            self.by_short.setdefault(_short(c["name"]), []).append(c)
        # Reverse edges, built from every chunk (top-level code calls too).
        self._callers: dict[tuple, list[tuple[dict, int]]] = {}
        for c in chunks:
            seen = set()
            for target, line in self._resolved(c):
                k = _key(target)
                if k not in seen and k != _key(c):
                    seen.add(k)
                    self._callers.setdefault(k, []).append((c, line))

    def _resolve(self, caller: dict, recv: str | None, name: str) -> dict | None:
        cands = self.by_short.get(name)
        if not cands or recv == "?":
            return None
        here = str(Path(caller["file"]).resolve())
        same_file = [c for c in cands if str(Path(c["file"]).resolve()) == here]
        if recv is None:
            # A bare call can't reach a JS/TS class method (`Class.m`).
            plain = [c for c in same_file if _class_of(c["name"]) is None] or same_file
            if plain:
                return plain[0]
            others = [c for c in cands if _class_of(c["name"]) is None]
            files = {c["file"] for c in others}
            return others[0] if others and len(files) <= 2 else None
        if recv in _SELF:
            cls = _class_of(caller["name"])
            same_cls = [c for c in same_file if cls and _class_of(c["name"]) == cls]
            pick = same_cls or same_file
            return pick[0] if pick else None
        low = recv.lstrip("$").lower()
        matches = [c for c in cands
                   if (_class_of(c["name"]) or "").lower() == low
                   or Path(c["file"]).stem.lower() == low]
        files = {c["file"] for c in matches}
        if matches and len(files) <= 2:
            return min(matches, key=lambda c: str(Path(c["file"]).resolve()) != here)
        return None

    def _resolved(self, chunk: dict):
        for recv, name, line in _calls(chunk.get("code") or ""):
            target = self._resolve(chunk, recv, name)
            if target is not None:
                yield target, line

    def callees(self, chunk: dict, near_line: int | None = None) -> list[dict]:
        """Functions `chunk` calls, nearest to `near_line` (absolute) first."""
        seen, out = set(), []
        for target, line in self._resolved(chunk):
            k = _key(target)
            if k in seen or k == _key(chunk):
                continue
            seen.add(k)
            out.append((target, line))
        if near_line is not None and chunk.get("kind") != "top-level":
            rel = near_line - chunk["start_line"]
            out.sort(key=lambda t: abs(t[1] - rel))
        return [t for t, _ in out[:MAX_CALLEES]]

    def callers(self, chunk: dict) -> list[tuple[dict, int]]:
        """(calling chunk, 0-based line of the call within its code)."""
        return self._callers.get(_key(chunk), [])[:MAX_CALLERS]


def _cut(code: str, limit: int) -> str:
    lines = code.splitlines()
    if len(lines) <= limit:
        return code
    return "\n".join(lines[:limit] + [f"... ({len(lines) - limit} more lines not shown)"])


def _window(code: str, line: int, size: int) -> str:
    lines = code.splitlines()
    if len(lines) <= CALLER_LINES:
        return code
    lo, hi = max(0, line - size), min(len(lines), line + size + 1)
    head = [] if lo == 0 else [f"... ({lo} lines above not shown)"]
    tail = [] if hi == len(lines) else [f"... ({len(lines) - hi} lines below not shown)"]
    return "\n".join(head + lines[lo:hi] + tail)


def context_for(graph: CallGraph | None, chunk: dict, near_line: int | None,
                rel, max_chars: int) -> tuple[str, list[dict]]:
    """Related-code text for the verification prompt, and what it includes
    (for the report). `rel(path)` makes a display path."""
    if graph is None or max_chars <= 0:
        return "", []
    language = chunk.get("language", "")
    parts, used, total = [], [], 0

    def add(kind: str, c: dict, body: str, note: str = "") -> None:
        nonlocal total
        where = f"{rel(c['file'])}:{c['start_line']}"
        label = "top-level code" if c["name"] == TOP_LEVEL else f"{c['name']}()"
        block = f"// {where}  {label}{note}\n```{language}\n{body}\n```"
        if total + len(block) > max_chars:
            return
        total += len(block)
        parts.append((kind, block))
        used.append({"role": kind, "function": c["name"], "file": rel(c["file"]),
                     "line": c["start_line"]})

    for c in graph.callees(chunk, near_line):
        add("callee", c, _cut(c["code"], CALLEE_LINES))
    for c, line in graph.callers(chunk):
        call_line = c["start_line"] + line if c.get("kind") != "top-level" else None
        note = f"  (calls it on line {call_line})" if call_line else ""
        add("caller", c, _window(c["code"], line, CALLER_WINDOW), note)

    if not parts:
        return "", []
    text = []
    callees = [b for k, b in parts if k == "callee"]
    callers = [b for k, b in parts if k == "caller"]
    if callees:
        text.append("Functions it calls:\n\n" + "\n\n".join(callees))
    if callers:
        text.append("Where it is called from:\n\n" + "\n\n".join(callers))
    return "\n\n".join(text), used
