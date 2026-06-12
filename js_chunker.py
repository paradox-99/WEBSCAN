import esprima
import re
import json
import os


def extract_function_code(source, node):
    """Extract source code for a given AST node using line numbers."""
    lines = source.split('\n')
    start = node.loc.start.line - 1
    end   = node.loc.end.line
    return '\n'.join(lines[start:end])


def _regex_chunk_fallback(filepath, source):
    """Fallback: extract functions via regex when esprima can't parse the file."""
    lines = source.split('\n')
    chunks = []
    pattern = re.compile(
        r'(?:async\s+)?(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function|\([^)]*\)\s*=>|\w+\s*=>))'
    )

    for i, line in enumerate(lines):
        m = pattern.search(line)
        if not m:
            continue
        name = m.group(1) or m.group(2) or "anonymous"
        start = i
        # find the end of the block by counting braces
        depth = 0
        end = i
        for j in range(i, min(i + 200, len(lines))):
            depth += lines[j].count('{') - lines[j].count('}')
            if depth > 0 or (j == i and '{' not in lines[j]):
                end = j
            if depth <= 0 and j > i:
                end = j
                break
        code = '\n'.join(lines[start:end + 1])
        if len(code.strip()) > 10:
            chunks.append({
                "name":       name,
                "start_line": start + 1,
                "end_line":   end + 1,
                "code":       code,
                "file":       filepath
            })

    print(f"  [JS Chunker] {os.path.basename(filepath)}: "
          f"{len(chunks)} functions found (regex fallback)")
    return chunks


def chunk_js_file(filepath):
    """
    Parse a JavaScript file and extract all functions as chunks.
    Handles: function declarations, arrow functions,
             class methods, async functions, route handlers
    """
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        source = f.read()

    chunks = []

    tree = None
    try:
        tree = esprima.parseScript(source, tolerant=True, loc=True, range=True)
    except Exception:
        try:
            tree = esprima.parseModule(source, tolerant=True, loc=True, range=True)
        except Exception as e:
            print(f"  [!] Could not parse {filepath}: {e}")
            return _regex_chunk_fallback(filepath, source)

    def get_func_name(node, parent=None):
        """Try to extract a meaningful name for the function."""
        if hasattr(node, 'id') and node.id:
            return node.id.name
        if parent:
            if hasattr(parent, 'key'):
                return parent.key.name if hasattr(parent.key, 'name') else str(parent.key.value)
            if hasattr(parent, 'id') and parent.id:
                return parent.id.name
            if hasattr(parent, 'left'):
                if hasattr(parent.left, 'property'):
                    return parent.left.property.name
                if hasattr(parent.left, 'name'):
                    return parent.left.name
        return "anonymous"

    def walk(node, parent=None):
        """Recursively walk AST and extract functions."""
        if node is None:
            return

        node_type = node.type if hasattr(node, 'type') else None

        if node_type in (
            "FunctionDeclaration",
            "FunctionExpression",
            "ArrowFunctionExpression"
        ):
            name      = get_func_name(node, parent)
            start_ln  = node.loc.start.line
            end_ln    = node.loc.end.line
            code      = extract_function_code(source, node)

            if len(code.strip()) > 10:  # skip empty functions
                chunks.append({
                    "name":       name,
                    "start_line": start_ln,
                    "end_line":   end_ln,
                    "code":       code,
                    "file":       filepath
                })

        # walk children
        for key in vars(node):
            value = getattr(node, key, None)
            if value is None:
                continue
            if hasattr(value, 'type'):
                walk(value, node)
            elif isinstance(value, list):
                for item in value:
                    if hasattr(item, 'type'):
                        walk(item, node)

    walk(tree)

    print(f"  [JS Chunker] {os.path.basename(filepath)}: "
          f"{len(chunks)} functions found")
    return chunks


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        chunks = chunk_js_file(sys.argv[1])
        for c in chunks:
            print(f"  {c['name']}() lines {c['start_line']}-{c['end_line']}")
    else:
        print("Usage: python js_chunker.py path/to/file.js")