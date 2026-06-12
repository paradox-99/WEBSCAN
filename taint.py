import ast
from chunker import chunk_file

# These are the sources where user input enters the program
TAINT_SOURCES = [
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.get_json",
    "input(",
    "sys.argv",
    "os.environ",
    "request.cookies",
    "request.headers"
]

# These are dangerous sinks where tainted data causes vulnerabilities
TAINT_SINKS = {
    "execute":        "SQL Injection",
    "executemany":    "SQL Injection",
    "raw":            "SQL Injection",
    "filter":         "SQL Injection",
    "system":         "Command Injection",
    "popen":          "Command Injection",
    "subprocess.run": "Command Injection",
    "subprocess.call":"Command Injection",
    "render":         "XSS",
    "render_template":"XSS",
    "Markup":         "XSS",
    "requests.get":   "SSRF",
    "requests.post":  "SSRF",
    "urllib.request": "SSRF",
    "open":           "Insecure File Handling",
    "eval":           "Code Injection",
    "exec":           "Code Injection",
}


def build_call_graph(filepath):
    """Build a map of which functions call which other functions."""
    with open(filepath, "r") as f:
        source = f.read()

    tree = ast.parse(source)
    call_graph = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            calls = []
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    if isinstance(child.func, ast.Name):
                        calls.append(child.func.id)
                    elif isinstance(child.func, ast.Attribute):
                        calls.append(child.func.attr)
            call_graph[node.name] = calls

    return call_graph


def find_taint_sources(filepath):
    """Find all functions that receive user input."""
    with open(filepath, "r") as f:
        source = f.read()

    tree = ast.parse(source)
    tainted_functions = []

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            func_code = ast.get_source_segment(source, node)
            if func_code:
                for source_pattern in TAINT_SOURCES:
                    if source_pattern in func_code:
                        tainted_functions.append({
                            "function": node.name,
                            "source": source_pattern,
                            "line": node.lineno
                        })
                        break

    return tainted_functions


def propagate_taint(tainted_functions, call_graph):
    """Propagate taint through the call graph."""
    tainted_names = {t["function"] for t in tainted_functions}
    changed = True

    # Keep propagating until no new tainted functions are found
    while changed:
        changed = False
        for func, calls in call_graph.items():
            if func not in tainted_names:
                for called in calls:
                    if called in tainted_names:
                        tainted_names.add(func)
                        changed = True
                        break

    return tainted_names


def find_taint_sinks(filepath, tainted_functions):
    """Find dangerous sinks in tainted functions."""
    with open(filepath, "r") as f:
        source = f.read()

    tree = ast.parse(source)
    sink_findings = []

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            if node.name in tainted_functions:
                func_code = ast.get_source_segment(source, node)
                if func_code:
                    for sink, vuln_type in TAINT_SINKS.items():
                        if sink in func_code:
                            sink_findings.append({
                                "function": node.name,
                                "sink": sink,
                                "vuln_type": vuln_type,
                                "line": node.lineno,
                                "taint_chain": True
                            })

    return sink_findings


def run_taint_analysis(filepath):
    """Run full taint analysis on a file."""
    print(f"\n[TAINT] Starting taint analysis on: {filepath}")
    print("=" * 50)

    # Step 1 — build call graph
    call_graph = build_call_graph(filepath)
    print(f"[TAINT] Call graph built — {len(call_graph)} functions mapped")

    # Step 2 — find taint sources
    sources = find_taint_sources(filepath)
    if sources:
        print(f"[TAINT] Taint sources found:")
        for s in sources:
            print(f"  → {s['function']}() receives user input via {s['source']}")
    else:
        print("[TAINT] No taint sources found")

    # Step 3 — propagate taint
    tainted_names = propagate_taint(sources, call_graph)
    print(f"\n[TAINT] Tainted functions after propagation:")
    for name in tainted_names:
        print(f"  ⚠ {name}()")

    # Step 4 — find sinks
    sinks = find_taint_sinks(filepath, tainted_names)
    if sinks:
        print(f"\n[TAINT] Dangerous sinks found in tainted functions:")
        for s in sinks:
            print(f"  [!] {s['vuln_type']} risk in {s['function']}() "
                  f"via {s['sink']} at line {s['line']}")
    else:
        print("\n[TAINT] No dangerous sinks found in tainted functions")

    return {
        "call_graph": call_graph,
        "taint_sources": sources,
        "tainted_functions": list(tainted_names),
        "sink_findings": sinks
    }


if __name__ == "__main__":
    result = run_taint_analysis("test_files/vulnerable_sample.py")
    print("\n--- Also testing login_app.py ---")
    result2 = run_taint_analysis("test_files/login_app.py")