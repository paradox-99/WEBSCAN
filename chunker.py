import ast
import os

def chunk_file(filepath):
    with open(filepath, "r") as f:
        source_code = f.read()

    tree = ast.parse(source_code)
    chunks = []

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            chunk_code = ast.get_source_segment(source_code, node)
            chunks.append({
                "name": node.name,
                "start_line": node.lineno,
                "end_line": node.end_lineno,
                "code": chunk_code
            })

    return chunks


# Test it
if __name__ == "__main__":
    filepath = "test_files/vulnerable_sample.py"
    chunks = chunk_file(filepath)

    print(f"Total functions found: {len(chunks)}\n")
    for chunk in chunks:
        print(f"Function: {chunk['name']}")
        print(f"Lines: {chunk['start_line']} to {chunk['end_line']}")
        print(f"Code Preview: {chunk['code'][:80]}...")
        print("-" * 40)