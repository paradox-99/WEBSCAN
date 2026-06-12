from flask import request

def render_hello():
    # DVWA XSS Reflected module equivalent
    name = request.args.get("name", "")
    return "<html><body><h1>Hello " + name + "</h1></body></html>"

def render_hello_safe():
    import html
    name = request.args.get("name", "")
    return "<html><body><h1>Hello " + html.escape(name) + "</h1></body></html>"