"""
code_review.py - trace untrusted input to the line where it does damage.

Reads Python source as a syntax tree (nothing is executed) and does taint
analysis one function at a time:

    source      request.args, request.form, URL parameters ... -> tainted
    propagate   x = f"...{tainted}..."                          -> x is tainted
    clean       int(x), escape(x), secure_filename(x)           -> no longer tainted
    sink        execute(tainted) and friends                    -> report it

Known limits (worth stating in the viva): it does not follow data between
functions or files, and it treats both branches of an `if` as taken.
"""

import ast
import os
import re

SOURCES = {"args", "form", "values", "cookies", "headers", "files", "json", "data"}
CLEANERS = {"int", "float", "bool", "len", "escape", "secure_filename", "quote", "uuid4", "UUID"}

KINDS = {
    "sql": ("SQL built from user input", "Critical", "CWE-89",
            "Pass values separately so the database never reads them as SQL:\n"
            'c.execute("SELECT * FROM users WHERE username = ?", (username,))'),
    "command": ("User input reaches a shell command", "Critical", "CWE-78",
                "Pass a list and leave the shell out:\nsubprocess.run([\"tool\", value], shell=False)"),
    "code": ("User input is run as code", "Critical", "CWE-95",
             "Never evaluate input. Parse it (json.loads, ast.literal_eval) or look it up in a dict."),
    "template": ("User input becomes a template", "High", "CWE-1336",
                 "Keep templates in files and pass input as variables:\nrender_template(\"page.html\", name=name)"),
    "path": ("User input chooses a file path", "High", "CWE-22",
             "Use send_from_directory(BASE, name), which rejects paths outside BASE."),
    "redirect": ("User input chooses where to redirect", "Medium", "CWE-601",
                 "Allow only paths on your own site, or look the destination up in a fixed list."),
    "html": ("User input is shown without escaping", "High", "CWE-79",
             "Remove `| safe` so Jinja escapes the value again: {{ message }}"),
    "secret": ("Secret written into the source", "High", "CWE-798",
               "Load it from the environment: os.environ[\"SECRET_KEY\"]"),
    "debug": ("Debug mode is on", "High", "CWE-489",
              "Turn it off. Werkzeug's debugger gives visitors a Python console."),
    "tls": ("Certificate checking is switched off", "Medium", "CWE-295",
            "Remove verify=False so a fake server is rejected."),
    "hash": ("Weak hash", "Medium", "CWE-327",
             "For passwords use bcrypt or argon2. For integrity use SHA-256."),
    "pickle": ("Unsafe deserialisation", "High", "CWE-502",
               "Loading a pickle can run code. Use JSON for data you did not write."),
}


def _dotted(node):
    """ast for a.b.c -> 'a.b.c'"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


class _Reviewer(ast.NodeVisitor):
    def __init__(self, source, filename, safe_vars):
        self.lines = source.splitlines()
        self.file = filename
        self.safe_vars = safe_vars      # template -> names printed with |safe
        self.issues = []
        self.tainted = {}               # variable -> [(line, note), ...]
        self.route = None

    def _code(self, line):
        return self.lines[line - 1].strip()[:200] if 0 < line <= len(self.lines) else ""

    def _add(self, kind, node, trace=None, param=None):
        title, sev, cwe, fix = KINDS[kind]
        steps = [{"line": ln, "note": note, "code": self._code(ln)} for ln, note in (trace or [])]
        steps.append({"line": node.lineno, "note": "used here", "code": self._code(node.lineno)})
        self.issues.append({"kind": kind, "title": title, "severity": sev, "cwe": cwe,
                            "fix": fix, "file": self.file, "line": node.lineno,
                            "route": self.route, "param": param, "trace": steps})

    # -- taint ---------------------------------------------------------------
    def _taint(self, node):
        """Trace for *node* if it can hold user input, else None.
        A trace is (steps, parameter_name)."""
        if node is None or isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name.split(".")[-1] in CLEANERS:
                return None
            if name == "input" or name.endswith("request.get_json"):
                return [(node.lineno, "user input arrives")], None
            m = re.fullmatch(r"request\.(\w+)\.(get|getlist)", name)
            if m and m.group(1) in SOURCES:
                key = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None
                return [(node.lineno, "user input arrives")], key
        elif isinstance(node, ast.Attribute):
            m = re.fullmatch(r"request\.(\w+)", _dotted(node))
            if m and m.group(1) in SOURCES:
                return [(node.lineno, "user input arrives")], None
        elif isinstance(node, ast.Subscript):
            m = re.fullmatch(r"request\.(\w+)", _dotted(node.value))
            if m and m.group(1) in SOURCES:
                key = node.slice.value if isinstance(node.slice, ast.Constant) else None
                return [(node.lineno, "user input arrives")], key
        for child in ast.iter_child_nodes(node):
            hit = self._taint(child)
            if hit:
                return hit
        return None

    def _assign(self, target, value, node):
        hit = self._taint(value)
        for name in (n.id for n in ast.walk(target) if isinstance(n, ast.Name)):
            if hit:
                steps, param = hit
                extra = [] if steps[-1][0] == node.lineno else [(node.lineno, f"copied into {name}")]
                self.tainted[name] = (steps + extra, param)
            else:
                self.tainted.pop(name, None)

    # -- visitors ------------------------------------------------------------
    def visit_FunctionDef(self, node):
        outer = self.tainted, self.route
        self.tainted = {}
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and _dotted(dec.func).split(".")[-1] in (
                    "route", "get", "post", "put", "patch", "delete") and dec.args \
                    and isinstance(dec.args[0], ast.Constant):
                self.route = str(dec.args[0].value)
                for conv, name in re.findall(r"<(?:(\w+):)?(\w+)>", self.route):
                    if conv not in ("int", "float", "uuid"):
                        self.tainted[name] = ([(node.lineno, "user input arrives in the URL")], name)
        for stmt in node.body:
            self.visit(stmt)
        self.tainted, self.route = outer

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        for target in node.targets:
            name = _dotted(target).lower()
            key = target.slice.value if isinstance(target, ast.Subscript) \
                and isinstance(target.slice, ast.Constant) else ""
            if (re.search(r"(secret_?key|password|api_?key|token)$", name) or key == "SECRET_KEY") \
                    and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str) and len(node.value.value) >= 8:
                self._add("secret", node)
        self.generic_visit(node)
        for target in node.targets:
            self._assign(target, node.value, node)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if self._taint(node.value):
            self._assign(node.target, node.value, node)

    def visit_Call(self, node):
        name = _dotted(node.func)
        last = name.split(".")[-1]
        first = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        def is_true(k):
            return isinstance(kw.get(k), ast.Constant) and kw[k].value is True

        sink = None
        if last in ("execute", "executemany", "executescript"):
            sink = "sql"
        elif name in ("os.system", "os.popen") or (
                name.startswith("subprocess.") and is_true("shell")):
            sink = "command"
        elif name in ("eval", "exec"):
            sink = "code"
        elif last == "render_template_string":
            sink = "template"
        elif name in ("open", "send_file", "flask.send_file"):
            sink = "path"
        elif name in ("redirect", "flask.redirect"):
            sink = "redirect"
        elif last == "Markup":
            sink = "html"
        if sink:
            hit = self._taint(first)
            if hit:
                self._add(sink, node, *hit)

        if last == "render_template" and isinstance(first, ast.Constant):
            for var in self.safe_vars.get(first.value, ()):
                hit = self._taint(kw.get(var))
                if hit:
                    self._add("html", node, *hit)
        if last == "run" and is_true("debug"):
            self._add("debug", node)
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self._add("tls", node)
        if name in ("hashlib.md5", "hashlib.sha1"):
            self._add("hash", node)
        if name in ("pickle.loads", "pickle.load"):
            self._add("pickle", node)
        self.generic_visit(node)


def _safe_vars(html):
    return set(re.findall(r"\{\{\s*(\w+)[^}]*\|\s*safe\b", html))


def review_source(source, filename="pasted.py", safe_vars=None):
    """Review one file. Raises SyntaxError if it is not valid Python."""
    r = _Reviewer(source, filename, safe_vars or {})
    r.visit(ast.parse(source))
    seen, out = set(), []
    for i in r.issues:
        if (i["kind"], i["line"]) not in seen:
            seen.add((i["kind"], i["line"]))
            out.append(i)
    return sorted(out, key=lambda i: i["line"])


def review_folder(folder):
    """Review every .py file directly inside *folder*, using its templates/ too."""
    safe, issues, files = {}, [], 0
    tdir = os.path.join(folder, "templates")
    if os.path.isdir(tdir):
        for name in os.listdir(tdir):
            if name.endswith(".html"):
                with open(os.path.join(tdir, name), encoding="utf-8") as f:
                    safe[name] = _safe_vars(f.read())
    for name in sorted(os.listdir(folder)):
        if name.endswith(".py"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                src = f.read()
            files += 1
            issues += review_source(src, name, safe)
    return {"files": files, "issues": issues}


# Scanner finding type -> the source defect that causes it.
CAUSES = {"SQLi": "sql", "XSS": "html", "LFI": "path"}


def root_cause(finding, issues):
    """The source issue behind a scanner finding: same class, same parameter."""
    kind = CAUSES.get(finding.get("vuln_type") or finding.get("type"))
    param = finding.get("parameter") or finding.get("field")
    if not kind or not param:
        return None
    return next((i for i in issues if i["kind"] == kind and i["param"] == param), None)
