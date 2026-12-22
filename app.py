"""
app.py — VulnProbe Unified Web Interface

Flask backend exposing all scanner modules as API endpoints.
Page and API routes. Access rules live in access.py, defensive tools in defence.py.
"""

import os
import sys
import io
import csv
import threading
import json
import logging
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import urlparse, parse_qs
from flask import (
    Flask, render_template, request, jsonify, session, redirect, url_for,
    flash, abort, g, Response,
)

# ── Ensure this directory is on the import path ──────────────────────────────
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from sqli_scanner import scan_sqli
from xss_scanner import scan as scan_xss
from lfi_scanner import scan_lfi
from idor_scanner import scan as scan_idor
from port_scanner import scan_ports
from file_upload_scanner import scan_file_upload
from dir_enum import scan_dirs
from csrf_scanner import scan_csrf
from auth_scanner import scan_auth
from report_generator import generate_report
import db
import tempfile
import uuid

from access import in_scope, protect, username as _username
from net import host_of, leaves
from triage import judge, triage
from code_review import review_folder, root_cause
from defence import LOCAL_SOURCES, bp as defence_bp

log = logging.getLogger("vulnprobe")


def _secret_key() -> str:
    """Keep one random key on disk so pages left open survive a restart."""
    if os.environ.get("VULNPROBE_SECRET"):
        return os.environ["VULNPROBE_SECRET"]
    path = os.path.join(SCRIPT_DIR, ".secret_key")
    try:        # owner-only, and never overwrites an existing key
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.secret_key = _secret_key()
protect(app)
app.register_blueprint(defence_bp)

db.init_db()


# ── Thread-safe stdout capture ────────────────────────────────────────────────
# sqli_scanner.scan_sqli() reports by printing to stdout; _run_sqli() captures
# and parses that. The old approach (contextlib.redirect_stdout) swaps the
# PROCESS-GLOBAL sys.stdout, which breaks once the Full Scan runs modules
# concurrently: a redirect in the SQLi thread would swallow (and misparse) the
# prints of every other scanner thread. This proxy instead routes each thread's
# writes to a buffer registered for THAT thread, falling back to the real
# stdout — so concurrent scanners never cross-contaminate.
class _ThreadLocalStdout:
    def __init__(self, real):
        self._real = real
        self._buffers = {}
        self._lock = threading.Lock()

    def register(self, buf):
        with self._lock:
            self._buffers[threading.get_ident()] = buf

    def unregister(self):
        with self._lock:
            self._buffers.pop(threading.get_ident(), None)

    def _target(self):
        return self._buffers.get(threading.get_ident(), self._real)

    def write(self, s):
        return self._target().write(s)

    def flush(self):
        try:
            self._target().flush()
        except Exception:
            pass

    def __getattr__(self, name):
        # Delegate everything else (encoding, isatty, fileno, …) to real stdout.
        return getattr(self._real, name)


if not isinstance(sys.stdout, _ThreadLocalStdout):
    sys.stdout = _ThreadLocalStdout(sys.stdout)


# ── Scan response helper ──────────────────────────────────────────────────────

def _finalize(scanner, target, findings):
    """Normalize finding dicts, persist the scan for the current user, and
    return the standard JSON response (including the new scan id)."""
    findings = triage(findings)
    scan_id = db.save_scan(_username(), scanner, target, findings)
    return jsonify({
        "scanner": scanner,
        "target": target,
        "findings": findings,
        "scan_id": scan_id,
    })


# ── Errors and scan scope ────────────────────────────────────────────────────

def _failed(exc):
    """Log the detail for us; never send a stack trace to the browser."""
    log.exception("scan failed")
    return jsonify({"error": f"The scan stopped: {type(exc).__name__}. Details are in the server log."}), 500


@app.before_request
def _scope_gate():
    """No scan request reaches a scanner unless its host is in scope."""
    if request.method != "POST" or not request.path.startswith(("/api/scan/", "/api/jobs")):
        return None
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Send a JSON object."}), 400
    # Check every address field: some routes read "url", the port scan reads "target".
    targets = [str(data[k]) for k in ("url", "target") if data.get(k)]
    if not targets:
        return jsonify({"error": "Enter an address to scan."}), 400
    for target in targets:
        if not in_scope(target, _username()):
            return jsonify({
                "error": f"{host_of(target) or 'That address'} is not on your list of permitted targets.",
                "needs_scope": host_of(target)}), 403
        other = leaves(target, _parse_cookies(str(data.get("cookies") or "")))
        if other:
            return jsonify({"error": _moved(target, other)}), 400
    return None


def _moved(target, other):
    return (f"{host_of(target)} redirects to {other}, which is a different site. "
            f"Scan {other} instead, if you may test it.")


@app.route("/favicon.ico")
def favicon():
    """Serve a small shield SVG as the site favicon (avoids 404s in the console)."""
    svg = (
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'>"
        "<rect width='100' height='100' rx='14' fill='#0e0a08'/><rect x='18' y='18' width='28' height='28' fill='#ffb866'/><rect x='54' y='18' width='28' height='28' fill='#4a3528'/><rect x='18' y='54' width='28' height='28' fill='#4a3528'/><rect x='54' y='54' width='28' height='28' fill='#ff7d1a'/></svg>"
    )
    return app.response_class(svg, mimetype="image/svg+xml")


# ── Routes ───────────────────────────────────────────────────────────────────

@app.template_filter("short")
def short(url):
    """Shorten the random labels lab sites use, so a table row stays on one line."""
    return re.sub(r"[\w-]{26,}(?=\.)", lambda m: f"{m[0][:5]}\u2026{m[0][-4:]}", url or "")


@app.route("/")
def landing():
    """Front page: what the tool does, with a scan one step away."""
    return render_template("landing.html", checks=CHECKS, example=_example())


@lru_cache(maxsize=1)
def _example():
    """The SQL injection trace shown on the landing page, computed from real source."""
    issues = review_folder(LOCAL_SOURCES["target"][1])["issues"]
    return next((i for i in issues if i["kind"] == "sql"), None)


@app.route("/scanner")
def index():
    scans = db.get_scans(_username(), limit=60)
    return render_template("index.html", scope=db.get_scope(_username()), checks=CHECKS,
                           last=scans[0] if scans else None,
                           recent=list(dict.fromkeys(s["target"] for s in scans))[:6],
                           prefill=request.args.get("target", ""))


@app.route("/dashboard")
def dashboard():
    scans = db.get_scans(_username(), limit=200)
    board = _board(scans)
    worst = [{"host": host, "name": name, **cells[key]} for state in ("critical", "high")
             for host, cells in board.items() for key, name, _ in CHECKS
             if cells.get(key, {}).get("state") == state]
    return render_template("dashboard.html", scans=scans[:8], board=board, worst=worst[:7],
                           checks=CHECKS, stats=db.get_stats(_username()))


def _board(scans, rows=6):
    """Latest state of every check for each recently scanned target.

    Walks from newest to oldest; the first scan that covers a cell decides it."""
    board = {}
    for scan in scans:
        host = scan["target"]
        try:
            host = urlparse(host).netloc or host
        except ValueError:
            pass
        if host not in board:
            if len(board) == rows:
                continue
            board[host] = {}
        covered = _covered(scan)
        for key in covered:
            if key in board[host]:
                continue
            worst = None
            for f in db.active_findings(scan["findings"]):
                if (f.get("check") or TYPE_TO_CHECK.get(f.get("vuln_type") or f.get("type"))) == key:
                    sev = str(f.get("severity", "Info")).title()
                    if worst is None or db.SEVERITY_ORDER.index(sev) < db.SEVERITY_ORDER.index(worst):
                        worst = sev
            board[host][key] = {"state": (worst or "clear").lower(), "scan": scan["id"]}
    return board


def _covered(scan):
    if scan["scanner"] == "Full Scan":
        return [k for k, _, _ in CHECKS]
    labels = [p.strip() for p in scan["scanner"].split(",")]
    return [k for k, _, _ in CHECKS if SCANNER_LABELS[k] in labels]


@app.route("/reports")
def reports():
    """List every scan owned by the current user."""
    username = _username()
    return render_template(
        "reports.html",
        scans=db.get_scans(username, limit=200),
    )


@app.route("/reports/<int:scan_id>")
def report_detail(scan_id):
    """Full detail page for one scan: every finding with remediation steps."""
    from report_generator import get_vuln_meta

    scan = db.get_scan(scan_id)
    if not scan or scan["username"] != _username():
        abort(404)

    for f in scan["findings"]:
        vt = f.get("vuln_type") or f.get("type") or ""
        meta = get_vuln_meta(vt)
        f["remediation"] = meta.get("fix", "")
        f["explanation"] = meta.get("explanation", "")
        if "confidence" not in f:
            f["confidence"], f["confidence_reason"] = judge(f)

    source = request.args.get("source")
    if source in LOCAL_SOURCES:
        issues = review_folder(LOCAL_SOURCES[source][1])["issues"]
        for f in scan["findings"]:
            f["cause"] = root_cause(f, issues)
            if f["cause"]:                  # two independent methods agree
                f["confidence"] = "strong"
                f["confidence_reason"] = "The scan and the source code agree."
    # Worst first, but each finding keeps its stored index: notes and flags use it.
    rank = {sev: i for i, sev in enumerate(db.SEVERITY_ORDER)}
    ordered = sorted(enumerate(scan["findings"]),
                     key=lambda p: rank.get(str(p[1].get("severity", "Info")).title(), len(rank)))
    return render_template("report_detail.html", scan=scan, ordered=ordered, source=source,
                           sources=LOCAL_SOURCES)


@app.route("/react-dashboard")
@app.route("/login")
@app.route("/register")
def old_address():
    return redirect(url_for("dashboard"))       # kept so bookmarks work


@app.route("/help")
def help_page():
    return render_template("help.html", checks=CHECKS)


@app.route("/api/stats")
def api_stats():
    """Dashboard stats + recent scan history as JSON (for the React dashboard)."""
    username = _username()
    return jsonify({
        "username": username,
        "stats": db.get_stats(username),
        "scans": db.get_scans(username, limit=25),
    })


@app.route("/api/scan/sqli", methods=["POST"])
def api_sqli():
    """Run SQLi scan.  Body: {url, param, method?, cookies?}"""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    param = data.get("param", "").strip()
    method = data.get("method", "GET").strip().upper()
    cookies_str = data.get("cookies", "").strip()

    if not url or not param:
        return jsonify({"error": "url and param are required"}), 400

    cookies = _parse_cookies(cookies_str)

    try:
        # scan_sqli returns bool; we'll capture findings by wrapping
        findings = _run_sqli(url, param, method, cookies)
        return _finalize("SQLi", url, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/xss", methods=["POST"])
def api_xss():
    """Run XSS scan.  Body: {url, cookies?}"""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()

    if not url:
        return jsonify({"error": "url is required"}), 400

    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_xss(url, cookies=cookies)
        return _finalize("XSS", url, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/lfi", methods=["POST"])
def api_lfi():
    """Run LFI scan.  Body: {url, params (comma-sep), cookies?}"""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    params_str = data.get("params", "").strip()
    cookies_str = data.get("cookies", "").strip()

    if not url or not params_str:
        return jsonify({"error": "url and params are required"}), 400

    params = {p.strip(): "test" for p in params_str.split(",") if p.strip()}
    cookies = _parse_cookies(cookies_str) or None

    try:
        findings = scan_lfi(url, params, cookies=cookies)
        return _finalize("LFI", url, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/idor", methods=["POST"])
def api_idor():
    """Run IDOR scan.  Body: {url, cookies?}"""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()

    if not url:
        return jsonify({"error": "url is required"}), 400

    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_idor(url, cookies=cookies)
        return _finalize("IDOR", url, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/ports", methods=["POST"])
def api_ports():
    """Run port scan.  Body: {target, start_port?, end_port?}"""
    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip()
    start_port = int(data.get("start_port", 1))
    end_port = int(data.get("end_port", 1024))

    if not target:
        return jsonify({"error": "target is required"}), 400
    if end_port - start_port > 5000:
        return jsonify({"error": "Port range too large (max 5000)"}), 400

    try:
        findings = scan_ports(target, start_port, end_port)
        return _finalize("Port Scanner", target, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/file_upload", methods=["POST"])
def api_file_upload():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400
    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_file_upload(url, cookies=cookies)
        return _finalize("File Upload", url, findings)
    except Exception as e:
        return _failed(e)

@app.route("/api/scan/dir_enum", methods=["POST"])
def api_dir_enum():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400
    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_dirs(url, cookies=cookies)
        return _finalize("Directory Enumeration", url, findings)
    except Exception as e:
        return _failed(e)

@app.route("/api/scan/csrf", methods=["POST"])
def api_csrf():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400
    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_csrf(url, cookies=cookies)
        return _finalize("CSRF", url, findings)
    except Exception as e:
        return _failed(e)

@app.route("/api/scan/auth", methods=["POST"])
def api_auth():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400
    cookies = _parse_cookies(cookies_str) or None
    try:
        findings = scan_auth(url, cookies=cookies)
        return _finalize("Auth", url, findings)
    except Exception as e:
        return _failed(e)


@app.route("/api/scan/full", methods=["POST"])
def api_full_scan():
    """Full Scan: fire every module at one URL, aggregate findings, build one
    PDF, and persist a single scan record. Body: {url, cookies?, param?}"""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    cookies_str = data.get("cookies", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    cookies = _parse_cookies(cookies_str) or None
    parsed = urlparse(url)
    host = parsed.hostname or url
    query_params = {k: (v[0] if v else "test") for k, v in parse_qs(parsed.query).items()}

    # Parameters to fuzz for SQLi/LFI: those in the URL, else an explicit one,
    # else common defaults.
    explicit_param = data.get("param", "").strip()
    fuzz_params = list(query_params)
    if not fuzz_params and explicit_param:
        fuzz_params = [explicit_param]
    if not fuzz_params:
        fuzz_params = ["id", "page", "file"]

    by_scanner = {}
    errors = {}

    def _run(name, fn):
        try:
            result = fn() or []
            result = triage(result)
            if result:
                by_scanner[name] = result
        except Exception as e:
            errors[name] = str(e)

    # SQLi — run each candidate parameter through the bool-wrapping helper.
    def _sqli():
        out = []
        for p in fuzz_params:
            out.extend(_run_sqli(url, p, "GET", cookies or {}))
        return out

    # LFI — inject into all candidate parameters at once.
    _lfi_params = {p: "test" for p in fuzz_params}

    # Every module is network-bound, so run them concurrently rather than back
    # to back. Total wall-clock time collapses from the SUM of all modules to
    # roughly the SINGLE slowest one. Each _run writes to its own by_scanner /
    # errors key, so there is no shared-state contention.
    jobs = [
        ("SQLi", _sqli),
        ("XSS", lambda: scan_xss(url, cookies=cookies)),
        ("LFI", lambda: scan_lfi(url, _lfi_params, cookies=cookies)),
        ("IDOR", lambda: scan_idor(url, cookies=cookies)),
        ("Port Scanner", lambda: scan_ports(host, 1, 1024)),
        ("File Upload", lambda: scan_file_upload(url, cookies=cookies)),
        ("Directory Enumeration", lambda: scan_dirs(url, cookies=cookies)),
        ("CSRF", lambda: scan_csrf(url, cookies=cookies)),
        ("Auth", lambda: scan_auth(url, cookies=cookies)),
    ]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        for name, fn in jobs:
            pool.submit(_run, name, fn)
        # pool exit (__exit__) blocks until all modules finish

    all_findings = [f for findings in by_scanner.values() for f in findings]

    pdf_path = None
    if all_findings:
        try:
            filename = f"vulnprobe_full_{uuid.uuid4().hex[:8]}.pdf"
            pdf_path = os.path.join(tempfile.gettempdir(), filename)
            generate_report(url, all_findings, pdf_path)
        except Exception as e:
            errors["report"] = str(e)
            pdf_path = None

    scan_id = db.save_scan(
        _username(), "Full Scan", url, all_findings, pdf_path
    )

    return jsonify({
        "scanner": "Full Scan",
        "target": url,
        "findings": all_findings,
        "by_scanner": {k: len(v) for k, v in by_scanner.items()},
        "errors": errors,
        "scan_id": scan_id,
        "report_url": url_for("download_scan_report", scan_id=scan_id) if pdf_path else None,
    })


@app.route("/api/report/<int:scan_id>", methods=["GET"])
def download_scan_report(scan_id):
    """Download (or regenerate) the PDF for a stored scan owned by the user."""
    scan = db.get_scan(scan_id)
    if not scan or scan["username"] != _username():
        return jsonify({"error": "Scan not found"}), 404
    if not scan["findings"]:
        return jsonify({"error": "No findings to report"}), 400

    from flask import send_file
    # Always rebuild: notes and false alarms may have changed since last time. Built in
    # memory, because two downloads at once would overwrite each other's file.
    pdf = io.BytesIO()
    generate_report(scan["target"], scan["findings"], pdf)
    pdf.seek(0)

    return send_file(
        pdf,
        as_attachment=True,
        download_name=f"vulnprobe_report_{scan_id}.pdf",
        mimetype="application/pdf",
    )


@app.route("/api/report/<int:scan_id>", methods=["DELETE"])
def delete_scan_report(scan_id):
    """Delete a stored scan (and its cached PDF) owned by the current user."""
    scan = db.get_scan(scan_id)
    if not scan or scan["username"] != _username():
        return jsonify({"error": "Scan not found"}), 404

    pdf_path = scan.get("pdf_path")
    if pdf_path and os.path.exists(pdf_path):
        try:
            os.remove(pdf_path)
        except OSError:
            pass

    db.delete_scan(scan_id)
    return jsonify({"status": "deleted", "scan_id": scan_id})


@app.route("/api/report", methods=["POST"])
def api_report():
    """Generate PDF report from findings. Body: {target_url, findings}"""
    data = request.get_json(silent=True) or {}
    target_url = data.get("target_url", "Unknown Target")
    findings = data.get("findings", [])

    if not findings:
        return jsonify({"error": "No findings to report"}), 400

    try:
        filename = f"vulnprobe_report_{uuid.uuid4().hex[:8]}.pdf"
        output_path = os.path.join(tempfile.gettempdir(), filename)
        generate_report(target_url, findings, output_path)
        from flask import send_file
        return send_file(output_path, as_attachment=True, download_name=filename, mimetype="application/pdf")
    except Exception as e:
        return _failed(e)


# ── Scanner registry (shared by the scheduler) ───────────────────────────────

SCANNER_LABELS = {
    "full": "Full Scan",
    "sqli": "SQLi",
    "xss": "XSS",
    "lfi": "LFI",
    "idor": "IDOR",
    "ports": "Port Scanner",
    "file_upload": "File Upload",
    "dir_enum": "Directory Enumeration",
    "csrf": "CSRF",
    "auth": "Auth",
}


# key, short name, what it asks. Order = order on screen.
CHECKS = [
    ("sqli", "SQL injection", "Can input change a database query?"),
    ("xss", "Script injection", "Does the page echo markup back unescaped?"),
    ("lfi", "File access", "Can a parameter reach files on the server?"),
    ("idor", "Object access", "Does changing an ID show someone else's record?"),
    ("csrf", "Forms and headers", "Are forms and responses missing protections?"),
    ("auth", "Default logins", "Does a well-known password still work?"),
    ("file_upload", "File upload", "Are unsafe file types accepted?"),
    ("dir_enum", "Exposed paths", "Are admin, backup or config paths reachable?"),
    ("ports", "Open ports", "Which services answer on ports 1 to 1024?"),
]
TYPE_TO_CHECK = {
    "SQLi": "sqli", "XSS": "xss", "LFI": "lfi", "IDOR": "idor", "CSRF": "csrf",
    "Missing Header": "csrf", "Default Credentials": "auth", "Weak Session Token": "auth",
    "Auth Scan Info": "auth", "File Upload": "file_upload",
    "Directory Enumeration": "dir_enum", "Open Port": "ports",
}


def _normalize_findings(result):
    return triage(result)


def run_named_scan(scanner_key, target, params=None):
    """Run one scanner (or every scanner for 'full') by key.

    Returns (display_label, findings).  Used by both the scheduler and any
    code path that needs to invoke a scanner outside an HTTP handler.
    """
    params = params or {}
    cookies = params.get("cookies") or None
    if isinstance(cookies, str):
        cookies = _parse_cookies(cookies) or None

    parsed = urlparse(target)
    host = parsed.hostname or target
    query_params = {k: (v[0] if v else "test") for k, v in parse_qs(parsed.query).items()}
    explicit = (params.get("param") or "").strip()
    fuzz = list(query_params) or ([explicit] if explicit else ["id", "page", "file"])

    runners = {
        "sqli": lambda: [x for p in fuzz for x in _run_sqli(target, p, params.get("method") or "GET", cookies or {})],
        "xss": lambda: scan_xss(target, cookies=cookies),
        "lfi": lambda: scan_lfi(target, {p: "test" for p in fuzz}, cookies=cookies),
        "idor": lambda: scan_idor(target, cookies=cookies),
        "ports": lambda: scan_ports(host, 1, 1024),
        "file_upload": lambda: scan_file_upload(target, cookies=cookies),
        "dir_enum": lambda: scan_dirs(target, cookies=cookies),
        "csrf": lambda: scan_csrf(target, cookies=cookies),
        "auth": lambda: scan_auth(target, cookies=cookies),
    }

    if scanner_key == "full":
        def _safe(fn):
            try:
                return _normalize_findings(fn())
            except Exception:
                return []
        # Run every module concurrently (all are network-bound).
        with ThreadPoolExecutor(max_workers=len(runners)) as pool:
            results = list(pool.map(_safe, runners.values()))
        findings = [f for r in results for f in r]
        return SCANNER_LABELS["full"], findings

    fn = runners.get(scanner_key)
    if not fn:
        raise ValueError(f"Unknown scanner: {scanner_key}")
    return SCANNER_LABELS.get(scanner_key, scanner_key), _normalize_findings(fn())


# ── Live scan jobs ────────────────────────────────────────────────────────────
# The Scan page starts a job, then asks for its progress twice a second.

_jobs = {}
_jobs_lock = threading.Lock()


def _run_job(job_id, user, target, keys, params):
    job = _jobs[job_id]

    def one(key):
        job["checks"][key] = {"state": "running"}
        try:
            _, found = run_named_scan(key, target, params)
            sevs = [str(f.get("severity", "Info")).title() for f in found]
            worst = min(sevs, key=db.SEVERITY_ORDER.index).lower() if sevs else "clear"
            job["checks"][key] = {"state": worst, "count": len(found)}
            return found
        except Exception as e:
            log.exception("check %s failed", key)
            job["checks"][key] = {"state": "failed", "why": type(e).__name__}
            return []

    try:
        with ThreadPoolExecutor(max_workers=len(keys)) as pool:
            findings = [f for r in pool.map(one, keys) for f in r]
        name = "Full Scan" if len(keys) == len(CHECKS) else ", ".join(SCANNER_LABELS[k] for k in keys)
        job["scan_id"] = db.save_scan(user, name, target, findings)
        job["findings"] = len(findings)
    except Exception:
        log.exception("job failed")
        job["error"] = "The scan could not be saved. Details are in the server log."
    job["done"] = True


@app.route("/api/jobs", methods=["POST"])
def api_job_start():
    """Start a scan in the background. Body: {url, checks:[...], cookies?, param?, method?}"""
    data = request.get_json(silent=True) or {}
    target = str(data.get("url", "")).strip()
    keys = [k for k, _, _ in CHECKS if k in (data.get("checks") or [])]
    if not host_of(target) or not target.startswith(("http://", "https://")):
        return jsonify({"error": "Enter a full address, starting with http:// or https://"}), 400
    if not keys:
        return jsonify({"error": "Switch on at least one check."}), 400
    params = {"cookies": str(data.get("cookies", "")), "param": str(data.get("param", "")),
              "method": "POST" if str(data.get("method", "")).upper() == "POST" else "GET"}
    job_id = uuid.uuid4().hex
    with _jobs_lock:
        for old in [k for k, j in _jobs.items() if j["done"]][:-20]:
            _jobs.pop(old, None)
        _jobs[job_id] = {"user": _username(), "done": False,
                         "checks": {k: {"state": "waiting"} for k in keys}}
    threading.Thread(target=_run_job, args=(job_id, _username(), target, keys, params),
                     daemon=True).start()
    return jsonify({"job": job_id}), 202


@app.route("/api/jobs/<job_id>")
def api_job_status(job_id):
    job = _jobs.get(job_id)
    if not job or job["user"] != _username():
        return jsonify({"error": "That scan is no longer running."}), 404
    return jsonify({k: v for k, v in job.items() if k != "user"})


# ── Scheduler engine ──────────────────────────────────────────────────────────

SCHED_FMT = "%Y-%m-%dT%H:%M:%S"
_scheduler = None


def _sched_now() -> str:
    return datetime.now(timezone.utc).strftime(SCHED_FMT)


def _parse_first_run(raw: str) -> str:
    """Parse a datetime-local value (local wall-clock) into a naive UTC string."""
    if raw:
        for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"):
            try:
                local_dt = datetime.strptime(raw, fmt)
                return local_dt.astimezone(timezone.utc).strftime(SCHED_FMT)
            except ValueError:
                continue
    return _sched_now()


def _advance(next_run_str, frequency):
    """Compute the following run time + resulting status for a frequency."""
    try:
        base = datetime.strptime(next_run_str, SCHED_FMT)
    except (ValueError, TypeError):
        base = datetime.now(timezone.utc).replace(tzinfo=None)
    if frequency == "daily":
        return (base + timedelta(days=1)).strftime(SCHED_FMT), "active"
    if frequency == "weekly":
        return (base + timedelta(weeks=1)).strftime(SCHED_FMT), "active"
    return next_run_str, "done"  # 'once'


def run_due_scheduled_scans():
    """Background tick: execute every active schedule whose time has come."""
    now = _sched_now()
    for sched in db.get_due_scheduled_scans(now):
        try:
            if not in_scope(sched["target"], sched["username"]):
                raise PermissionError("target is no longer on the permitted list")
            other = leaves(sched["target"], _parse_cookies((sched["params"] or {}).get("cookies") or ""))
            if other:
                raise PermissionError(_moved(sched["target"], other))
            label, findings = run_named_scan(sched["scanner"], sched["target"], sched["params"])
            pdf_path = None
            if findings:
                try:
                    filename = f"vulnprobe_sched_{sched['id']}_{uuid.uuid4().hex[:6]}.pdf"
                    pdf_path = os.path.join(tempfile.gettempdir(), filename)
                    generate_report(sched["target"], findings, pdf_path)
                except Exception:
                    pdf_path = None
            scan_id = db.save_scan(sched["username"], label, sched["target"], findings, pdf_path)
            n = len([f for f in findings if not f.get("false_positive")])
            db.create_notification(
                sched["username"],
                f"Scheduled {label} scan of {sched['target']} finished — {n} finding(s).",
                f"/reports/{scan_id}",
            )
        except Exception as e:
            db.create_notification(
                sched["username"],
                f"Scheduled {sched['scanner']} scan of {sched['target']} failed: {e}",
                None,
            )

        nxt, status = _advance(sched["next_run"], sched["frequency"])
        # Skip any missed windows so a recurring scan doesn't fire repeatedly.
        if status == "active":
            guard = 0
            while nxt <= _sched_now() and guard < 1000:
                nxt, status = _advance(nxt, sched["frequency"])
                guard += 1
        db.mark_scheduled_run(sched["id"], _sched_now(), nxt, status)


def start_scheduler():
    """Start the once-a-minute background scheduler (idempotent)."""
    global _scheduler
    if _scheduler is not None:
        return
    from apscheduler.schedulers.background import BackgroundScheduler

    _scheduler = BackgroundScheduler(daemon=True, timezone="UTC")
    _scheduler.add_job(
        run_due_scheduled_scans, "interval", minutes=1,
        id="due_scans", max_instances=1, coalesce=True,
    )
    _scheduler.start()


# ── Scheduler routes ──────────────────────────────────────────────────────────

def _week(scheduled):
    """The next seven days in local time, each with the scans that will run then."""
    today = datetime.now().date()
    days = [{"date": today + timedelta(days=i), "runs": []} for i in range(7)]
    for s in scheduled:
        if s["status"] != "active":
            continue
        first = datetime.strptime(s["next_run"], SCHED_FMT).replace(tzinfo=timezone.utc).astimezone()
        every = {"daily": 1, "weekly": 7}.get(s["frequency"], 9999)     # "once" never comes round again
        for day in days:
            ahead = (day["date"] - first.date()).days
            if ahead >= 0 and ahead % every == 0:
                day["runs"].append({"time": first.strftime("%H:%M"), "target": s["target"],
                                    "check": SCANNER_LABELS.get(s["scanner"], s["scanner"])})
    for day in days:
        day["runs"].sort(key=lambda r: r["time"])
    return days


@app.route("/scheduler")
def scheduler_page():
    scheduled = db.get_scheduled_scans(_username())
    return render_template(
        "scheduler.html",
        week=_week(scheduled),
        scheduled=scheduled,
        scanner_labels=SCANNER_LABELS,
    )


@app.route("/scheduler/create", methods=["POST"])
def scheduler_create():
    target = request.form.get("target", "").strip()
    scanner = request.form.get("scanner", "full").strip()
    frequency = request.form.get("frequency", "once").strip()
    first_run = request.form.get("first_run", "").strip()
    cookies = request.form.get("cookies", "").strip()
    param = request.form.get("param", "").strip()

    if not target or scanner not in SCANNER_LABELS or frequency not in ("once", "daily", "weekly"):
        flash("Invalid schedule — check target, scanner, and frequency.")
        return redirect(url_for("scheduler_page"))

    if not in_scope(target, _username()):
        flash(f"{host_of(target) or 'That address'} is not on your list of permitted targets. Add it on the Scan page first.")
        return redirect(url_for("scheduler_page"))

    db.create_scheduled_scan(
        _username(), target, scanner, frequency,
        _parse_first_run(first_run), {"cookies": cookies, "param": param},
    )
    return redirect(url_for("scheduler_page"))


@app.route("/scheduler/<int:sched_id>/<action>", methods=["POST"])
def scheduler_action(sched_id, action):
    sched = db.get_scheduled_scan(sched_id)
    if not sched or sched["username"] != _username():
        abort(404)

    if action == "pause":
        db.set_scheduled_status(sched_id, "paused")
    elif action == "resume":
        nxt = sched["next_run"]
        if not nxt or nxt <= _sched_now():
            nxt = _sched_now()
        db.mark_scheduled_run(sched_id, sched["last_run"], nxt, "active")
    elif action == "delete":
        db.delete_scheduled_scan(sched_id)
    else:
        abort(400)
    return redirect(url_for("scheduler_page"))


# ── Trend / export / settings / notifications ─────────────────────────────────

@app.route("/api/trend")
def api_trend():
    """Last 30 days of scan activity for the current user, grouped by date."""
    username = _username()
    scans = db.get_scans(username, limit=5000)

    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=i) for i in range(29, -1, -1)]
    buckets = {
        d.isoformat(): {
            "date": d.isoformat(), "total": 0,
            "Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0,
        }
        for d in days
    }
    for s in scans:
        key = (s["created_at"] or "")[:10]
        b = buckets.get(key)
        if not b:
            continue
        b["total"] += s["findings_count"]
        for sev, n in (s["severity_summary"] or {}).items():
            if sev in b:
                b[sev] += n
    return jsonify({"days": [buckets[d.isoformat()] for d in days]})


@app.route("/api/export/csv")
def api_export_csv():
    """All of the current user's scans as a downloadable CSV."""
    username = _username()
    scans = db.get_scans(username, limit=100000)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "scan id", "scanner", "target", "findings count",
        "critical", "high", "medium", "low", "info", "timestamp",
    ])
    for s in scans:
        ss = s["severity_summary"] or {}
        writer.writerow([
            s["id"], s["scanner"], s["target"], s["findings_count"],
            ss.get("Critical", 0), ss.get("High", 0), ss.get("Medium", 0),
            ss.get("Low", 0), ss.get("Info", 0), s["created_at"],
        ])

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnprobe_scans.csv"},
    )


@app.route("/settings")
def settings_page():
    username = _username()
    key_row = db.get_api_key_for_user(username)
    return render_template(
        "settings.html",
        scope=db.get_scope(username),
        new_key=_key_to_show.pop(session.pop("key_ticket", None), None),
        has_key=bool(key_row),
        key_created=(key_row["created_at"] if key_row else None),
        key_last_used=(key_row["last_used"] if key_row else None),
    )


# A session cookie is signed, not encrypted, so the key itself must never go in it.
# The cookie carries a one-time ticket; the key waits here, in memory, for the next page.
_key_to_show = {}


@app.route("/settings/key/generate", methods=["POST"])
def settings_generate_key():
    key, ticket = "vp_" + secrets.token_urlsafe(32), secrets.token_urlsafe(16)
    db.create_api_key(_username(), key)         # only a hash is stored
    _key_to_show.clear()
    _key_to_show[ticket] = key
    session["key_ticket"] = ticket
    return redirect(url_for("settings_page") + "#keys")


@app.route("/settings/key/revoke", methods=["POST"])
def settings_revoke_key():
    db.revoke_api_key(_username())
    return redirect(url_for("settings_page") + "#keys")


@app.route("/api/notifications")
def api_notifications():
    username = _username()
    unread = db.get_unread_notifications(username)
    return jsonify({
        "unread_count": len(unread),
        "notifications": db.get_recent_notifications(username, limit=15),
    })


@app.route("/api/notifications/<int:notif_id>/read", methods=["POST"])
def api_notification_read(notif_id):
    db.mark_notification_read(notif_id, _username())
    return jsonify({"status": "ok"})


@app.route("/api/notifications/read-all", methods=["POST"])
def api_notifications_read_all():
    db.mark_all_notifications_read(_username())
    return jsonify({"status": "ok"})


# ── Per-finding actions (false positive + analyst note) ───────────────────────

def _load_owned_scan(scan_id):
    """Return a scan dict the current user may modify, or (None, error response)."""
    scan = db.get_scan(scan_id)
    if not scan or scan["username"] != _username():
        return None, (jsonify({"error": "Scan not found"}), 404)
    return scan, None


@app.route("/api/report/<int:scan_id>/finding/<int:finding_index>/false-positive", methods=["PATCH"])
def api_toggle_false_positive(scan_id, finding_index):
    scan, err = _load_owned_scan(scan_id)
    if err:
        return err
    findings = scan["findings"]
    if not (0 <= finding_index < len(findings)):
        return jsonify({"error": "Invalid finding index"}), 400

    new_state = not bool(findings[finding_index].get("false_positive"))
    findings[finding_index]["false_positive"] = new_state
    db.update_scan_findings(scan_id, findings)
    return jsonify({
        "status": "ok",
        "false_positive": new_state,
        "severity_summary": db.severity_summary(findings),
        "findings_count": len(db.active_findings(findings)),
    })


@app.route("/api/report/<int:scan_id>/finding/<int:finding_index>/note", methods=["PATCH"])
def api_save_note(scan_id, finding_index):
    data = request.get_json(silent=True) or {}
    note = str(data.get("note", "")).strip()
    scan, err = _load_owned_scan(scan_id)
    if err:
        return err
    findings = scan["findings"]
    if not (0 <= finding_index < len(findings)):
        return jsonify({"error": "Invalid finding index"}), 400

    findings[finding_index]["note"] = note
    db.update_scan_findings(scan_id, findings)
    return jsonify({"status": "ok", "note": note})


# ── Helpers ──────────────────────────────────────────────────────────────────

def _parse_cookies(raw: str) -> dict:
    """Parse 'key=value; key2=value2' into a dict."""
    if not raw:
        return {}
    cookies = {}
    for pair in raw.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def _run_sqli(url, param, method, cookies):
    """Wrapper around sqli_scanner.scan_sqli to capture structured output.

    scan_sqli() returns a bool and prints to stdout.  We wrap it to
    produce list-of-dict findings compatible with the other modules.
    """
    buf = io.StringIO()
    # Per-thread capture (see _ThreadLocalStdout): safe to run concurrently with
    # the other scanner modules during a Full Scan.
    if isinstance(sys.stdout, _ThreadLocalStdout):
        sys.stdout.register(buf)
        try:
            vulnerable = scan_sqli(url, param, method=method, cookies=cookies)
        finally:
            sys.stdout.unregister()
    else:
        from contextlib import redirect_stdout
        with redirect_stdout(buf):
            vulnerable = scan_sqli(url, param, method=method, cookies=cookies)

    output = buf.getvalue()
    findings = []

    if vulnerable:
        # Parse the printed output for detected vulnerabilities
        for line in output.splitlines():
            if line.startswith("[!]"):
                vuln_type = "SQLi"
                subtype = "Unknown"
                if "ERROR-BASED" in line:
                    subtype = "Error-based"
                elif "UNION/OR-BASED" in line:
                    subtype = "Union/OR-based"
                elif "BOOLEAN-BASED" in line:
                    subtype = "Boolean-based"

                findings.append({
                    "vuln_type": vuln_type,
                    "subtype": subtype,
                    "severity": "Critical" if subtype == "Error-based" else "High",
                    "evidence": line.strip(),
                    "parameter": param,
                })

    if not findings and vulnerable:
        findings.append({
            "vuln_type": "SQLi",
            "subtype": "Detected",
            "severity": "High",
            "evidence": output[:300],
            "parameter": param,
        })

    return findings


# ── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # use_reloader=False so the BackgroundScheduler runs in a single process
    # (the reloader would otherwise spawn a duplicate scheduler).
    start_scheduler()
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host="127.0.0.1", port=port, use_reloader=False)
