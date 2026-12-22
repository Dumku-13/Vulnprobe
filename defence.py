"""
defence.py - routes for the defensive tools and the viva trainer.
The thinking lives in one file per tool; this one only passes data along.
"""

import ast
import json
import os
import re

from flask import Blueprint, jsonify, render_template, request

import requests

import beacon
import code_review
import db
import file_check
import log_watch
import mail_guard
from access import username
from net import host_of

HERE = os.path.dirname(os.path.abspath(__file__))
bp = Blueprint("defence", __name__)

# Folders the Code page may read. Fixed list: the browser sends a key, never a path.
LOCAL_SOURCES = {
    "target": ("Target App 01", os.path.join(HERE, "targets", "target_app_01")),
    "self": ("VulnProbe itself", HERE),
}
MIN_LABELS = 20


def _load(*path):
    with open(os.path.join(HERE, *path), encoding="utf-8") as f:
        return json.load(f)


# ── Pages ────────────────────────────────────────────────────────────────────

@bp.route("/mail")
def mail_page():
    return render_template("mail.html", model=_model_info())


@bp.route("/signals")
def signals_page():
    return render_template("signals.html", measured=_load("experiments", "beacon_eval.json"))


@bp.route("/code")
def code_page():
    return render_template("code.html", sources=LOCAL_SOURCES)


@bp.route("/viva")
def viva_page():
    return render_template("viva.html")


# ── Mail ─────────────────────────────────────────────────────────────────────

def _model_info():
    samples = db.get_mail_samples(username())
    bad = sum(label for _, label in samples)
    ready = len(samples) >= MIN_LABELS and 5 <= bad <= len(samples) - 5
    return {"labels": len(samples), "phish": bad, "real": len(samples) - bad,
            "needed": MIN_LABELS, "trained": ready,
            "scores": mail_guard.evaluate(samples) if ready else None}


def _weights():
    if not _model_info()["trained"]:
        return None
    return mail_guard.train(db.get_mail_samples(username()))


@bp.route("/api/mail/analyze", methods=["POST"])
def api_mail():
    """Body: {raw} (a full message) or {from, subject, text, html, links, attachments}."""
    data = request.get_json(silent=True) or {}
    if data.get("raw"):
        mail = str(data["raw"])
    elif data.get("from") or data.get("from_address"):
        mail = {k: str(data.get(k, "")) for k in ("from", "reply_to", "subject", "text", "html", "auth")}
        if data.get("from_address"):            # sent apart, so a name can't pose as an address
            mail["from_name"], mail["from_address"] = str(data.get("from_name", "")), str(data["from_address"])
            mail["from"] = f"{mail['from_name']} <{mail['from_address']}>"
        mail["links"] = [{"href": str(x.get("href", "")), "text": str(x.get("text", ""))}
                         for x in (data.get("links") or [])[:300] if isinstance(x, dict)]
        mail["attachments"] = [str(x) for x in (data.get("attachments") or [])[:50]]
    else:
        return jsonify({"error": "Paste a message first."}), 400
    return jsonify(mail_guard.analyze(mail, _weights()))


@bp.route("/api/mail/label", methods=["POST"])
def api_mail_label():
    """Save the analyst's verdict. Only signal names are kept, not the message body."""
    data = request.get_json(silent=True) or {}
    ids = [i for i in (data.get("signals") or []) if i in mail_guard.FEATURES]
    if data.get("label") not in (0, 1):
        return jsonify({"error": "label must be 0 (real) or 1 (phishing)"}), 400
    db.add_mail_sample(username(), str(data.get("from", "")), str(data.get("subject", "")),
                       ids, data["label"])
    return jsonify(_model_info())


# ── Signals ──────────────────────────────────────────────────────────────────

@bp.route("/api/beacon", methods=["POST"])
def api_beacon():
    text = str((request.get_json(silent=True) or {}).get("log", ""))
    if not text.strip():
        return jsonify({"error": "Paste a connection log first."}), 400
    result = beacon.analyse_log(text)
    if not result["events"]:
        return jsonify({"error": "No line could be read. Each needs: time, source, destination."}), 400
    return jsonify(result)


@bp.route("/api/beacon/demo")
def api_beacon_demo():
    return jsonify({"log": beacon.demo_log()})


# ── Logs, files, links, passwords ────────────────────────────────────────────

@bp.route("/logs")
def logs_page():
    return render_template("logs.html")


@bp.route("/files")
def files_page():
    return render_template("files.html")


@bp.route("/links")
def links_page():
    return render_template("links.html", tries=[{"url": u, **mail_guard.inspect_link(u)} for u in (
        "http://paypal.com.secure-login.example/verify", "https://google.com@203.0.113.9/signin",
        "https://www.netflix-billing.com/update", "https://github.com/login")])


@bp.route("/passwords")
def passwords_page():
    return render_template("passwords.html")


@bp.route("/api/logs", methods=["POST"])
def api_logs():
    text = str((request.get_json(silent=True) or {}).get("log", ""))
    if not text.strip():
        return jsonify({"error": "Paste an access log first."}), 400
    result = log_watch.analyse(text)
    if not result["requests"]:
        return jsonify({"error": "No line looked like an access log. See the format under the box."}), 400
    return jsonify(result)


@bp.route("/api/logs/demo")
def api_logs_demo():
    return jsonify({"log": log_watch.demo_log()})


@bp.route("/api/file", methods=["POST"])
def api_file():
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        return jsonify({"error": "Choose a file that isn't empty."}), 400
    return jsonify(file_check.inspect(f.filename or "file", data))      # checked in memory, never saved


@bp.route("/api/link", methods=["POST"])
def api_link():
    try:
        return jsonify(mail_guard.inspect_link(str((request.get_json(silent=True) or {}).get("url", ""))))
    except ValueError:
        return jsonify({"error": "That doesn't look like a web address."}), 400


@bp.route("/api/breached/<prefix>")
def api_breached(prefix):
    """k-anonymity: the browser hashes the password and sends five characters of
    the hash. Hundreds of passwords share them, and the browser does the matching."""
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        return jsonify({"error": "Expected five hex characters."}), 400
    try:
        r = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=8,
                         headers={"Add-Padding": "true"}, allow_redirects=False)
        r.raise_for_status()
    except requests.RequestException:
        return jsonify({"error": "The breach list can't be reached. Check your internet connection."}), 502
    rows = (line.strip().split(":") for line in r.text.splitlines() if ":" in line)
    return jsonify({"matches": {suffix: int(n) for suffix, n in rows if n != "0"}})


# ── Code ─────────────────────────────────────────────────────────────────────

@bp.route("/api/code", methods=["POST"])
def api_code():
    """Body: {source} (pasted Python) or {folder: "target" | "self"}."""
    data = request.get_json(silent=True) or {}
    if data.get("folder") in LOCAL_SOURCES:
        return jsonify(code_review.review_folder(LOCAL_SOURCES[data["folder"]][1]))
    src = str(data.get("source", ""))
    if not src.strip():
        return jsonify({"error": "Paste some Python first."}), 400
    try:
        return jsonify({"files": 1, "issues": code_review.review_source(src)})
    except SyntaxError as e:
        return jsonify({"error": f"Line {e.lineno} is not valid Python: {e.msg}."}), 400
    except (ValueError, RecursionError):
        return jsonify({"error": "This file could not be read as Python."}), 400


# ── Viva ─────────────────────────────────────────────────────────────────────

_WHERE = re.compile(r"^(\w+)\.py:(\w+)$")


def _snippet(where):
    """'beacon.py:flatten' -> the current source of that function."""
    m = _WHERE.match(where or "")
    path = os.path.join(HERE, f"{m.group(1)}.py") if m else ""
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        src = f.read()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == m.group(2):
            return {"file": f"{m.group(1)}.py", "line": node.lineno,
                    "code": "\n".join(src.splitlines()[node.lineno - 1:node.end_lineno][:45])}
    return None


@bp.route("/api/viva")
def api_viva():
    scores = db.get_viva(username())
    out = []
    for q in _load("viva.json"):
        out.append({**q, "source": _snippet(q.get("where")), "last": scores.get(q["id"])})
    return jsonify(out)


@bp.route("/api/viva", methods=["POST"])
def api_viva_score():
    data = request.get_json(silent=True) or {}
    try:
        score = max(0.0, min(1.0, float(data["score"])))
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "score must be a number from 0 to 1"}), 400
    if data.get("id") not in {q["id"] for q in _load("viva.json")}:
        return jsonify({"error": "Unknown question."}), 400
    db.add_viva(username(), data["id"], score)
    return jsonify({"ok": True})


# ── Scope ────────────────────────────────────────────────────────────────────

BASES = {"own": "I own it", "written": "Written permission", "lab": "Training lab"}


@bp.route("/api/scope", methods=["POST"])
def api_scope_add():
    data = request.get_json(silent=True) or {}
    host = host_of(str(data.get("host", "")))
    if not host or data.get("basis") not in BASES or data.get("confirm") is not True:
        return jsonify({"error": "Give the host, your reason, and tick the confirmation."}), 400
    db.add_scope(username(), host, BASES[data["basis"]])
    return jsonify({"scope": db.get_scope(username())})


@bp.route("/api/scope/<int:scope_id>", methods=["DELETE"])
def api_scope_remove(scope_id):
    db.remove_scope(username(), scope_id)
    return jsonify({"scope": db.get_scope(username())})
