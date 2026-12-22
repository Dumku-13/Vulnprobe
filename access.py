"""
access.py - everything that decides whether a request is allowed.

VulnProbe has no accounts. It is a tool for one person on one computer, so the
question is not "who are you?" but "did this come from this computer?"

    protect(app)    local requests only, CSRF token or API key, security headers
    in_scope()      may this host be scanned at all?
"""

import ipaddress
import re
import secrets
from urllib.parse import urlparse

from flask import abort, g, jsonify, request, session

import db

LOCAL_NAMES = {"127.0.0.1", "localhost", "::1"}


def username() -> str:
    """The one name all scans, keys and scores are saved under."""
    if "username" not in g:
        g.username = db.owner()
    return g.username


# ── CSRF + headers ───────────────────────────────────────────────────────────

def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def _refuse(message, code):
    if request.path.startswith("/api/"):
        return jsonify({"error": message}), code
    abort(code)


def _local_only():
    """Answer only to this computer, under its own name.

    The server listens on 127.0.0.1, so other machines can't connect. The name
    check stops DNS rebinding: a hostile site can point its own domain at
    127.0.0.1, but the browser still sends that domain in the Host header."""
    if host_of(request.host) in LOCAL_NAMES and request.remote_addr in ("127.0.0.1", "::1"):
        return None
    return _refuse("VulnProbe only answers on this computer. Open http://127.0.0.1 instead.", 403)


def _check_csrf():
    """Every state-changing request carries this page's token or a valid API key.

    A hostile page can make a browser send requests here, but it can't read the
    token, and it can't attach the X-API-Key header without permission."""
    key = (request.headers.get("X-API-Key") or "").strip()
    if key:
        if db.use_api_key(key):
            return None
        return _refuse("That API key isn't valid. Create a new one in Settings.", 401)
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if not sent or not secrets.compare_digest(sent.encode(), session.get("csrf", "").encode()):
        return _refuse("This page is out of date. Reload it and try again.", 403)
    return None


def _headers(resp):
    resp.headers.setdefault("Content-Security-Policy", (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"))
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.endpoint != "static":
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def protect(app):
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      MAX_CONTENT_LENGTH=20 * 1024 * 1024)
    app.before_request(_local_only)
    app.before_request(_check_csrf)
    app.after_request(_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token


# ── Scan scope ───────────────────────────────────────────────────────────────

def host_of(target: str) -> str:
    target = (target or "").strip()
    # Parsers disagree about these characters, so "http://evil.net\\@127.0.0.1" could be
    # checked as one host and fetched as another. No real address needs them.
    if re.search(r"[\\\s\x00-\x1f\x7f]", target):
        return ""
    try:
        return (urlparse(target if "://" in target else f"//{target}").hostname or "").lower()
    except ValueError:
        return ""


def in_scope(target: str, user: str) -> bool:
    """This machine is always allowed. Anything else needs a recorded permission."""
    host = host_of(target)
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    return any(host == s["host"] for s in db.get_scope(user))
