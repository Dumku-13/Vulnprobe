"""
net.py - the one door every scan request goes through.

You permit a host, not whatever that host links to. A form can post to another
site and any page can redirect, so checking the address once at the start is
not enough. This checks it again on every request and every redirect hop.

    http = only(target)     http.get / post / delete work like requests
    http.allows(url)        would a request to this address stay on the target?
"""

import re
from urllib.parse import urlparse

import requests

THIS_COMPUTER = {"localhost", "127.0.0.1", "::1"}       # three names, one machine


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


class LeftTarget(requests.RequestException):
    """A request would have gone to a host this scan has no permission for."""

    def __init__(self, host):
        super().__init__(f"{host or 'an unreadable address'} is not the site being scanned")
        self.host = host


class _Session(requests.Session):
    def __init__(self, door):
        super().__init__()
        self.door = door

    def send(self, request, **kw):          # requests calls this again for every redirect
        if not self.door.allows(request.url):
            raise LeftTarget(host_of(request.url))
        return super().send(request, **kw)


class only:
    """Requests that can reach one host and no other. Safe to share between threads."""

    def __init__(self, target):
        self.host = self._as_sent(target)
        self.refused = set()

    @staticmethod
    def _as_sent(url):
        """The host as it goes on the wire, so bücher.de and xn--bcher-kva.de match."""
        try:
            sent = requests.Request("GET", url).prepare().url
        except (requests.RequestException, ValueError):
            return ""
        return host_of(sent) if sent.lower().startswith(("http://", "https://")) else ""

    def allows(self, url) -> bool:
        host = self._as_sent(url)
        return bool(host) and (host == self.host or {host, self.host} <= THIS_COMPUTER)

    def session(self):
        return _Session(self)

    def _send(self, method, url, **kw):
        with self.session() as s:
            return s.request(method, url, **kw)

    def get(self, url, **kw):
        return self._send("GET", url, **kw)

    def post(self, url, **kw):
        return self._send("POST", url, **kw)

    def delete(self, url, **kw):
        return self._send("DELETE", url, **kw)

    def skip_form(self, action) -> bool:
        """True if this form belongs to another site. Remembered for not_tested()."""
        if self.allows(action):
            return False
        self.refused.add(self._as_sent(action) or "a script or other non-web address")
        print(f"[-] Form skipped: it sends to {action}, which is not the site being scanned")
        return True

    def not_tested(self, check) -> list:
        """Say what was left out, so a skipped form never looks like a clean result."""
        return [{
            "vuln_type": "Not Tested", "subtype": check, "check": check, "severity": "Info",
            "parameter": host,
            "evidence": f"This page has a form that sends to {host}. You are scanning {self.host}, "
                        "so nothing was sent there. If you may test that site too, scan it separately.",
        } for host in sorted(self.refused)]


def leaves(target, cookies=None):
    """The other host this address redirects to, or None if it stays put."""
    if not str(target).startswith(("http://", "https://")):
        return None
    try:
        only(target).get(target, cookies=cookies, timeout=10, stream=True).close()
    except LeftTarget as e:
        return e.host or "an unreadable address"
    except (requests.RequestException, ValueError):
        pass                                # a site that is down is the checks' business
    return None
