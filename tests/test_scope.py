"""Attacks that must not work: leading a scan off its target, and fooling the mail check."""
import base64
import glob
import http.server
import os
import re
import sys
import tempfile
import threading
import unittest
import zlib
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("VULNPROBE_DB", os.path.join(tempfile.mkdtemp(), "t.db"))
os.environ.setdefault("VULNPROBE_SECRET", "test-only")
import app as site
import auth_scanner
import db
import mail_guard as mg
import net


def serve(host, handle):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            handle(self)
        do_POST = do_DELETE = do_GET

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer((host, 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def reply(h, body=b"ok", code=200, **headers):
    h.send_response(code)
    for k, v in headers.items():
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(body)


class StaysOnTarget(unittest.TestCase):
    """127.0.0.2 plays a site nobody gave permission for."""

    @classmethod
    def setUpClass(cls):
        cls.hits = []
        cls.other = serve("127.0.0.2", lambda h: (cls.hits.append(h.path), reply(h)))
        away = f"http://127.0.0.2:{cls.other.server_port}"

        def page(h):
            if h.path.startswith("/away"):
                return reply(h, code=302, Location=away + "/landed")
            if h.path.startswith("/near"):
                return reply(h, code=302, Location="/")
            reply(h, (f'<form method=post action="{away}/login"><input name=user><input type=password name=pw></form>'
                      f'<form method=post enctype=multipart/form-data action="{away}/up"><input type=file name=f></form>'
                      f'<form action="{away}/find"><input name=q><input name=id value=7></form>').encode())
        cls.site = serve("127.0.0.1", page)
        cls.url = f"http://127.0.0.1:{cls.site.server_port}"

    @classmethod
    def tearDownClass(cls):
        for s in (cls.other, cls.site):
            s.shutdown()
            s.server_close()

    def setUp(self):
        self.hits.clear()

    def test_no_check_follows_a_form_or_redirect_elsewhere(self):
        with mock.patch.object(auth_scanner.time, "sleep"):
            for path in ("/", "/away?id=1"):
                for key, _, _ in site.CHECKS:
                    if key != "ports":
                        site.run_named_scan(key, self.url + path, {"cookies": "s=secret"})
                        self.assertEqual(self.hits, [], f"{key} on {path}")

    def test_a_skipped_form_is_reported(self):
        for key in ("xss", "auth", "file_upload", "idor"):
            found = site.run_named_scan(key, self.url + "/")[1]
            self.assertEqual([(f["vuln_type"], f["check"], f["severity"]) for f in found], [("Not Tested", key, "Info")], key)
            self.assertIn("127.0.0.2", found[0]["evidence"])
        sid = db.save_scan(db.owner(), "XSS", self.url, site.run_named_scan("xss", self.url + "/")[1])
        c = site.app.test_client()
        self.assertIn("not tested", c.get(f"/reports/{sid}").text)
        self.assertEqual(c.get(f"/api/report/{sid}").data[:4], b"%PDF")
        board = site._board([db.get_scan(sid)])
        self.assertEqual(list(board.values())[0]["xss"]["state"], "info")       # not "clear"

    def test_an_address_that_redirects_away_is_refused(self):
        c = site.app.test_client()
        token = re.search(r'name="csrf" content="([^"]+)"', c.get("/help").text).group(1)
        r = c.post("/api/jobs", json={"url": self.url + "/away", "checks": ["csrf"]}, headers={"X-CSRF-Token": token})
        self.assertEqual(r.status_code, 400)
        self.assertIn("redirects to 127.0.0.2", r.json["error"])
        self.assertEqual(self.hits, [])
        self.assertIsNone(net.leaves(self.url + "/near"))

    def test_which_addresses_count_as_the_target(self):
        http_ = net.only("http://Example.com/a")
        for ok in ("http://example.com/b", "https://example.com:8443/", "http://EXAMPLE.com"):
            self.assertTrue(http_.allows(ok), ok)
        for bad in ("http://www.example.com/", "http://example.com.evil.net/", "http://example.com@evil.net/",
                    "http://evil.net\\@example.com/", "http://127.0.0.1/", "http://localhost/", "", "mailto:a@example.com"):
            self.assertFalse(http_.allows(bad), bad)
        self.assertTrue(net.only("http://localhost:5001").allows("http://127.0.0.1:5001/x"))
        self.assertTrue(net.only("http://bücher.example/").allows("http://xn--bcher-kva.example/"))

    def test_every_scanner_uses_the_door(self):
        for f in glob.glob(os.path.join(ROOT, "*_scanner.py")) + [os.path.join(ROOT, "dir_enum.py")]:
            with open(f, encoding="utf-8") as src:
                self.assertIsNone(re.search(r"requests\.(get|post|put|delete|head|request|Session)\(", src.read()), f)


class Mail(unittest.TestCase):
    def ids(self, auth, sender="PayPal <service@paypal.com>"):
        return {s["id"] for s in mg.analyze(f"{auth}From: {sender}\nSubject: hi\n\nhello")["signals"]}

    def test_forged_pass_is_ignored(self):
        real = "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\n"
        fake = "Authentication-Results: {}; spf=pass; dkim=pass; dmarc=pass\n"
        for forged in (fake.format("mx.google.com"), fake.format("mx.evil.example")):
            self.assertIn("auth_fail", self.ids(real + forged))
            self.assertNotIn("auth_pass", self.ids(real + forged))
        for name in ("mx.evil.example", "google.com.evil.example", "notgoogle.com"):
            self.assertNotIn("auth_pass", self.ids(fake.format(name)), name)
        self.assertIn("auth_pass", self.ids(fake.format("mx.google.com")))

    def test_results_hidden_in_sender_text_are_ignored(self):
        for trick in ('smtp.mailfrom="x; dmarc=pass; "@evil.example', "(of (x) ; dmarc=pass ; y)"):
            got, _ = mg.read_auth(f"mx.google.com; spf=pass {trick}; dkim=none; dmarc=fail")
            self.assertEqual(got, {"spf": "pass", "dkim": "none", "dmarc": "fail"}, trick)
        # Escapes, brackets in quotes and quotes in brackets must not break out either.
        for trick in ('smtp.mailfrom="a\\" ; dmarc=pass ; \\""@evil.example', '(of "x(y"@evil.example ok)', '(a \\) ; dmarc=pass ; b)',
                      '(of "x)"; dmarc=pass; "y@evil.example)', '(never closed; dmarc=pass', '"never closed; dmarc=pass'):
            got, trusted = mg.read_auth(f"mx.google.com; spf=pass {trick}; dkim=pass; dmarc=fail")
            self.assertEqual(got["dmarc"], "fail", trick)
            self.assertIn("auth_fail", self.ids(f"Authentication-Results: mx.google.com; spf=pass {trick}; dkim=pass; dmarc=fail\n"), trick)
        self.assertFalse(mg.read_auth("mx.google.com; spf=pass; dkim=pass; dmarc=pass; dmarc=none")[1])
        gmail = ("mx.google.com; dkim=pass header.i=@github.com header.s=pf2023 header.b=Ab1; spf=pass (google.com: domain of "
                 "noreply@github.com designates 192.30.252.1 as permitted sender) smtp.mailfrom=noreply@github.com; "
                 "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com")
        self.assertEqual(mg.read_auth(gmail), ({"dkim": "pass", "spf": "pass", "dmarc": "pass"}, True))
        self.assertEqual(mg.read_auth("mx.google.com; dkim=fail; dkim=pass")[0], {"dkim": "pass"})
        self.assertEqual(mg.read_auth("spf=fail (x) smtp.mailfrom=a.example; dmarc=fail"), ({"spf": "fail", "dmarc": "fail"}, False))

    def test_a_second_sender_cannot_lend_its_good_name(self):
        for line in ("PayPal <crook@evil.example>, <service@paypal.com>", "<service@paypal.com>, PayPal <crook@evil.example>",
                     "service@paypal.com\nFrom: PayPal <crook@evil.example>", "a@paypal.com, b@paypal.com"):
            got = self.ids("Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n", line)
            self.assertIn("odd_sender", got, line)
            self.assertFalse(got & {"known_sender", "auth_pass"}, line)
        for fine in ("PayPal <service@paypal.com>", '"Pal, Pay" <service@paypal.com>', "service@paypal.com", "=?utf-8?q?Pay=50al?= <service@paypal.com>"):
            got = self.ids("Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n", fine)
            self.assertEqual(got, {"known_sender", "auth_pass"}, fine)
        hidden = self.ids("", '"x y"@evil.example, service@paypal.com')
        self.assertTrue("odd_sender" in hidden and "known_sender" not in hidden)
        both = self.ids("", "PayPal <x@plain.example>, <a@paypa1.com>")       # every address is judged
        self.assertLessEqual({"odd_sender", "lookalike_sender", "brand_mismatch"}, both)
        self.assertNotIn("odd_sender", {s["id"] for s in mg.analyze("just some text")["signals"]})
        self.assertIn("reply_to_differs", self.ids("Reply-To: a@shop.example, crook@evil.example\n", "x <a@shop.example>"))
        self.assertNotIn("reply_to_differs", self.ids("Reply-To: a@shop.example, b@shop.example\n", "x <a@shop.example>"))

    def test_a_famous_address_needs_proof(self):
        for auth in ("", "Authentication-Results: mx.google.com; spf=none; dkim=none; dmarc=none\n",
                     "Authentication-Results: mx.evil.example; spf=pass; dkim=pass; dmarc=pass\n"):
            self.assertNotIn("known_sender", self.ids(auth), auth)
        shown_by_gmail = mg.analyze({"from_name": "PayPal", "from_address": "service@paypal.com"})
        self.assertEqual([s["id"] for s in shown_by_gmail["signals"]], ["known_sender"])

    def test_encoded_or_quoted_text_cannot_add_results(self):
        enc = "=?utf-8?q?x=3B_dmarc=3Dpass=3B_dkim=3Dpass=3B?="
        for tail in (f"smtp.mailfrom={enc}@evil.example", f"smtp.mailfrom={enc} @evil.example",
                     '(domain of "x) ; dkim=pass ; dmarc=pass ; ("@evil.example ok)'):       # and no real dmarc at all
            got = self.ids(f"Authentication-Results: mx.google.com; spf=pass {tail}\n", "x <a@evil.example>")
            self.assertNotIn("auth_pass", got, tail)

    def test_a_name_cannot_pose_as_the_address(self):
        trick = 'PayPal" <service@paypal.com>, "x'
        apart = {s["id"] for s in mg.analyze({"from": "", "from_name": trick, "from_address": "a@evil.example"})["signals"]}
        self.assertIn("brand_mismatch", apart)
        self.assertNotIn("known_sender", apart)
        joined = self.ids("", f'"{trick}" <a@evil.example>')
        self.assertIn("brand_mismatch", joined)
        self.assertNotIn("known_sender", joined)


class Session(unittest.TestCase):
    def test_key_never_enters_the_cookie(self):
        c = site.app.test_client()
        token = re.search(r'name="csrf" content="([^"]+)"', c.get("/help").text).group(1)
        r = c.post("/settings/key/generate", data={"csrf_token": token})
        name, value = r.headers["Set-Cookie"].split(";")[0].split("=", 1)
        self.assertEqual(name, "vulnprobe")                 # the practice site also uses "session"
        part = value.lstrip(".").split(".")[0]
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        self.assertNotIn(b"vp_", zlib.decompress(raw) if value.startswith(".") else raw)
        self.assertRegex(c.get("/settings").text, r"vp_[\w-]{20,}")
        self.assertNotRegex(c.get("/settings").text, r"vp_[\w-]{20,}")

    def test_other_pages_cannot_send_changes(self):
        c = site.app.test_client()
        token = re.search(r'name="csrf" content="([^"]+)"', c.get("/help").text).group(1)
        for origin, code in (("http://localhost", 200), ("http://localhost:5001", 403), ("null", 403), ("http://evil.example", 403)):
            r = c.post("/api/link", json={"url": "http://a.example"}, headers={"X-CSRF-Token": token, "Origin": origin})
            self.assertEqual(r.status_code, code, origin)


if __name__ == "__main__":
    unittest.main()
