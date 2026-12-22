"""End-to-end checks of the web app, on a throwaway database."""
import io
import os
import re
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
_dir = tempfile.mkdtemp()
os.environ["VULNPROBE_DB"] = os.path.join(_dir, "t.db")
os.environ["VULNPROBE_SECRET"] = "test-only"
import app as site
import db


class App(unittest.TestCase):
    def client(self):
        c = site.app.test_client()
        c.token = re.search(r'name="csrf" content="([^"]+)"', c.get("/help").text).group(1)
        return c

    def post(self, c, url, body, **kw):
        return c.post(url, json=body, headers={"X-CSRF-Token": c.token, **kw})

    def test_every_page_renders(self):
        c = self.client()
        sid = db.save_scan(db.owner(), "Full Scan", "http://127.0.0.1:5001/login", [
            {"vuln_type": "SQLi", "subtype": "Error-based", "severity": "Critical", "parameter": "username",
             "evidence": "<script>x</script> (error string)"}])
        for url in ("/", "/dashboard", "/scanner", "/reports", f"/reports/{sid}", f"/reports/{sid}?source=target",
                    "/mail", "/signals", "/code", "/logs", "/files", "/links", "/passwords", "/viva", "/scheduler", "/settings", "/help", "/api/viva", "/api/trend"):
            self.assertEqual(c.get(url).status_code, 200, url)
        page = c.get(f"/reports/{sid}?source=target").text
        self.assertIn("Cause: SQL built from user input", page)
        self.assertNotIn("<script>x", page)
        self.assertEqual(c.get(f"/api/report/{sid}").data[:4], b"%PDF")

    def test_two_downloads_at_once_both_work(self):
        sid = db.save_scan(db.owner(), "XSS", "http://127.0.0.1/", [{"vuln_type": "XSS", "severity": "High", "evidence": "x"}] * 4)
        with ThreadPoolExecutor(6) as pool:
            got = list(pool.map(lambda _: site.app.test_client().get(f"/api/report/{sid}").data, range(24)))
        self.assertTrue(all(d[:4] == b"%PDF" and b"%%EOF" in d[-20:] for d in got))

    def test_no_login_but_csrf_still_applies(self):
        c = self.client()
        self.assertEqual(c.get("/mail").status_code, 200)
        self.assertEqual(c.get("/login").headers["Location"], "/dashboard")
        self.assertEqual(c.post("/api/beacon", json={"log": "x"}).status_code, 403)
        self.assertEqual(c.post("/settings/key/generate").status_code, 403)
        self.assertEqual(c.post("/settings/key/generate", headers={"X-API-Key": "vp_made_up"}).status_code, 401)

    def test_only_this_computer_is_answered(self):
        c = site.app.test_client()
        for ok in ("localhost:5000", "127.0.0.1:5000", "[::1]:5000"):
            self.assertEqual(c.get("/dashboard", headers={"Host": ok}).status_code, 200, ok)
        for bad in ("evil.example", "evil.example:5000", "127.0.0.1.evil.example", "localhost.evil.example"):
            self.assertEqual(c.get("/api/stats", headers={"Host": bad}).status_code, 403, bad)
        self.assertEqual(c.get("/dashboard", environ_overrides={"REMOTE_ADDR": "192.168.1.9"}).status_code, 403)

    def test_scans_from_the_old_admin_account_still_show(self):
        with db.get_conn() as conn:
            conn.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('zed', '', 'user', ''), ('boss', '', 'admin', '')")
        try:
            sid = db.save_scan("boss", "CSRF", "http://127.0.0.1/kept", [])
            self.assertEqual(db.owner(), "boss")
            c = self.client()
            self.assertIn("127.0.0.1/kept", c.get("/reports").text)
            self.assertEqual(c.get(f"/reports/{sid}").status_code, 200)
        finally:
            with db.get_conn() as conn:
                conn.execute("DELETE FROM users")
        self.assertEqual(db.owner(), "local")
        self.assertEqual(self.client().get(f"/reports/{sid}").status_code, 404)

    def test_headers(self):
        h = site.app.test_client().get("/").headers
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertNotIn("<script>", site.app.test_client().get("/").text)

    def test_scope(self):
        c = self.client()
        for url in ("/api/jobs", "/api/scan/csrf"):
            r = self.post(c, url, {"url": "http://example.com/", "checks": ["csrf"]})
            self.assertEqual((r.status_code, r.json["needs_scope"]), (403, "example.com"), url)
        both = {"url": "http://127.0.0.1/", "target": "example.net"}      # allowed host hiding another
        self.assertEqual(self.post(c, "/api/scan/ports", both).status_code, 403)
        self.assertEqual(self.post(c, "/api/scan/ports", {}).status_code, 400)
        self.assertEqual(self.post(c, "/api/scan/ports", ["example.net"]).status_code, 400)
        for sneaky in ("http://evil.net\\@127.0.0.1/", "http://evil.net\t@127.0.0.1/"):
            self.assertFalse(site.in_scope(sneaky, db.owner()), sneaky)
        self.assertEqual(self.post(c, "/api/scope", {"host": "example.com", "basis": "own"}).status_code, 400)
        self.post(c, "/api/scope", {"host": "https://Example.com/x", "basis": "own", "confirm": True})
        with site.app.app_context():
            self.assertTrue(site.in_scope("http://example.com/a", db.owner()))
            self.assertFalse(site.in_scope("http://example.org/a", db.owner()))
            self.assertFalse(site.in_scope("http://localhost.evil.net", db.owner()))
            self.assertFalse(site.in_scope("http://localhost@evil.net", db.owner()))

    def test_api_key_is_hashed_and_works(self):
        c = self.client()
        c.post("/settings/key/generate", data={"csrf_token": c.token})
        key = re.search(r"vp_[\w-]{20,}", c.get("/settings").text).group(0)
        self.assertNotIn(key, c.get("/settings").text)             # shown once only
        self.assertNotEqual(db.get_api_key_for_user(db.owner())["key"], key)
        r = site.app.test_client().post("/api/mail/analyze", headers={"X-API-Key": key},
                                        json={"from": '"PayPal" <a@paypa1.com>', "links": []})
        self.assertEqual(r.json["verdict"], "phishing")

    def test_job_runs_and_saves(self):
        c = self.client()
        r = self.post(c, "/api/jobs", {"url": "http://127.0.0.1:9/", "checks": ["csrf", "xss"]})
        for _ in range(60):
            j = c.get(f"/api/jobs/{r.json['job']}").json
            if j["done"]:
                break
            time.sleep(.2)
        self.assertTrue(j["done"])
        self.assertEqual(db.get_scan(j["scan_id"])["scanner"], "XSS, CSRF")

    def test_tools(self):
        c = self.client()
        self.assertEqual(self.post(c, "/api/code", {"source": "def ("}).status_code, 400)
        self.assertTrue(self.post(c, "/api/code", {"folder": "target"}).json["issues"])
        self.assertEqual(self.post(c, "/api/code", {"folder": "../.."}).status_code, 400)
        log = c.get("/api/beacon/demo").json["log"]
        self.assertEqual(sum(p["beacon"] for p in self.post(c, "/api/beacon", {"log": log}).json["pairs"]), 2)
        for i in range(20):
            r = self.post(c, "/api/mail/label", {"label": i % 2, "signals": ["ip_link"] if i % 2 else []})
        self.assertTrue(r.json["trained"])

    def test_new_tools(self):
        c = self.client()
        log = c.get("/api/logs/demo").json["log"]
        self.assertEqual(self.post(c, "/api/logs", {"log": log}).json["visitors"][0]["level"], "attack")
        self.assertEqual(self.post(c, "/api/logs", {"log": "hello"}).status_code, 400)
        self.assertEqual(self.post(c, "/api/link", {"url": "http://[bad"}).status_code, 400)
        up = {"file": (io.BytesIO(b"MZ" + b"a" * 900), "<b>.jpg")}
        self.assertEqual(c.post("/api/file", data=up).status_code, 403)
        up = {"file": (io.BytesIO(b"MZ" + b"a" * 900), "<b>.jpg")}
        self.assertEqual(c.post("/api/file", data=up, headers={"X-CSRF-Token": c.token}).json["verdict"], "risky")
        self.assertEqual(c.get("/api/breached/zz").status_code, 400)

    def test_viva_bank(self):
        bank = self.client().get("/api/viva").json
        self.assertEqual(len({q["id"] for q in bank}), len(bank))
        for q in bank:
            if q["where"]:
                self.assertIsNotNone(q["source"], f"{q['id']} points at missing code {q['where']}")


if __name__ == "__main__":
    unittest.main()
