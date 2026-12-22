"""Run with:  python -m unittest discover tests"""
import cmath
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import beacon
import code_review
import file_check
import log_watch
import mail_guard as mg
from triage import triage

PHISH = """From: "SBI Support" <alert@onlinesbl.sbi-kyc.example>
Reply-To: help@mailbox.example
Subject: URGENT: your account will be suspended
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail
Content-Type: text/html

<p>Verify your account within 24 hours.</p><a href="http://203.0.113.9/login">www.onlinesbi.sbi</a>
<a href="http://paypa1.com/x">https://paypal.com</a>
"""
REAL = """From: GitHub <noreply@github.com>
Subject: [repo] New issue opened
Authentication-Results: mx.google.com; dkim=pass header.i=@github.com; spf=pass; dmarc=pass
Content-Type: text/html

<p>A new issue was opened.</p><a href="https://github.com/a/b/issues/1">View it on GitHub</a>
"""


class Mail(unittest.TestCase):
    def ids(self, raw):
        return {s["id"] for s in mg.analyze(raw)["signals"]}

    def test_phish(self):
        ids = self.ids(PHISH)
        for want in ("auth_fail", "brand_mismatch", "ip_link", "link_text_mismatch",
                     "lookalike_link", "reply_to_differs", "lang_urgency", "lang_credentials"):
            self.assertIn(want, ids)
        self.assertEqual(mg.analyze(PHISH)["verdict"], "phishing")

    def test_real(self):
        self.assertEqual(self.ids(REAL), {"auth_pass", "known_sender"})
        self.assertLess(mg.analyze(REAL)["probability"], 0.05)

    def test_lookalikes(self):
        for bad in ("rnicrosoft.com", "paypa1.com", "gooogle.com", "netflix-billing.com",
                    "аpple.com", "xn--pple-43d.com", "amazom.in"):
            self.assertIsNotNone(mg.lookalike(bad), bad)
        for ok in ("microsoft.com", "mail.google.com", "example.com", "drait.edu.in", "hdfc.bank.in"):
            self.assertIsNone(mg.lookalike(ok), ok)

    def test_registrable(self):
        self.assertEqual(mg.registrable("a.b.example.co.in"), "example.co.in")
        self.assertEqual(mg.registrable("paypal.com.evil.net"), "evil.net")

    def test_training_moves_weights_only_a_little(self):
        data = [({"lang_money"}, 0)] * 15 + [({"ip_link"}, 1)] * 15
        w = mg.train(data)
        self.assertLess(w["lang_money"], mg.WEIGHTS["lang_money"])
        self.assertGreater(w["lookalike_sender"], 3)

    def test_survives_junk(self):
        for junk in ("", "hello", "From: \n\n<a href='http://[bad'>x</a>", "\x00\xff" * 50):
            mg.analyze(junk)


class Beacon(unittest.TestCase):
    def test_fft_matches_definition(self):
        x = [random.random() for _ in range(32)]
        slow = [sum(v * cmath.exp(-2j * cmath.pi * k * n / 32) for n, v in enumerate(x)) for k in range(32)]
        for a, b in zip(beacon.fft(x), slow):
            self.assertAlmostEqual(abs(a - b), 0, places=9)

    def test_demo_log(self):
        rows = beacon.analyse_log(beacon.demo_log())["pairs"]
        found = {(r["source"], r["destination"]): r["period"] for r in rows if r["beacon"]}
        self.assertEqual(set(found), {("10.0.0.23", "updates.example.info"), ("10.0.0.31", "cdn.example.net")})
        self.assertAlmostEqual(found[("10.0.0.23", "updates.example.info")], 60, delta=2)
        self.assertAlmostEqual(found[("10.0.0.31", "cdn.example.net")], 90, delta=3)

    def test_parse(self):
        pairs, bad = beacon.parse_log("2026-01-01T00:00:00Z,a,b\n1767225600 a b\nnonsense\n# note\n")
        self.assertEqual((len(pairs[("a", "b")]), bad), (2, 1))
        self.assertEqual(*pairs[("a", "b")])


class Code(unittest.TestCase):
    def test_target_app(self):
        res = code_review.review_folder(os.path.join(ROOT, "targets", "target_app_01"))
        got = {(i["kind"], i["param"]) for i in res["issues"]}
        self.assertTrue({("sql", "username"), ("html", "message"), ("secret", None), ("debug", None)} <= got, got)
        self.assertEqual(sum(i["kind"] == "sql" for i in res["issues"]), 1)   # the two safe queries stay quiet

    def test_safe_code_is_quiet(self):
        src = ('@app.route("/x")\ndef x():\n i=int(request.args["id"])\n c.execute(f"select {i}")\n'
               ' n=request.args.get("n")\n c.execute("select ?",(n,))\n n="fixed"\n open(n)\n')
        self.assertEqual(code_review.review_source(src), [])

    def test_trace(self):
        i, = code_review.review_source('def f():\n a = request.args.get("q")\n b = "x" + a\n c.execute(b)\n')
        self.assertEqual([s["line"] for s in i["trace"]], [2, 3, 4])
        self.assertEqual(i["param"], "q")


class Logs(unittest.TestCase):
    def test_demo(self):
        v = {x["ip"]: x for x in log_watch.analyse(log_watch.demo_log())["visitors"]}
        self.assertEqual({ip for ip, x in v.items() if x["level"] == "attack"}, {"203.0.113.77", "203.0.113.140"})
        self.assertTrue(all(x["score"] == 0 for ip, x in v.items() if ip.startswith("198.")))

    def test_flask_terminal_format(self):
        line = '\x1b[33m127.0.0.1 - - [22/Dec/2026 10:07:01] "GET /x?id=1%2527 HTTP/1.1" 404 -\x1b[0m'
        rows, bad = log_watch.read_log(line + "\n * Running on http://127.0.0.1")
        self.assertEqual((rows[0]["path"], rows[0]["status"], bad), ("/x?id=1'", 404, 1))

    def test_window(self):
        self.assertEqual(log_watch.busiest([0, 10, 20, 100, 110], 60), 3)


class Files(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(file_check.entropy(b"a" * 100), 0)
        self.assertEqual(file_check.entropy(b"ab" * 100), 1)
        self.assertEqual(file_check.entropy(bytes(range(256))), 8)

    def test_verdicts(self):
        self.assertEqual(file_check.inspect("a.jpg", b"MZ" + b"x" * 999)["verdict"], "risky")
        self.assertEqual(file_check.inspect("a.pdf", b"%PDF-1.7 plain")["verdict"], "ordinary")
        self.assertEqual(file_check.inspect("a.txt", "h\u00e9llo".encode() * 900)["kind"], "Text")
        file_check.inspect("a.zip", b"PK\x03\x04broken")


class Links(unittest.TestCase):
    def test_owner(self):
        for url, owner, verdict in (("http://paypal.com.evil.example/x", "evil.example", "phishing"),
                                    ("https://google.com@203.0.113.9/a", "203.0.113.9", "phishing"),
                                    ("github.com/login", "github.com", "no strong signs"),
                                    ("https://drait.edu.in/", "drait.edu.in", "no strong signs")):
            r = mg.inspect_link(url)
            self.assertEqual((r["owner"], r["verdict"]), (owner, verdict), url)


class Triage(unittest.TestCase):
    def test_merge_and_confidence(self):
        f = [{"vuln_type": "SQLi", "subtype": "Error-based", "parameter": "q", "evidence": e}
             for e in ("DETECTED (HTTP 500)", "DETECTED (error string)", "DETECTED (HTTP 500)")]
        out = triage(f)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["confidence"], out[0]["repeats"]), ("strong", 3))

    def test_public_page_is_not_proof_of_idor(self):
        self.assertEqual(triage([{"type": "IDOR", "field": "id", "evidence": "<h1>Shoes</h1>"}])[0]["confidence"], "check")


if __name__ == "__main__":
    unittest.main()
