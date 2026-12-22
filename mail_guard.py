"""
mail_guard.py - explainable phishing detection.

Pipeline:   raw e-mail  ->  parse()  ->  signals()  ->  score()

Every signal is a yes/no question a person could check by hand ("does the link
text show one domain while the link goes to another?"). Each one carries a
weight in log-odds, and the probability is

        p = sigmoid(bias + w1*x1 + w2*x2 + ...)

which is exactly logistic regression. The weights below are hand-set starting
values (the prior). train() moves them using e-mails the analyst has labelled.

Standard library + BeautifulSoup only.
"""

import math
import re
import unicodedata
from email import message_from_string, policy
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.utils import getaddresses
from urllib.parse import urlparse

from bs4 import BeautifulSoup

# ── Reference data ───────────────────────────────────────────────────────────

# Brand -> domains it really sends from. Extend this list with your own.
BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
    "hdfc": ["hdfcbank.com", "hdfcbank.net", "hdfc.bank.in"],
    "icici": ["icicibank.com", "icici.bank.in"],
    "axis bank": ["axisbank.com", "axis.bank.in"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "irctc": ["irctc.co.in"],
    "income tax": ["incometax.gov.in"],
    "uidai": ["uidai.gov.in"],
    "flipkart": ["flipkart.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "google": ["google.com", "youtube.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com", "facebookmail.com"],
    "github": ["github.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
}
REAL_DOMAINS = {d for ds in BRANDS.values() for d in ds}

# Suffixes that take two labels, so "x.co.in" is one registrable domain.
TWO_LEVEL = {"co.in", "ac.in", "gov.in", "org.in", "net.in", "nic.in", "edu.in",
             "bank.in", "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "co.jp",
             "com.br", "co.za"}

# Mail servers whose Authentication-Results we believe. Add your own provider's name.
RECEIVERS = {"google.com", "yahoo.com", "icloud.com", "zoho.com", "zohomail.com", "messagingengine.com"}

FAILED = {"fail", "softfail", "permerror"}

FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
            "proton.me", "protonmail.com", "rediffmail.com", "aol.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at"}
RISKY_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "hta", "iso", "img",
             "lnk", "jar", "msi", "apk", "docm", "xlsm", "one"}

# Characters (and pairs) that look alike once rendered.
CONFUSABLE = {"0": "o", "1": "l", "3": "e", "5": "s", "|": "l",
              "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
              "х": "x", "і": "i", "ѕ": "s", "ԁ": "d", "ո": "n", "ο": "o",
              "α": "a", "ı": "i", "ɡ": "g"}

LANGUAGE = {
    "urgency": r"\b(urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?)|"
               r"final (notice|warning|reminder)|act now|expires? (today|soon)|last chance)\b",
    "threat": r"\b(suspend(ed)?|deactivat(e|ed|ion)|blocked|terminated|legal action|"
              r"unauthori[sz]ed|unusual (activity|sign.?in)|restricted|arrest)\b",
    "credentials": r"\b((verify|confirm|update|validate) (your )?(account|identity|kyc|details|"
                   r"password|information|payment)|otp|cvv|pin number|kyc)\b",
    "money": r"\b(lottery|prize|winner|refund|cashback|gift ?cards?|wire transfer|"
             r"registration fee|processing fee|crypto|bitcoin)\b",
}

# signal id -> (weight, short title)
WEIGHTS = {
    "bias": -3.2,
    "auth_fail": 2.4, "auth_pass": -1.2, "known_sender": -1.6,
    "odd_sender": 2.4, "lookalike_sender": 3.6, "brand_mismatch": 2.4, "brand_subdomain": 2.8,
    "freemail_brand": 1.2, "reply_to_differs": 1.1,
    "link_text_mismatch": 2.8, "lookalike_link": 3.2, "ip_link": 2.4,
    "userinfo_link": 2.6, "shortener": 0.9, "punycode": 1.8,
    "form_in_mail": 2.2, "risky_attachment": 2.8, "double_extension": 2.4,
    "html_attachment": 1.8,
    "lang_urgency": 0.8, "lang_threat": 0.9, "lang_credentials": 1.3, "lang_money": 0.9,
}

TITLES = {
    "auth_fail": "Sender failed email authentication",
    "auth_pass": "SPF, DKIM and DMARC all passed",
    "known_sender": "Comes from the brand's real domain",
    "odd_sender": "From line doesn't name exactly one sender",
    "lookalike_sender": "Sender domain imitates a real one",
    "brand_mismatch": "Name claims a brand the address doesn't belong to",
    "brand_subdomain": "Real brand name used as a subdomain of another site",
    "freemail_brand": "A company writing from a free mailbox",
    "reply_to_differs": "Replies go to a different domain",
    "link_text_mismatch": "Link text shows one site, link opens another",
    "lookalike_link": "Link goes to a lookalike domain",
    "ip_link": "Link goes to a bare IP address",
    "userinfo_link": "Link hides its real host after an @",
    "shortener": "Link destination hidden by a shortener",
    "punycode": "Domain contains disguised non-Latin letters",
    "form_in_mail": "The message itself asks you to fill in a form",
    "risky_attachment": "Attachment type can run code",
    "double_extension": "Attachment hides its real type",
    "html_attachment": "HTML attachment, often a fake login page",
    "lang_urgency": "Pushes you to act quickly",
    "lang_threat": "Threatens loss of access",
    "lang_credentials": "Asks for account or identity details",
    "lang_money": "Talks about prizes, refunds or fees",
}
FEATURES = [k for k in WEIGHTS if k != "bias"]


# ── Domain helpers ───────────────────────────────────────────────────────────

def registrable(host: str) -> str:
    """mail.login.example.co.in -> example.co.in"""
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    n = 3 if ".".join(parts[-2:]) in TWO_LEVEL else 2
    return ".".join(parts[-n:])


def to_unicode(host: str) -> str:
    """Decode xn-- labels so disguised letters become visible."""
    out = []
    for label in (host or "").lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def skeleton(text: str) -> str:
    """Reduce a name to what the eye sees: 'paypa1' and 'paypal' collapse together."""
    text = unicodedata.normalize("NFKC", text.lower())
    text = "".join(CONFUSABLE.get(c, c) for c in text)
    return text.replace("rn", "m").replace("vv", "w").replace("i", "l")


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (insert, delete, replace, swap neighbours)."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def lookalike(host: str):
    """Return (real_domain, reason) when *host* imitates a known domain, else None."""
    reg = registrable(to_unicode(host))
    if not reg or reg in REAL_DOMAINS:
        return None
    name = reg.split(".")[0]
    for real in sorted(REAL_DOMAINS):
        real_name = real.split(".")[0]
        if len(real_name) < 5:          # short names collide by accident
            continue
        if name != real_name and skeleton(name) == skeleton(real_name):
            return real, "swaps in characters that look the same"
        if len(real_name) >= 6 and name != real_name and edit_distance(name, real_name) == 1:
            return real, "one character away"
        if name != real_name and re.search(rf"(^|-){re.escape(real_name)}(-|$)", name):
            return real, "adds extra words to the real name"
    return None


# ── Parsing ──────────────────────────────────────────────────────────────────

def _links(html: str) -> list:
    soup = BeautifulSoup(html or "", "html.parser")
    return [{"href": a["href"].strip(), "text": a.get_text(" ", strip=True)}
            for a in soup.find_all("a", href=True)]


def parse(raw: str) -> dict:
    """Turn a raw message (Gmail: Show original) into the fields we need."""
    msg = message_from_string(raw.lstrip(), policy=policy.default)
    html, text, files = "", "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name:
            files.append(name)
            continue
        if part.get_content_type() not in ("text/html", "text/plain"):
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            html += body
        else:
            text += body
    links = _links(html)
    links += [{"href": u.rstrip(".,)>"), "text": ""}
              for u in re.findall(r"https?://[^\s<>\"']+", text)]
    # The lines exactly as sent. Decoding them first would let encoded text add
    # quotes, brackets or a fake result before we have split the line up.
    def lines(name):
        return [str(v) for k, v in msg.raw_items() if k.lower() == name]
    return {
        "from": decoded(", ".join(lines("from"))), "from_lines": lines("from"),
        "reply_to": str(msg.get("Reply-To", "")), "reply_lines": lines("reply-to"),
        "subject": str(msg.get("Subject", "")),
        # Only the topmost one: your provider adds its result above whatever the sender wrote.
        "auth": (lines("authentication-results") or [""])[0],
        "html": html, "text": text, "links": links, "attachments": files,
    }


# ── Who sent it? ─────────────────────────────────────────────────────────────

def _plain(header: str) -> tuple:
    """Return (the header without quoted text and comments, whether it is clear).

    Read one character at a time, because a sender can put quotes, brackets and
    backslashes inside each other to make a simple pattern lose its place. Those
    same characters in an unexpected spot mean the header can't be trusted."""
    out, depth, quoted, escaped, clear = [], 0, False, False, True
    for ch in header:
        if (depth and ch in '"\\') or (quoted and ch in "();\\"):
            clear = False
        if escaped:
            escaped = False
        elif ch == "\\" and (quoted or depth):
            escaped = True
        elif quoted:
            quoted = ch != '"'
        elif ch == "(":
            depth += 1
        elif depth:
            depth -= ch == ")"
        elif ch == '"':
            quoted = True
        else:
            out.append(ch)
    return "".join(out), clear and not (depth or quoted)


def read_auth(header: str) -> tuple:
    """Return ({"spf": "pass", ...}, trusted) from one Authentication-Results header.

    Anyone can write this header into the mail they send, so a pass only counts
    when it is signed with the name of a receiver we know, and only when the
    header can be read one way. A failure always counts."""
    clean, clear = _plain(header or "")
    clauses = clean.split(";")
    server = "" if "=" in clauses[0] else clauses.pop(0)        # Outlook leaves its name out
    results = {}
    for clause in clauses:
        m = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", clause, re.I)
        if m:
            check, result = m[1].lower(), m[2].lower()
            clear = clear and (check == "dkim" or results.get(check, result) == result)
            # A message may carry several DKIM signatures; one good one is enough.
            if check not in results or (check == "dkim" and result == "pass"):
                results[check] = result
    if not clear:
        for check, result in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", header, re.I):
            if result.lower() in FAILED:
                results[check.lower()] = result.lower()
    server = (server.split() or [""])[0].lower()
    return results, clear and any(server == r or server.endswith("." + r) for r in RECEIVERS)


def read_senders(lines: list) -> tuple:
    """Return (name, [domains], exact) from raw From or Reply-To lines.

    exact means the line follows the mail standard and names one address. If it
    doesn't, every domain in it comes back, so none can hide behind another."""
    try:
        found = getaddresses(lines)             # split first, decode after: encoded
        name = found[0][0] if found else ""     # text may hold quotes and brackets
        exact = len(found) == 1 and "@" in found[0][1]
    except (ValueError, IndexError, TypeError):
        name, exact, found = "", False, []
    text = decoded(" ".join(lines))
    if exact:
        return decoded(name), [found[0][1].rpartition("@")[2].lower()], True
    return text, list(dict.fromkeys(d.lower() for d in re.findall(r"@([\w.-]+)", text))), False


def decoded(text: str) -> str:
    """=?utf-8?q?Pay=50al?= becomes PayPal."""
    try:
        return str(make_header(decode_header(text)))
    except (ValueError, LookupError, UnicodeError, HeaderParseError):
        return text


# ── Signals ──────────────────────────────────────────────────────────────────

def signals(mail: dict) -> list:
    """Return the signals present as [{id, title, detail}]."""
    found = {}

    def hit(sid, detail):
        found.setdefault(sid, detail)

    if mail.get("from_address"):                # Gmail's own reading, from the extension
        name, domains, exact = mail.get("from_name", ""), [mail["from_address"].rpartition("@")[2].lower()], True
    else:
        name, domains, exact = read_senders(mail.get("from_lines") or [mail.get("from", "")])
    regs = [registrable(to_unicode(d)) for d in domains]
    if name.strip() and not exact:
        hit("odd_sender", f"{len(domains)} addresses in the From line" if len(domains) > 1 else "the From line is malformed")

    # 1. Did the sending server prove it may use this domain?
    results, trusted = read_auth(mail.get("auth"))
    bad = [f"{k.upper()} {v}" for k, v in results.items() if v in FAILED]
    if bad:
        hit("auth_fail", ", ".join(bad))
    elif exact and trusted and len(results) == 3 and set(results.values()) == {"pass"}:
        hit("auth_pass", f"{regs[0]} is really who sent this. That does not make it honest.")

    # 2. Who does the sender claim to be? Anyone can type a famous address, so it only
    #    earns credit with proof: DMARC passed, or Gmail itself showed us the address.
    proven = trusted and results.get("dmarc") == "pass"
    if exact and not bad and regs[0] in REAL_DOMAINS and (proven or mail.get("from_address")):
        hit("known_sender", regs[0])
    for domain, reg in zip(domains, regs):
        look = lookalike(domain)
        if look:
            hit("lookalike_sender", f"{to_unicode(domain)} imitates {look[0]}: {look[1]}")
        for brand, real in BRANDS.items():
            if re.search(rf"\b{re.escape(brand)}\b", name.lower()) and reg and reg not in real:
                hit("brand_mismatch", f'"{name}" sent from {domain}, not {real[0]}')
                if reg in FREEMAIL:
                    hit("freemail_brand", domain)
                break
        for real in REAL_DOMAINS:
            if f".{real}." in f".{domain}." and reg != real:
                hit("brand_subdomain", f"{domain} belongs to {reg}")
    replies = read_senders(mail.get("reply_lines") or [mail.get("reply_to", "")])[1]
    away = [r for r in (registrable(to_unicode(d)) for d in replies) if r not in regs]
    if away and regs:
        hit("reply_to_differs", f"From {regs[0]}, replies to {', '.join(away)}")

    # 3. Where do the links really go?
    for link in mail.get("links") or []:
        try:
            url = urlparse(link.get("href", ""))
            host = (url.hostname or "").lower()
        except ValueError:
            continue
        if url.scheme not in ("http", "https") or not host:
            continue
        if "@" in url.netloc:
            hit("userinfo_link", f"really opens {host}")
        if re.fullmatch(r"[\d.]+", host) or ":" in host:
            hit("ip_link", host)
            continue
        if registrable(host) in SHORTENERS:
            hit("shortener", host)
        if "xn--" in host:
            hit("punycode", f"{host} displays as {to_unicode(host)}")
        look = lookalike(host)
        if look:
            hit("lookalike_link", f"{to_unicode(host)} imitates {look[0]}: {look[1]}")
        for real in REAL_DOMAINS:
            if f".{real}." in f".{host}." and registrable(host) != real:
                hit("brand_subdomain", f"{host} belongs to {registrable(host)}")
        shown = re.search(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", link.get("text", "").lower())
        if shown and registrable(shown.group(1)) != registrable(host):
            hit("link_text_mismatch", f"shows {shown.group(1)}, opens {host}")

    # 4. What does it carry, and how does it talk?
    if re.search(r"<(form|input)\b", mail.get("html") or "", re.I):
        hit("form_in_mail", "input fields inside the message body")
    for f in mail.get("attachments") or []:
        parts = f.lower().split(".")
        if parts[-1] in RISKY_EXT:
            hit("risky_attachment", f)
            if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}:
                hit("double_extension", f)
        elif parts[-1] in ("html", "htm", "shtml"):
            hit("html_attachment", f)
    body = BeautifulSoup(mail.get("html") or "", "html.parser").get_text(" ")
    words = f"{mail.get('subject', '')} {mail.get('text', '')} {body}".lower()
    for kind, pattern in LANGUAGE.items():
        m = re.search(pattern, words)
        if m:
            hit(f"lang_{kind}", f'"{m.group(0)}"')

    return [{"id": s, "title": TITLES[s], "detail": d} for s, d in found.items()]


# ── Scoring and learning ─────────────────────────────────────────────────────

def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def probability(ids, weights=None) -> float:
    w = weights or WEIGHTS
    return sigmoid(w["bias"] + sum(w.get(i, 0.0) for i in ids))


def analyze(mail, weights=None) -> dict:
    """Analyse a raw string or an already-parsed dict."""
    if isinstance(mail, str):
        mail = parse(mail)
    w = weights or WEIGHTS
    sig = signals(mail)
    for s in sig:
        s["weight"] = round(w.get(s["id"], 0.0), 2)
    sig.sort(key=lambda s: -s["weight"])
    p = probability([s["id"] for s in sig], w)
    verdict = "phishing" if p >= 0.8 else "suspicious" if p >= 0.35 else "no strong signs"
    return {"verdict": verdict, "probability": round(p, 4), "signals": sig,
            "subject": mail.get("subject", ""), "from": mail.get("from", ""),
            "authenticated": bool(read_auth(mail.get("auth"))[1])}


def train(samples, epochs=300, rate=0.15, pull=0.05) -> dict:
    """Logistic regression by gradient descent.

    samples: [(set_of_signal_ids, label)] with label 1 = phishing.
    `pull` drags every weight back towards its hand-set value, so twenty
    labelled e-mails adjust the prior instead of replacing it.
    """
    w = dict(WEIGHTS)
    n = len(samples)
    if not n:
        return w
    for _ in range(epochs):
        grad = dict.fromkeys(w, 0.0)
        for ids, label in samples:
            err = probability(ids, w) - label
            grad["bias"] += err
            for i in ids:
                if i in grad:
                    grad[i] += err
        for k in w:
            w[k] -= rate * (grad[k] / n + pull * (w[k] - WEIGHTS[k]))
    return w


def evaluate(samples, folds=5) -> dict:
    """k-fold cross-validation: every e-mail is scored by a model that never saw it."""
    tp = fp = tn = fn = 0
    for k in range(folds):
        w = train([s for i, s in enumerate(samples) if i % folds != k])
        for ids, label in (s for i, s in enumerate(samples) if i % folds == k):
            guess = probability(ids, w) >= 0.5
            tp += guess and label == 1
            fp += guess and label == 0
            fn += (not guess) and label == 1
            tn += (not guess) and label == 0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": len(samples),
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None}


# ── Links on their own ───────────────────────────────────────────────────────

def inspect_link(raw: str) -> dict:
    """Take an address apart without visiting it.

    `parts` rebuilds the address piece by piece and says what each piece is, so
    the page can highlight the only one that decides who you are talking to."""
    raw = raw.strip()
    bare = "://" not in raw
    if bare:
        raw = "https://" + raw
    url = urlparse(raw)                       # may raise ValueError on nonsense
    host = (url.hostname or "").lower()
    if url.scheme not in ("http", "https") or not host or not re.fullmatch(r"[\w.:\-]+", host):
        raise ValueError("not a web address")
    is_ip = bool(re.fullmatch(r"[\d.]+", host)) or ":" in host
    owner = host if is_ip else registrable(host)
    before = "" if is_ip else host[: len(host) - len(owner)]
    user, port = url.netloc.rpartition("@")[0], ""
    try:
        port = f":{url.port}" if url.port else ""
    except ValueError:
        pass
    parts = [("scheme", "" if bare else url.scheme + "://"), ("bait", user + "@" if user else ""), ("sub", before),
             ("owner", owner), ("port", port), ("path", url.path), ("query", "?" + url.query if url.query else "")]

    sig = signals({"links": [{"href": raw, "text": ""}]})
    if url.scheme == "http":
        sig.append({"id": "plain_http", "title": "Not encrypted", "detail": "Anyone on the same network can read or change this page."})
    if re.search(r"=(https?:|//|https?%3a)", url.query, re.I):
        sig.append({"id": "carries_link", "title": "Carries a second address", "detail": "It may forward you somewhere else after it opens."})
    if before.count(".") >= 3:
        sig.append({"id": "deep_sub", "title": "Unusually long name", "detail": "Long prefixes push the real domain out of sight on a phone."})
    weights = {**WEIGHTS, "plain_http": .6, "carries_link": .8, "deep_sub": .8}
    for s in sig:
        s["weight"] = round(weights.get(s["id"], 0), 2)
    known = owner in REAL_DOMAINS
    p = sigmoid(-2.6 + sum(s["weight"] for s in sig) - (1.6 if known else 0))
    verdict = "phishing" if p >= .6 else "suspicious" if p >= .25 else "no strong signs"
    return {"parts": [{"kind": k, "text": t} for k, t in parts if t], "owner": owner,
            "shown_as": to_unicode(owner), "known": known, "signals": sig, "verdict": verdict}
