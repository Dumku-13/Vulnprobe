"""
log_watch.py - read a web server's access log the way a defender does.

    each line -> parse -> decode the address -> match known attack shapes
    each visitor -> also check behaviour: guessing logins, hunting for paths

Works with Apache/Nginx combined logs and with Flask's own terminal output, so
you can scan the practice site and then see what that scan looked like from the
other side.

Limit worth knowing: access logs hold the address, not the body of a POST.
Attacks sent in a form are invisible here except by their rhythm.
"""

import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote_plus

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>.*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3}) (?:\d+|-)(?: "[^"]*" "(?P<agent>[^"]*)")?')
ANSI = re.compile(r"\x1b\[[\d;]*m")
TIMES = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y %H:%M:%S")

# kind -> (title, points, pattern matched against the decoded address)
SHAPES = {
    "sql": ("SQL injection attempt", 40, re.compile(
        r"'\s*(or|and)\b|\bunion\b.{0,20}\bselect\b|'\s*(;|--)|=\w*['\"]\s*(&|$)", re.I)),
    "script": ("Script injection attempt", 40, re.compile(
        r"<\s*script|<[^>]*\bon(error|load)\s*=|javascript:", re.I)),
    "path": ("Reaching for server files", 40, re.compile(
        r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|win\.ini", re.I)),
    "secret": ("Hunting for exposed files", 15, re.compile(
        r"/(\.env|\.git\b|wp-(admin|login)|phpmyadmin|phpinfo|actuator|server-status)|\.(sql|bak)$|/backup", re.I)),
}
SCANNERS = re.compile(r"sqlmap|nikto|nuclei|gobuster|dirbuster|wpscan|nmap|masscan|vulnprobe", re.I)
LOGIN = re.compile(r"/(log-?in|sign-?in|auth|session)", re.I)
TITLES = {**{k: v[0] for k, v in SHAPES.items()}, "tool": "Announces itself as a scanner",
          "guess": "Guessing logins", "hunt": "Many missing pages"}


def _when(text):
    for fmt in TIMES:
        try:
            t = datetime.strptime(text, fmt)
            return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
    return None


def decode(path):
    """Undo URL encoding twice: attackers double-encode to slip past filters."""
    return unquote_plus(unquote_plus(path))


def busiest(times, window):
    """Most events inside any `window` seconds. Two pointers, one pass."""
    times, best, left = sorted(times), 0, 0
    for right, t in enumerate(times):
        while t - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def read_log(text):
    rows, skipped = [], 0
    for raw in text.splitlines():
        line = ANSI.sub("", raw).strip()
        if not line:
            continue
        m = LINE.match(line)
        t = _when(m["time"]) if m else None
        if t is None:
            skipped += 1
            continue
        rows.append({"ip": m["ip"], "time": t, "method": m["method"], "path": decode(m["path"]),
                     "status": int(m["status"]), "agent": m["agent"] or ""})
    return rows, skipped


def analyse(text):
    rows, skipped = read_log(text)
    if not rows:
        return {"requests": 0, "skipped": skipped, "visitors": []}
    start, end = min(r["time"] for r in rows), max(r["time"] for r in rows)
    span = max(end - start, 1)
    by_ip = defaultdict(list)
    for r in rows:
        by_ip[r["ip"]].append(r)

    visitors = []
    for ip, reqs in by_ip.items():
        seen, marks = {}, []

        def note(kind, r, points):
            hit = seen.setdefault(kind, {"kind": kind, "title": TITLES[kind], "count": 0,
                                         "points": points, "example": r["path"][:160], "answered": 0})
            hit["count"] += 1
            # 2xx or a crash means the request reached something. It is not proof of success.
            hit["answered"] += 200 <= r["status"] < 300 or r["status"] >= 500

        for r in reqs:
            bad = False
            for kind, (_, points, pattern) in SHAPES.items():
                if pattern.search(r["path"]):
                    note(kind, r, points)
                    bad = True
            if SCANNERS.search(r["agent"]):
                note("tool", r, 30)
                seen["tool"]["example"] = r["agent"][:160]
            marks.append([round((r["time"] - start) / span, 4), bad])

        logins = [r for r in reqs if r["method"] == "POST" and LOGIN.search(r["path"])]
        rush = busiest([r["time"] for r in logins], 60)
        if rush >= 5:
            seen["guess"] = {"kind": "guess", "title": TITLES["guess"], "count": len(logins),
                             "points": 60 if rush >= 15 else 40,
                             "example": f"{rush} login attempts within one minute", "answered": 0}
        missing = [r for r in reqs if r["status"] == 404]
        if len(missing) >= 10 and len(missing) > len(reqs) * 0.4:
            seen["hunt"] = {"kind": "hunt", "title": TITLES["hunt"], "count": len(missing), "points": 30,
                            "example": f"{len(missing)} of {len(reqs)} requests found nothing", "answered": 0}

        score = min(100, sum(s["points"] for s in seen.values()))
        level = "attack" if score >= 60 else "watch" if score >= 15 else "normal"
        visitors.append({"ip": ip, "requests": len(reqs), "score": score, "level": level,
                         "signs": sorted(seen.values(), key=lambda s: -s["points"]),
                         "statuses": dict(Counter(str(r["status"]) for r in reqs)),
                         "marks": marks[:800]})
    visitors.sort(key=lambda v: (-v["score"], -v["requests"]))
    return {"requests": len(rows), "skipped": skipped, "span": span, "visitors": visitors}


def demo_log(seed=3):
    """Made-up traffic from documentation-only addresses: six people, two attackers."""
    rng, base, rows = random.Random(seed), 1764576000, []
    chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"

    def add(t, ip, method, path, status, agent=chrome):
        rows.append((t, ip, method, path, status, agent))

    for n in range(6):
        t = rng.uniform(0, 1500)
        for _ in range(rng.randint(12, 30)):
            t += rng.expovariate(1 / 40)
            path = rng.choice(["/", "/donate", "/dashboard", "/static/css/app.css", "/search?donor_id=2", "/about"])
            add(t, f"198.51.100.{20 + n}", "GET", path, rng.choice([200, 200, 200, 304, 404]))
    t = 900
    for path in ("/admin", "/.env", "/.git/config", "/wp-login.php", "/backup.sql", "/phpinfo.php", "/old", "/test",
                 "/config", "/server-status", "/console", "/debug"):
        t += rng.uniform(.2, .9)
        add(t, "203.0.113.77", "GET", path, 404, "gobuster/3.6")
    for path, status in (("/search?donor_id=1%27", 500), ("/search?donor_id=1%27%20OR%20%271%27=%271", 200),
                         ("/page?file=../../etc/passwd", 404), ("/search?q=%3Cscript%3E", 200)):
        t += rng.uniform(1, 4)
        add(t, "203.0.113.77", "GET", path, status)
    t = 2000
    for _ in range(24):
        t += rng.uniform(.8, 2.2)
        add(t, "203.0.113.140", "POST", "/login", 200)
    rows.sort()
    return "\n".join(
        f'{ip} - - [{datetime.fromtimestamp(base + t, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
        f'"{m} {p} HTTP/1.1" {s} {rng.randint(200, 9000)} "-" "{a}"' for t, ip, m, p, s, a in rows)
