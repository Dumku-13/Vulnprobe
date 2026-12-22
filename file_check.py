"""
file_check.py - is this file what it says it is?

Looks at bytes only. Nothing is opened, unpacked or run.

    1. the first bytes name the real type, whatever the extension claims
    2. Shannon entropy per block shows how random each part is
    3. a few features that let documents run code
"""

import hashlib
import io
import math
import re
import zipfile
from collections import Counter

MAGIC = [
    (b"MZ", "Windows program", {"exe", "dll", "scr", "sys", "com", "pyd", "msi"}),
    (b"\x7fELF", "Linux program", {"so", "elf", "bin", "o", ""}),
    (b"%PDF", "PDF document", {"pdf"}),
    (b"\x89PNG\r\n\x1a\n", "PNG image", {"png"}),
    (b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}),
    (b"GIF8", "GIF image", {"gif"}),
    (b"PK\x03\x04", "ZIP container", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt", "epub", "whl"}),
    (b"\xd0\xcf\x11\xe0", "Old Office document", {"doc", "xls", "ppt", "msi"}),
    (b"Rar!", "RAR archive", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {"7z"}),
    (b"\x1f\x8b", "GZIP archive", {"gz", "tgz"}),
    (b"SQLite format 3", "SQLite database", {"db", "sqlite", "sqlite3"}),
]
PROGRAMS = {"Windows program", "Linux program"}
SCRIPTS = {"js", "vbs", "ps1", "bat", "cmd", "hta", "lnk", "wsf", "scr"}
# Formats that are compressed inside, so high entropy is expected.
DENSE = {"PNG image", "JPEG image", "GIF image", "ZIP container", "RAR archive", "7-Zip archive", "GZIP archive", "PDF document"}
PDF_FEATURES = {b"/JavaScript": "contains JavaScript", b"/Launch": "can start another program",
                b"/OpenAction": "does something as soon as it opens", b"/EmbeddedFile": "carries another file inside"}


def entropy(data) -> float:
    """Shannon entropy in bits per byte: 0 = all the same, 8 = looks random."""
    n = len(data)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) + 0.0


def profile(data, blocks=128):
    size = max(256, math.ceil(len(data) / blocks))
    return [round(entropy(data[i:i + size]), 2) for i in range(0, len(data), size)]


def kind_of(data):
    for magic, name, exts in MAGIC:
        if data.startswith(magic):
            return name, exts
    if data and b"\x00" not in data[:4096]:
        try:
            data[:4096].decode("utf-8")
            return "Text", None
        except UnicodeDecodeError as e:
            if e.start > 4090:              # a character cut in half at the edge
                return "Text", None
    return "Unknown binary", None


def inspect(name, data) -> dict:
    parts = name.lower().rsplit("/", 1)[-1].split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    kind, exts = kind_of(data)
    total, notes = entropy(data), []

    def add(points, title, detail):
        notes.append({"points": points, "title": title, "detail": detail})

    if exts is not None and ext not in exts:
        add(60 if kind in PROGRAMS else 35, "The extension doesn't match the contents",
            f"Named .{ext or '(none)'}, but the first bytes say {kind}.")
    if kind in PROGRAMS:
        add(30, "This is a program", "Opening it runs code. Only do that if you trust where it came from.")
    if ext in SCRIPTS:
        add(40, "This is a script", f"A .{ext} file can run commands when it is opened.")
    if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4"} \
            and (ext in SCRIPTS or ext in {"exe", "com"}):
        add(50, "Double extension", f"Windows may hide the .{ext} and show only {'.'.join(parts[:-1])}.")
    if kind == "ZIP container":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()     # reads the index, extracts nothing
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            names = []
            add(15, "Damaged archive", "The list of files inside could not be read.")
        if any(n.endswith("vbaProject.bin") for n in names):
            add(50, "Contains macros", "An Office macro is a program. Don't press Enable content.")
        inner = [n for n in names if n.lower().rsplit(".", 1)[-1] in SCRIPTS | {"exe"}]
        if inner and ext == "zip":
            add(35, "Programs inside the archive", ", ".join(inner[:4])[:200])
    if kind == "PDF document":
        for token, text in PDF_FEATURES.items():
            if re.search(re.escape(token) + rb"(?![A-Za-z])", data):
                add(25 if token != b"/OpenAction" else 10, "Active PDF", f"This PDF {text}.")
    if total > 7.2 and len(data) >= 4096 and kind not in DENSE:
        add(35, "Contents look encrypted or packed",
            f"{total:.2f} bits per byte. Malware is often packed to hide from antivirus. So are some installers.")

    score = min(100, sum(n["points"] for n in notes))
    verdict = "risky" if score >= 60 else "look closer" if score >= 25 else "ordinary"
    return {"name": name[:200], "size": len(data), "kind": kind, "entropy": round(total, 2),
            "profile": profile(data), "sha256": hashlib.sha256(data).hexdigest(),
            "score": score, "verdict": verdict, "notes": sorted(notes, key=lambda n: -n["points"])}
