"""
triage.py - how much should you trust each finding?

The scanners report everything that looks odd. This step merges repeats and
says how strong the evidence is, so a person knows what to check first:

    strong   the response itself proves the problem
    check    something changed, but an innocent page could do the same
"""

import re

PERSONAL = re.compile(r"[\w.+-]+@[\w-]+\.\w+|\b(?:phone|address|balance|salary|password)\b", re.I)
FILE_PROOF = re.compile(r"root:x:0|daemon:x:|\[fonts\]|\[extensions\]", re.I)


def judge(f: dict) -> tuple:
    """Return (confidence, reason)."""
    kind = f.get("vuln_type") or f.get("type") or ""
    evidence = str(f.get("evidence", ""))
    if kind == "SQLi":
        if "error string" in evidence:
            return "strong", "A database error message appeared in the response."
        if "HTTP 500" in evidence:
            return "check", "The server crashed. Any unhandled error does that, not only SQL."
        return "check", "The page changed size. Confirm by comparing the two responses."
    if kind == "XSS":
        if f.get("payload") and f["payload"] in evidence:
            return "strong", "The test markup came back unescaped."
        return "check", "Only part of the markup came back. Look at the page source."
    if kind == "LFI":
        if FILE_PROOF.search(evidence):
            return "strong", "Contents of a system file are in the response."
        return "check", "The page only mentions a word such as localhost."
    if kind == "IDOR":
        if PERSONAL.search(evidence):
            return "strong", "Another record's personal details came back."
        return "check", "A different ID gave a different page. Public pages do that too."
    if kind == "Directory Enumeration":
        if "HTTP 200" in evidence:
            return "check", "The path exists. Open it to see whether it should be public."
        return "check", "The path answered, but only with a redirect or a refusal."
    if kind == "Not Tested":
        return "strong", "The form's address is in the page. Nothing was sent to it."
    if kind == "File Upload":
        return "check", "The upload seemed to be accepted. Confirm where the file went."
    return "strong", "Read directly from the response."


def triage(findings: list) -> list:
    """Merge repeats of the same problem and attach a confidence to each."""
    merged, order = {}, []
    for f in findings or []:
        f.setdefault("vuln_type", f.get("type", "Unknown"))
        where = f.get("parameter") or f.get("field") or f.get("port") or f.get("payload")
        key = (f["vuln_type"], f.get("subtype"), str(where), f.get("context"))
        conf, why = judge(f)
        if key in merged:
            kept = merged[key]
            kept["repeats"] = kept.get("repeats", 1) + 1
            if conf == "strong" and kept["confidence"] == "check":
                n = kept["repeats"]
                kept.update(f, confidence=conf, confidence_reason=why, repeats=n)
            continue
        f["confidence"], f["confidence_reason"] = conf, why
        merged[key] = f
        order.append(key)
    return [merged[k] for k in order]
