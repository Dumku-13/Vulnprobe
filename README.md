# VulnProbe

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-UI-000000?logo=flask)
![Scanners](https://img.shields.io/badge/scanner%20modules-9-f07010)
![Reports](https://img.shields.io/badge/reports-PDF%20%C2%B7%20GDPR%20%C2%B7%20SOC%202-f07010)

Tests web apps, inspects email, and finds malware timers in network logs.
Every result shows its evidence. Built with Python, Flask and SQLite. No CDN, works offline
(only the optional password breach check uses the internet).

> **Authorised testing only.** Scan systems you own or have written permission to test.
> VulnProbe refuses any host other than your own computer until you record why you may test it.

## Run it

You need Python 3.10 or newer.

```bash
git clone https://github.com/Dumku-13/Vulnprobe.git
cd Vulnprobe
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate       # Linux or macOS
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. Set the `PORT` environment variable to use another port.

There is no login. The server listens only on 127.0.0.1 and refuses requests from other computers
or under any other host name, so anyone using your computer can open it and nobody else can.
Restart it after changing any `.py` or template file.

### Practice site

`targets/target_app_01/` is a deliberately vulnerable charity site for the scanners to find things in.

```bash
cd targets/target_app_01
python app.py                     # http://127.0.0.1:5001
```

It listens on all network interfaces, so run it only on a network you trust. **Never deploy it.**

### Gmail extension

Create a key on the Settings page. In Chrome, open `chrome://extensions`, switch on Developer mode,
press Load unpacked and pick the `extension` folder. It sends the open message to VulnProbe on your
own computer and shows the verdict above it.

## What is in it

| Page | Question it answers | Code |
|---|---|---|
| Scan | Which of nine common flaws does this site have? | `*_scanner.py`, `dir_enum.py`, `triage.py` |
| Mail | Is this email genuine? | `mail_guard.py`, `extension/` |
| Signals | Is a machine calling home on a timer? | `beacon.py` |
| Code | Which line lets user input do damage? | `code_review.py` |
| Links | Where does this address really go? | `mail_guard.py` |
| Files | Is this file what it claims to be? | `file_check.py` |
| Passwords | How long would this one last? | `static/js/passwords.js` |
| Logs | Who is attacking my server? | `log_watch.py` |
| Viva | Can I explain all of this? | `viva.json`, `defence.py` |
| Schedule | Has anything changed since the last scan? | `app.py` |
| Settings | How do Gmail and my scripts connect? | `access.py`, `extension/` |

The nine scan checks are SQL injection, reflected XSS, local file inclusion, IDOR, open ports,
file upload, directory enumeration, CSRF, and weak logins. Each one returns the same shape of finding
(`vuln_type`, `payload`, `evidence`, `severity`). A full scan runs them all against one URL and builds
one PDF report with fixes and GDPR and SOC 2 mapping.

`access.py` holds every access rule: this computer only, CSRF, API key, headers, permitted targets.
`net.py` sends every scan request and keeps it on the host you entered, through forms and redirects too.
`app.py` holds the pages, scan jobs and scheduler. `db.py` is the only file that talks to SQLite.
The look lives in `static/css/vp.css`. The three typefaces are in `static/fonts/` with their licences.

## Test it

```bash
python -m unittest discover tests
python experiments/beacon_eval.py     # re-measures the numbers on the Signals page
```

## Known limits

- A scan covers the page you give it. There is no crawler. Forms that send to another site are reported, not tested.
- Code review follows data inside one function, and only in Python.
- Beacon accuracy was measured on synthetic traffic, not a real network.
- A pass for SPF, DKIM and DMARC only counts from mail providers listed in `RECEIVERS` in `mail_guard.py`.
- The mail weights were set by hand until you label enough messages.
- The Gmail extension depends on Gmail's page structure, which can change.
