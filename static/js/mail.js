"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const FAKE = `From: "SBI Customer Care" <alerts@onlinesbi-kyc.example>
Reply-To: kycdesk@mailbox.example
To: student@example.com
Subject: URGENT: your account will be suspended today
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=onlinesbi-kyc.example; dkim=none; dmarc=fail
Content-Type: text/html; charset="utf-8"

<p>Dear customer,</p>
<p>Your KYC has expired. Verify your account within 24 hours or it will be blocked.</p>
<p><a href="http://203.0.113.45/sbi/login.php">https://www.onlinesbi.sbi/kyc</a></p>`;
  const REAL = `From: GitHub <noreply@github.com>
To: student@example.com
Subject: [vulnprobe] New issue: typo in README
Authentication-Results: mx.google.com; dkim=pass header.i=@github.com; spf=pass smtp.mailfrom=github.com; dmarc=pass header.from=github.com
Content-Type: text/html; charset="utf-8"

<p>A new issue was opened in your repository.</p>
<p><a href="https://github.com/example/vulnprobe/issues/3">View it on GitHub</a></p>`;
  const HEAD = { phishing: "Treat this as phishing", suspicious: "Suspicious. Check before you act", "no strong signs": "No strong signs of phishing" };
  function show(r, name) {
    const max = 4, body = VP.el("ul", { class: "weights" }, ...r.signals.map((s) => VP.el("li", {},
      VP.el("strong", { text: s.title }), VP.el("span", { class: "d", text: s.detail }),
      VP.el("span", { class: "b", title: `Weight ${s.weight}` }, VP.el("i", { class: s.weight < 0 ? "down" : "", style: `width:${Math.min(50, Math.abs(s.weight) / max * 50)}%` })))));
    const thanks = VP.el("p", { class: "hint", role: "status" });
    const label = (text, value) => VP.el("button", { class: "key off sm", type: "button", text, onclick: async (e) => {
      const m = await VP.api("/api/mail/label", { label: value, signals: r.signals.map((s) => s.id), from: r.from, subject: r.subject });
      e.target.parentNode.querySelectorAll("button").forEach((b) => { b.disabled = true; });
      thanks.textContent = "Label saved."; model(m);
    } });
    $("out").replaceChildren(VP.from(name, "Your message"),
      VP.el("div", { class: `verdict ${r.verdict.split(" ")[0]}` }, VP.el("b", { text: `${Math.min(99, Math.max(1, Math.round(r.probability * 100)))}%` }), VP.el("div", {}, VP.el("h2", { text: HEAD[r.verdict] }), VP.el("p", { class: "small", text: "Estimated chance that it is phishing" }))),
      r.signals.length ? body : VP.el("p", { style: "margin:18px 0", text: "None of the known signs are present. If it asks for money or a password, still confirm it another way." }),
      r.authenticated ? "" : VP.el("p", { class: "hint", text: "No Authentication-Results line from a mail provider VulnProbe knows, so a pass could not be trusted. Paste the full original to include it." }),
      name ? "" : VP.el("div", { class: "keys", style: "margin-top:20px" }, VP.el("span", { text: "What was it really?" }), label("Phishing", 1), label("Genuine", 0)), thanks);
  }
  function model(m) {
    const pct = (v) => v == null ? "n/a" : `${Math.round(v * 100)}%`;
    $("model").textContent = m.trained
      ? `Trained on ${m.labels} of your labels (${m.phish} phishing, ${m.real} genuine). In cross-validation it caught ${pct(m.scores.recall)} of the phishing, and ${pct(m.scores.precision)} of its warnings were right.`
      : `${m.labels} of ${m.needed} labels so far: ${m.phish} phishing, ${m.real} genuine. Using the hand-set weights.`;
  }
  model(JSON.parse($("model").dataset.model));
  VP.bench({ field: $("raw"), go: $("go"), err: $("err"), first: "fake", load: (name) => (name === "fake" ? FAKE : REAL),
    run: async (raw, name) => show(await VP.api("/api/mail/analyze", { raw }), name) });
})();
