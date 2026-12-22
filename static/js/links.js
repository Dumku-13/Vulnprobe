"use strict";
(() => {
  const $ = (id) => document.getElementById(id), out = $("out");
  const SAY = { scheme: "How it connects", bait: "Ignored by the browser. It is only here to fool you", sub: "Chosen freely by whoever owns the domain", owner: "Who you are really talking to", port: "Port number", path: "Page on that site", query: "Data sent along" };
  const HEAD = { phishing: "Don't open this", suspicious: "Be careful with this one", "no strong signs": "No warning signs in the address" };
  const run = () => VP.busy($("go"), $("err"), async () => {
    const d = await VP.api("/api/link", { url: $("url").value });
    out.replaceChildren(
      VP.el("div", { class: "anatomy" }, ...d.parts.map((p) => VP.el("div", { class: `part ${p.kind}` }, VP.el("b", { text: p.text }), VP.el("span", { text: SAY[p.kind] })))),
      VP.el("div", { class: "cols", style: "margin-top:32px" }, VP.verdict(d.verdict, null, HEAD[d.verdict], d.known ? `${d.owner} is a domain VulnProbe knows.` : `This goes to ${d.shown_as}. Do you know them?`),
        d.signals.length ? VP.points(d.signals) : VP.el("p", { text: "The address itself looks fine. That says nothing about what is on the page." })));
  });
  $("form").addEventListener("submit", (e) => { e.preventDefault(); run(); });
  const tries = [...document.querySelectorAll(".try")];
  tries.forEach((b) => { b.onclick = () => { $("url").value = b.textContent; run(); }; });
  tries[0].click();
})();
