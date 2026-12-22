"use strict";
(() => {
  const $ = (id) => document.getElementById(id), out = $("out");
  let shown = null;
  const HOW = { tone: "a clear spike in the spectrum", "steady gaps": "evenly spaced connections" };
  const secs = (s) => s >= 120 ? `${(s / 60).toFixed(1)} minutes` : `${Math.round(s)} seconds`;

  function render(d, name) {
    const hits = d.pairs.filter((p) => p.beacon).length;
    const cv = VP.el("canvas", { role: "img", "aria-label": "Connections over time and their spectrum" }), text = VP.el("p", { class: "big", style: "margin-bottom:18px;font-size:1.5rem", "aria-live": "polite" });
    const rows = d.pairs.map((p) => VP.el("tr", {}, VP.el("td", { class: "wide" }, VP.el("button", { class: "link", type: "button", text: `${p.source} to ${p.destination}`, onclick: () => pick(p) })),
      VP.el("td", { class: "num", text: p.events }), VP.el("td", {}, VP.el("span", { class: `sev ${p.beacon ? "critical" : "clear"}`, text: p.beacon ? `Every ${secs(p.period)}` : "No timer" }))));
    function pick(p) {
      shown = p;
      text.textContent = p.beacon ? `${p.source} contacts ${p.destination} about every ${secs(p.period)}. Found through ${p.found_by.map((f) => HOW[f]).join(" and ")}.`
        : `${p.source} to ${p.destination} shows no steady timing.`;
      VP.drawSignal(cv, p.timeline, p.spectrum, p.peak_at, p.beacon && p.found_by.includes("tone"));
    }
    const notes = [`${d.events} connections read.`];
    if (d.too_few_events) notes.push(`${d.too_few_events} pairs had under 12 connections, too few to judge.`);
    if (d.skipped_lines) notes.push(`${d.skipped_lines} lines could not be read.`);
    out.replaceChildren(VP.from(name, "Your log"), VP.el("h2", { style: "font-size:2.5rem;margin-top:8px", text: hits ? `${hits} connection${hits > 1 ? "s run" : " runs"} on a timer` : "No timers found" }),
      VP.el("p", { class: "muted", style: "margin:8px 0 22px", text: notes.join(" ") }),
      ...(d.pairs.length ? [text, cv, VP.el("p", { class: "hint", style: "margin:10px 0 24px", text: "Top: each connection over time. Bottom: the spectrum, slow on the left, fast on the right." }),
        VP.el("div", { class: "table-wrap" }, VP.el("table", { class: "list" }, VP.el("thead", {}, VP.el("tr", {}, ...["Connection", "Count", "Timing"].map((t) => VP.el("th", { text: t })))), VP.el("tbody", {}, ...rows)))] : []));
    if (d.pairs.length) pick(d.pairs[0]);
  }
  addEventListener("resize", () => { const c = out.querySelector("canvas"); if (c && shown) VP.drawSignal(c, shown.timeline, shown.spectrum, shown.peak_at, shown.beacon && shown.found_by.includes("tone")); });
  VP.bench({ field: $("log"), go: $("go"), err: $("err"), first: "demo", load: async () => (await VP.api("/api/beacon/demo")).log,
    run: async (log, name) => render(await VP.api("/api/beacon", { log }), name) });
})();
